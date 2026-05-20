// openbao-host-unseal: seal-time generates an AES-256-GCM-encrypted file of
// unseal keys bound to the current host's identifiers; unseal-time decrypts
// it and submits the shares to a local OpenBao API.
//
// Usage:
//
//	openbao-host-unseal seal   --keys-file <plaintext.json> [--out /etc/openbao-unseal/keys.enc]
//	openbao-host-unseal unseal [--in /etc/openbao-unseal/keys.enc] [--addr http://127.0.0.1:8200]
//	openbao-host-unseal fingerprint
//
// Exit codes: 0=success, 1=user error, 2=decrypt failed (wrong host),
//
//	3=bao unreachable, 4=bao still sealed after submitting all shares.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/seaser0/openbao-host-unseal/baoclient"
	"github.com/seaser0/openbao-host-unseal/fingerprint"
	"github.com/seaser0/openbao-host-unseal/sealfile"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	switch cmd {
	case "seal":
		sealCmd(os.Args[2:])
	case "unseal":
		unsealCmd(os.Args[2:])
	case "fingerprint":
		fpCmd(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "openbao-host-unseal {seal|unseal|fingerprint}")
}

func sealCmd(args []string) {
	fs := flag.NewFlagSet("seal", flag.ExitOnError)
	keysFile := fs.String("keys-file", "", "JSON file: {\"unseal_keys\":[...],\"root_token\":\"...\"}")
	out := fs.String("out", "/etc/openbao-unseal/keys.enc", "output path for encrypted file")
	_ = fs.Parse(args)

	if *keysFile == "" {
		log.Fatal("--keys-file is required")
	}
	raw, err := os.ReadFile(*keysFile)
	if err != nil {
		log.Fatalf("read keys file: %v", err)
	}
	var p sealfile.Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		log.Fatalf("parse keys file: %v (expected JSON with unseal_keys)", err)
	}
	if len(p.UnsealKeys) == 0 {
		log.Fatal("no unseal_keys in input file")
	}

	src := fingerprint.DefaultSources()
	key, err := fingerprint.Derive(src)
	if err != nil {
		log.Fatalf("derive key: %v", err)
	}
	p.Fingerprint = fingerprint.Fingerprint(src)

	if err := sealfile.Seal(*out, key, p); err != nil {
		log.Fatalf("seal: %v", err)
	}
	fmt.Printf("sealed %d unseal-key share(s) to %s (host fp: %s)\n",
		len(p.UnsealKeys), *out, p.Fingerprint)
}

func unsealCmd(args []string) {
	fs := flag.NewFlagSet("unseal", flag.ExitOnError)
	in := fs.String("in", "/etc/openbao-unseal/keys.enc", "input encrypted file")
	addr := fs.String("addr", "http://127.0.0.1:8200", "OpenBao API address")
	waitFor := fs.Duration("wait", 60*time.Second, "wait for bao API to become reachable")
	exitIfUnsealed := fs.Bool("skip-if-unsealed", true, "exit 0 immediately if bao is already unsealed")
	_ = fs.Parse(args)

	src := fingerprint.DefaultSources()
	key, err := fingerprint.Derive(src)
	if err != nil {
		log.Fatalf("derive key: %v", err)
	}

	p, err := sealfile.Open(*in, key)
	if err != nil {
		log.Printf("ERR: %v", err)
		log.Printf("HINT: host fingerprint changed? expected fp at seal-time vs current=%s", fingerprint.Fingerprint(src))
		os.Exit(2)
	}
	if p.Fingerprint != "" && p.Fingerprint != fingerprint.Fingerprint(src) {
		log.Printf("WARN: host fingerprint at seal-time (%s) != current (%s) — decryption still succeeded, but host identity drifted", p.Fingerprint, fingerprint.Fingerprint(src))
	}

	c := baoclient.New(*addr)
	ctx, cancel := context.WithTimeout(context.Background(), *waitFor)
	defer cancel()
	if err := c.WaitForReachable(ctx, 2*time.Second); err != nil {
		log.Printf("ERR: bao API not reachable at %s: %v", *addr, err)
		os.Exit(3)
	}

	status, err := c.SealStatus(context.Background())
	if err != nil {
		log.Fatalf("seal-status: %v", err)
	}
	if !status.Initialized {
		log.Fatal("bao not initialized — run `bao operator init` first")
	}
	if !status.Sealed {
		if *exitIfUnsealed {
			fmt.Println("bao already unsealed — nothing to do")
			return
		}
	}

	submitted := 0
	for _, share := range p.UnsealKeys {
		s, err := c.Unseal(context.Background(), share)
		if err != nil {
			log.Fatalf("submit share %d: %v", submitted+1, err)
		}
		submitted++
		fmt.Printf("submitted share %d/%d (progress=%d/%d sealed=%v)\n",
			submitted, len(p.UnsealKeys), s.Progress, s.T, s.Sealed)
		if !s.Sealed {
			fmt.Println("bao unsealed successfully")
			return
		}
	}

	log.Printf("ERR: submitted %d shares but bao is still sealed (threshold=%d)", submitted, status.T)
	os.Exit(4)
}

func fpCmd(args []string) {
	src := fingerprint.DefaultSources()
	fmt.Println(fingerprint.Fingerprint(src))
}
