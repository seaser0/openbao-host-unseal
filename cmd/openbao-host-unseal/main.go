// openbao-host-unseal: seal-time generates an AES-256-GCM-encrypted file of
// unseal keys bound to the current host's identifiers; unseal-time decrypts
// it and submits the shares to a local OpenBao API.
//
// Usage:
//
//	openbao-host-unseal seal   --keys-file <plaintext.json> [--out /etc/openbao-unseal/keys.enc]
//	openbao-host-unseal unseal [--in /etc/openbao-unseal/keys.enc] [--addr http://127.0.0.1:8200] [--watch 30s]
//	openbao-host-unseal fingerprint
//
// Exit codes: 0=success, 1=user error, 2=decrypt failed (wrong host),
//
//	3=bao unreachable, 4=bao still sealed after submitting all shares.
//
// In --watch mode the process stays running and re-unseals whenever bao
// becomes sealed (e.g. after a bao restart). Exit codes above only apply to
// one-shot mode.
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
	p.Fingerprint, err = fingerprint.Fingerprint(src)
	if err != nil {
		log.Fatalf("fingerprint: %v", err)
	}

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
	exitIfUnsealed := fs.Bool("skip-if-unsealed", true, "one-shot mode: exit 0 immediately if bao is already unsealed (ignored in --watch mode)")
	watch := fs.Duration("watch", 0, "if >0, stay running and re-unseal whenever bao becomes sealed (recommended for sidecar deployments, e.g. 30s)")
	_ = fs.Parse(args)

	src := fingerprint.DefaultSources()
	key, err := fingerprint.Derive(src)
	if err != nil {
		log.Fatalf("derive key: %v", err)
	}
	currentFP, err := fingerprint.Fingerprint(src)
	if err != nil {
		log.Fatalf("fingerprint: %v", err)
	}

	p, err := sealfile.Open(*in, key)
	if err != nil {
		log.Printf("ERR: %v", err)
		log.Printf("HINT: host fingerprint changed? expected fp at seal-time vs current=%s", currentFP)
		os.Exit(2)
	}
	if p.Fingerprint != "" && p.Fingerprint != currentFP {
		log.Printf("WARN: host fingerprint at seal-time (%s) != current (%s) — decryption still succeeded, but host identity drifted", p.Fingerprint, currentFP)
	}

	c := baoclient.New(*addr)

	if *watch > 0 {
		log.Printf("watch mode: polling %s every %s", *addr, *watch)
		runWatch(c, p, *waitFor, *watch)
		return // unreachable
	}

	// One-shot mode (legacy behaviour, exit codes apply).
	res := tryUnseal(c, p, *waitFor)
	switch {
	case res.unreachable:
		log.Printf("ERR: bao API not reachable at %s: %v", *addr, res.err)
		os.Exit(3)
	case res.notInitialized:
		log.Fatal("bao not initialized — run `bao operator init` first")
	case res.alreadyUnsealed:
		if *exitIfUnsealed {
			fmt.Println("bao already unsealed — nothing to do")
			return
		}
		// Fall through to exit 4: legacy contract said exhaust shares.
		log.Printf("ERR: bao already unsealed and --skip-if-unsealed=false; no shares submitted")
		os.Exit(4)
	case res.unsealed:
		// success path — submission logs already emitted
		return
	case res.thresholdNotReached:
		log.Printf("ERR: submitted %d shares but bao is still sealed (threshold=%d)", res.submitted, res.threshold)
		os.Exit(4)
	case res.err != nil:
		log.Fatal(res.err)
	}
}

// unsealResult describes the outcome of one tryUnseal call.
type unsealResult struct {
	unreachable         bool
	notInitialized      bool
	alreadyUnsealed     bool
	unsealed            bool // we submitted shares and bao is now unsealed
	thresholdNotReached bool
	submitted           int
	threshold           int
	err                 error
}

// tryUnseal performs one wait→status→submit cycle. It never calls os.Exit;
// the caller decides what to do with the result. Empty shares in the payload
// are skipped with a warning rather than causing a hard failure (operators
// sometimes seal with a threshold subset and pad with empties).
func tryUnseal(c *baoclient.Client, p sealfile.Payload, waitFor time.Duration) unsealResult {
	ctx, cancel := context.WithTimeout(context.Background(), waitFor)
	defer cancel()
	if err := c.WaitForReachable(ctx, 2*time.Second); err != nil {
		return unsealResult{unreachable: true, err: err}
	}
	status, err := c.SealStatus(context.Background())
	if err != nil {
		return unsealResult{err: fmt.Errorf("seal-status: %w", err)}
	}
	if !status.Initialized {
		return unsealResult{notInitialized: true}
	}
	if !status.Sealed {
		return unsealResult{alreadyUnsealed: true, threshold: status.T}
	}

	submitted := 0
	for i, share := range p.UnsealKeys {
		if share == "" {
			log.Printf("WARN: skipping empty share at index %d in keys.enc", i+1)
			continue
		}
		s, err := c.Unseal(context.Background(), share)
		if err != nil {
			return unsealResult{
				submitted: submitted,
				threshold: status.T,
				err:       fmt.Errorf("submit share %d: %w", submitted+1, err),
			}
		}
		submitted++
		fmt.Printf("submitted share %d/%d (progress=%d/%d sealed=%v)\n",
			submitted, countNonEmpty(p.UnsealKeys), s.Progress, s.T, s.Sealed)
		if !s.Sealed {
			fmt.Println("bao unsealed successfully")
			return unsealResult{unsealed: true, submitted: submitted, threshold: status.T}
		}
	}
	return unsealResult{
		thresholdNotReached: true,
		submitted:           submitted,
		threshold:           status.T,
	}
}

func countNonEmpty(s []string) int {
	n := 0
	for _, x := range s {
		if x != "" {
			n++
		}
	}
	return n
}

// runWatch runs tryUnseal in a loop with `interval` between attempts. It
// never returns. Errors are logged but do not crash the process — under a
// k8s sidecar contract the operator wants the container to stay up and keep
// trying, not crash-loop. SIGTERM (kubectl delete pod) terminates the
// process via the default signal handler.
func runWatch(c *baoclient.Client, p sealfile.Payload, waitFor, interval time.Duration) {
	for {
		res := tryUnseal(c, p, waitFor)
		switch {
		case res.unreachable:
			log.Printf("watch: bao unreachable: %v", res.err)
		case res.notInitialized:
			log.Printf("watch: bao not initialized yet")
		case res.alreadyUnsealed:
			// no-op, expected steady state
		case res.unsealed:
			log.Printf("watch: bao was sealed, unsealed it (%d shares submitted)", res.submitted)
		case res.thresholdNotReached:
			log.Printf("watch: submitted %d shares but bao still sealed (threshold=%d)", res.submitted, res.threshold)
		case res.err != nil:
			log.Printf("watch: %v", res.err)
		}
		time.Sleep(interval)
	}
}

func fpCmd(args []string) {
	src := fingerprint.DefaultSources()
	fp, err := fingerprint.Fingerprint(src)
	if err != nil {
		log.Fatalf("fingerprint: %v", err)
	}
	fmt.Println(fp)
}
