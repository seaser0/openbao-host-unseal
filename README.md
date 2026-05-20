# openbao-host-unseal

Tiny Go utility that **auto-unseals an OpenBao (or Vault) pod using unseal keys
encrypted to the host hardware fingerprint**.

Use case: you run OpenBao in HA-Raft mode (3 pods) inside a self-hosted
Kubernetes cluster and want pods to auto-unseal after restarts without depending
on a cloud KMS — but you also do not want a plain k8s Secret holding the unseal
keys.

## How it works

```text
seal-time (one-off, run on the target host as root):
    plaintext keys.json
    + host fingerprint (machine-id, DMI board_serial, product_uuid, ...)
    + HKDF-SHA256
    + AES-256-GCM
    -> /etc/openbao-unseal/keys.enc  (chmod 600 root:root)

unseal-time (sidecar on every pod start):
    /etc/openbao-unseal/keys.enc (bind-mounted from host)
    + host fingerprint (re-derived from /etc/machine-id, /sys/class/dmi/...)
    -> decrypt + submit `PUT /v1/sys/unseal` against 127.0.0.1:8200
```

Decryption succeeds only on a host whose identifiers match the seal-time
fingerprint. A clone or VM-migration breaks the cipher and the binary aborts.

## Threat model

| Adversary capability        | Defends against?                                |
|-----------------------------|-------------------------------------------------|
| Read the encrypted file     | ✅ AES-256-GCM, no key in file                  |
| Read the binary             | ✅ no keys embedded; algo is public anyway      |
| Both above, but no host     | ✅ cannot decrypt without host identifiers      |
| Root on the host            | ❌ can re-run the binary and obtain unseal keys |
| Image of full disk + DMI    | ❌ identifiers reconstructable                  |
| TPM-grade compromise        | ❌ not in scope — use real TPM/HSM for that     |

This is **defense in depth**, not a cryptographic guarantee. For higher
assurance, combine with a TPM-PKCS11 key wrap or use a cloud KMS seal stanza
directly.

## Build

```sh
go build -trimpath -ldflags="-s -w" -o openbao-host-unseal ./cmd/openbao-host-unseal
# or
docker build -t openbao-host-unseal:dev .
```

## Usage

### 1) Initial seal (one-off, on the host)

```sh
# Format expected by --keys-file:
cat keys.json
# {"unseal_keys": ["abc...", "def...", "ghi..."]}

sudo openbao-host-unseal seal \
  --keys-file keys.json \
  --out /etc/openbao-unseal/keys.enc

sudo chmod 600 /etc/openbao-unseal/keys.enc
sudo chown root:root /etc/openbao-unseal/keys.enc

# Sanity-check the host fingerprint at seal-time
openbao-host-unseal fingerprint
```

Store the original `keys.json` offline (paper, password manager, separate
medium). You will need it for disaster recovery if the host dies.

### 2) Kubernetes — sidecar in the OpenBao StatefulSet

A sidecar (not initContainer) is required: OpenBao starts sealed and must
already be running for the unseal API to respond.

```yaml
spec:
  template:
    spec:
      volumes:
        - name: host-unseal
          hostPath: { path: /etc/openbao-unseal,  type: Directory }
        - name: host-machine-id
          hostPath: { path: /etc/machine-id,      type: File }
        - name: host-dmi
          hostPath: { path: /sys/class/dmi/id,    type: Directory }
      containers:
        - name: openbao
          # ... existing openbao container
        - name: host-unseal
          image: ghcr.io/seaser0/openbao-host-unseal:latest
          args: ["unseal", "--addr", "http://127.0.0.1:8200", "--wait", "120s"]
          volumeMounts:
            - { name: host-unseal,     mountPath: /etc/openbao-unseal, readOnly: true }
            - { name: host-machine-id, mountPath: /etc/machine-id,     readOnly: true }
            - { name: host-dmi,        mountPath: /sys/class/dmi/id,   readOnly: true }
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: ["ALL"] }
```

The sidecar exits 0 after successful unseal and stays terminated until the
pod restarts.

### 3) Disaster recovery

If the host dies and you need to restore on new hardware:

1. Bring up the new host with k8s + nfs-csi attached.
2. Re-seal on the new host using the **offline-stored** plaintext
   `keys.json`:
   ```sh
   sudo openbao-host-unseal seal --keys-file ./keys.json
   ```
3. Restart the OpenBao pods. The sidecar will auto-unseal.

## File format

```text
offset  size  field
0       4     magic ("OBHU")
4       1     version (1)
5       12    AES-GCM nonce
17      *     ciphertext + 16-byte tag

ciphertext, when decrypted, contains JSON:
  { "unseal_keys": [...], "root_token": "...", "fingerprint": "<hex>" }
```

## Exit codes

| Code | Meaning                                                       |
|------|---------------------------------------------------------------|
|  0   | success (or already unsealed and `--skip-if-unsealed` set)    |
|  1   | bad CLI args                                                  |
|  2   | decrypt failed (wrong host or tampered file)                  |
|  3   | bao API not reachable within `--wait` timeout                 |
|  4   | submitted all shares but bao remains sealed                   |

## License

MIT.
