# TLS interop verification for nexusq-server (issue #236)

Manual pre-release check, **not** part of CI (decision 5): the sandbox has
no Go toolchain, no oqsprovider and OpenSSL 3.0.13 without ML-KEM, so this
cannot run there. Run it on a machine with Go before a release that ships
native TLS.

## What it proves

1. A Go client (an independent TLS implementation) negotiates
   **X25519MLKEM768** with nexusq-server — acceptance criterion 3.
2. A classical-only client still connects (hybrid negotiation) —
   acceptance criterion 2.
3. A TLS 1.2-only client is refused — the server is TLS 1.3 only.
4. A packet capture shows group **0x11ec** (`X25519MLKEM768`) in the
   ServerHello `key_share` extension — implementation-independent ground
   truth. (Note: `0x11eb` is a different group, `secp256r1MLKEM768`;
   do not confuse them.)

## Prerequisites

- Go **>= 1.25**. `tls.ConnectionState.CurveID` (the negotiated group)
  was added in Go 1.25. Go 1.24 is the minimum that negotiates standard
  X25519MLKEM768 at all; Go 1.23 only spoke the pre-standard Kyber draft
  and cannot verify this. The `go 1.25` line in `go.mod` matters: Go
  keeps old defaults for old modules.
- `tshark` (optional, for the packet-capture leg).
- A build of `nexusq-server` from the `feature/hybrid-tls-236` branch
  (or later, once merged).

## 1. Create a development certificate

The server takes an operator-supplied certificate. For local testing,
generate a self-signed Ed25519 certificate with OpenSSL (this is the
documented development flow; there is no built-in helper yet):

```sh
openssl req -x509 -newkey ed25519 \
  -keyout key.pem -out cert.pem -days 365 -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
chmod 600 key.pem
```

The server **refuses to start** if the key file is readable by other
users, so the `chmod 600` is required, not cosmetic.

## 2. Start the server with TLS

```sh
export NEXUSQ_VAULT_PATH=/tmp/nexusq-test/vault.nqx
export NEXUSQ_SERVER_TOKEN=$(head -c 32 /dev/urandom | base64)
export NEXUSQ_SERVER_ADDR=127.0.0.1:8443
export NEXUSQ_TLS_CERT_FILE=$PWD/cert.pem
export NEXUSQ_TLS_KEY_FILE=$PWD/key.pem
cargo run -p nexusq-server
```

The vault must exist first; create one with `nexusq-server`'s usual
flow or with `nexusq vault` (see `docs/SERVER.md`). The server log
should say `hybrid TLS 1.3 enabled (X25519MLKEM768 first)` and print
the certificate SHA-256 fingerprint.

## 3. Run the Go client

```sh
cd scripts/tls-interop
go run . -addr 127.0.0.1:8443 -cert /path/to/cert.pem
```

Expected output:

```text
PASS hybrid: group X25519MLKEM768, /health 200 {"status":"ok",...}
PASS classical: group X25519, /health 200 {"status":"ok",...}
PASS tls12: handshake refused (...)
ALL CHECKS PASSED
```

Alternative for the classical leg without changing the code:
`GODEBUG=tlsmlkem=0 go run . -addr 127.0.0.1:8443 -cert cert.pem`
disables the ML-KEM hybrids in the Go client; the first check must then
report group `X25519` instead of `X25519MLKEM768`.

## 4. Packet capture (ground truth)

In a second terminal, before running the Go client:

```sh
sudo tshark -i lo -f "tcp port 8443" -w /tmp/tls-236.pcap
```

Then run the Go client once, stop the capture, and inspect the
ServerHello:

```sh
tshark -r /tmp/tls-236.pcap -Y "tls.handshake.type == 2" \
  -T fields -e tls.handshake.extensions_key_share_group
```

The output must contain `4588` (decimal for `0x11ec`,
`X25519MLKEM768`). If it shows `29` (`0x001d`, plain X25519), the
hybrid group was not negotiated and the check fails.

## 5. Optional third leg: OpenSSL + oqsprovider

With OpenSSL 3.5+ (or 3.x plus the `oqsprovider` built and loaded):

```sh
openssl s_client -connect 127.0.0.1:8443 -groups X25519MLKEM768 -brief </dev/null
```

Look for `Negotiated TLS1.3 group: X25519MLKEM768`. This is a useful
extra leg, not required for acceptance.

## Recording the result

Paste the Go client output and the tshark group line into the release
PR (or the issue) as the interop transcript. Do not claim interop is
verified from the in-repo rustls tests alone: a rustls client is the
same stack as the server, not an independent implementation.
