# TLS interop verification — 2026-12-10 / 2026-12-11 (complete)

> **Status: COMPLETE — 8 of 8 criteria passed.** The packet-capture
> criterion (criterion 7, ServerHello `key_share` group `4588` /
> `0x11ec`) was verified on 2026-12-11 on a physical PC; see
> "External verification — 2026-12-11 (physical PC)" below. The
> sandbox run on 2026-12-10 passed 7 of 8 criteria; the capture leg
> could not run there and was completed externally.

Manual pre-release interoperability check for the native hybrid TLS 1.3
termination merged in PR #252 (commit `e68dacf`, closing #236).
Procedure: `scripts/tls-interop/README.md` (manual check, not part of
CI — decision 5 of #236: an independent TLS implementation must confirm
the negotiation; the in-repo rustls tests alone are not sufficient,
because a rustls client is the same stack as the server).

## Environment

| Item | Value |
|---|---|
| Date | 2026-12-10 |
| Repository commit tested | `e68dacf` (`main`, merge of PR #252) |
| NEXUS-Q version | 4.1.2 (workspace version; `nexusq-server` debug build) |
| Machine | Linux sandbox (Ubuntu 24.04.5 LTS) |
| Server address | `127.0.0.1:8443` (default `NEXUSQ_SERVER_ADDR`) |
| Go | `go1.27.5 linux/amd64` (downloaded from `go.dev`, SHA-256 verified) |
| Rust | cargo/rustc `1.88.0` |
| OpenSSL (test certificate) | `3.0.13` |
| tshark | `4.2.2` (installed for this run) |
| Test certificate | Self-signed Ed25519, `CN=localhost`, SAN `DNS:localhost,IP:127.0.0.1`, generated with the documented development command in `docs/SERVER.md` |
| Test certificate SHA-256 fingerprint | `a91ec50f5924d7040b4287e78a5b8fe8dc50d7df8b8bad99f2cd4e4e6a7061db` (`A9:1E:C5:0F:59:24:D7:04:0B:42:87:E7:8A:5B:8F:E8:DC:50:D7:DF:8B:8B:AD:99:F2:CD:4E:4E:6A:70:61:DB`) |

The test vault, certificate, private key and password file were created
only for this run and deleted afterwards. This document contains no
private key, password or token — only the public certificate
fingerprint above.

## Results

### 1. Server starts with TLS — PASS

Server log (`nexusq-server listening`, `tls_enabled=true`):

```text
2026-12-10T16:53:25.050663Z  INFO nexusq_server: nexusq-server listening addr=127.0.0.1:8443 rate_limit=60 max_request_body_bytes=1048576 trusted_tls_termination=false tls_enabled=true
2026-12-10T16:53:25.050762Z  INFO nexusq_server: hybrid TLS 1.3 enabled (X25519MLKEM768 first) tls_version="tls1.3" tls_cert_sha256="a91ec50f5924d7040b4287e78a5b8fe8dc50d7df8b8bad99f2cd4e4e6a7061db"
```

### 2. `/health` reports TLS — PASS

`curl --cacert cert.pem https://127.0.0.1:8443/health` returned
HTTP 200:

```json
{"status":"ok","pqc_backend":"rustcrypto","pqc_backend_experimental":false,"native_pqc_backend_available":false,"tls":{"enabled":true,"version":"tls1.3","kx_groups":["X25519MLKEM768","X25519","SECP256R1","SECP384R1"],"cert_sha256":"a91ec50f5924d7040b4287e78a5b8fe8dc50d7df8b8bad99f2cd4e4e6a7061db"}}
```

### 3. Hybrid negotiation (X25519MLKEM768) — PASS

Go client (`scripts/tls-interop`, default client):

```text
PASS hybrid: group X25519MLKEM768, /health 200 {"status":"ok",...}
```

### 4. Classical fallback (X25519) — PASS

Go client with `CurvePreferences: [X25519]` only:

```text
PASS classical: group X25519, /health 200 {"status":"ok",...}
```

### 5. TLS 1.3 only (TLS 1.2 refused) — PASS

Go client with `MaxVersion: TLS 1.2`:

```text
PASS tls12: handshake refused (remote error: tls: protocol version not supported)
```

Full Go client output (exit code 0):

```text
PASS hybrid: group X25519MLKEM768, /health 200 {"status":"ok","pqc_backend":"rustcrypto","pqc_backend_experimental":false,"native_pqc_backend_available":false,"tls":{"enabled":true,"version":"tls1.3","kx_groups":["X25519MLKEM768","X25519","SECP256R1","SECP384R1"],"cert_sha256":"a91ec50f5924d7040b4287e78a5b8fe8dc50d7df8b8bad99f2cd4e4e6a7061db"}}
PASS classical: group X25519, /health 200 {"status":"ok",...}
PASS tls12: handshake refused (remote error: tls: protocol version not supported)
ALL CHECKS PASSED
```

### 6. Certificate validation — PASS

- The Go client configures exclusively the PEM passed with `-cert`
  as its trust authority (`RootCAs` in `main.go`); the handshake
  succeeds with that certificate. No additional negative test was
  run with an incorrect certificate, so rejection of a wrong
  certificate was not demonstrated in this run.
- `curl --cacert cert.pem` validates the certificate.
- `openssl x509 -in cert.pem -noout -fingerprint -sha256` gives
  `A9:1E:C5:0F:…:61:DB`, which (lowercase, colons removed) equals the
  `cert_sha256` reported by `/health`.

### 7. Group on the wire (ServerHello `key_share` = 4588 / 0x11ec) — PASS (verified externally 2026-12-11)

**Verified on a physical PC on 2026-12-11** (see "External
verification — 2026-12-11 (physical PC)" below). The capture on
loopback recorded 57 packets, 0 dropped; three ServerHello messages
were observed — streams 0 and 2 negotiated group `29` (`X25519`),
stream 1 negotiated group `4588` (`0x11ec`, `X25519MLKEM768`) with a
1120-byte key exchange — and the TLS 1.2 attempt ended with a
`protocol_version` alert. PCAP SHA-256:
`dec904f71612a74fa57e0b885163c9acce2d84596db732ee122238440361f56b`.

The capture could not run in the Linux sandbox on 2026-12-10:
tshark 4.2.2 was installed there, but loopback capture is impossible
in that sandbox:

```text
tshark: cap_set_proc() fail return: Operation not permitted
tshark: You do not have permission to capture on device "lo".
(socket: Operation not permitted)
0 packets captured
```

Root cause: the sandbox's capability bounding set
(`CapBnd: 000001ffffb7cfff`) does not contain `CAP_NET_RAW` or
`CAP_NET_ADMIN`, and a raw `AF_PACKET` socket returns `EPERM` even as
root. No capability, group membership or `setcap` change made from
inside the sandbox can add capabilities outside the bounding set.
No pcap file was produced in the sandbox run, and no group value was
observed in traffic there.

### 8. HTTP over TLS — PASS

`/health` returned HTTP 200 with the full JSON body over `https://`,
both via `curl --cacert` and via the Go client checks.

## External verification — 2026-12-11 (physical PC)

Criterion 7 was completed on 2026-12-11 on a physical PC, where
loopback capture works. The server was compiled and run from a
temporary clone of `main`, without modifying the original working
repository. The Go client (`scripts/tls-interop`) completed all
three checks — hybrid, classical, TLS 1.2 refusal — and `/health`
responded HTTP 200, confirming TLS 1.3, the configured key exchange
groups and the certificate fingerprint.

The capture was done on loopback (`lo`) with tcpdump and analysed
afterwards with TShark:

- Packets captured: **57**; packets dropped: **0**.
- ServerHello, stream 0: group `29` (`X25519`).
- ServerHello, stream 1: group `4588` (`0x11ec`,
  `X25519MLKEM768`), key exchange of 1120 bytes.
- ServerHello, stream 2: group `29` (`X25519`).
- The TLS 1.2 connection ended with a `protocol_version` alert.
- PCAP SHA-256:
  `dec904f71612a74fa57e0b885163c9acce2d84596db732ee122238440361f56b`.

The PCAP file itself is not versioned in this repository; the
results, the SHA-256 above and the capture procedure below are the
preserved evidence. The capture procedure followed was the one in
`scripts/tls-interop/README.md`, section 5 (capture leg), with
tcpdump in place of tshark for the recording step:

1. Start `nexusq-server` with TLS as in `scripts/tls-interop/README.md`
   (Ed25519 test certificate, `127.0.0.1:8443`).
2. In a second terminal, start the capture **before** running the
   client (here with tcpdump on `lo`, filter `tcp port 8443`).
3. Run the Go client once:

   ```sh
   cd scripts/tls-interop
   go run . -addr 127.0.0.1:8443 -cert /path/to/cert.pem
   ```

4. Stop the capture and extract the group from the ServerHello
   (`tls.handshake.type == 2`) with TShark:

   ```sh
   tshark -r /tmp/tls-236.pcap -Y "tls.handshake.type == 2" \
     -T fields -e tls.handshake.extensions_key_share_group
   ```

5. Expected output: **`4588`** (decimal for `0x11ec`,
   `X25519MLKEM768`). If it shows `29` (`0x001d`, plain X25519), the
   hybrid group was not negotiated and the check fails. Note that
   `0x11eb` is a different group (`secp256r1MLKEM768`); do not
   confuse them.

With the `4588` value confirmed in stream 1, the interop
verification is complete: 8 of 8 criteria passed.

Note: the optional OpenSSL + oqsprovider leg
(`openssl s_client -connect 127.0.0.1:8443 -groups X25519MLKEM768
-brief`) was not run: the sandbox has OpenSSL 3.0.13 without
ML-KEM. It is optional and not required for acceptance.
