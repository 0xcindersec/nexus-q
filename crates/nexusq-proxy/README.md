# nexusq-proxy

Post-quantum hybrid TLS 1.3 reverse proxy for NEXUS-Q (issue #238).

Terminates TLS 1.3 with the hybrid `X25519MLKEM768` key-exchange group
preferred (classical fallback unless `--hybrid-only`, which is
fail-closed) and forwards plain HTTP/1.1 to a single fixed upstream on
loopback or a private network — typically nginx, unchanged behind it.

```sh
nexusq-proxy --listen 0.0.0.0:8443 --upstream 127.0.0.1:8080 \
  --cert cert.pem --key key.pem [--hybrid-only]
```

Full deployment guide, trust model and limits: `docs/PROXY.md` in the
repository root.

Status: new in v1 scope; not published to crates.io, not independently
audited, no FIPS validation claimed.

## Logging and privacy

Connection logs contain a connection ID, the negotiated TLS group and
its `hybrid-pqc`/`classical` classification — **no client IP by
default**. `--log-peer-ip` (`NEXUSQ_PROXY_LOG_PEER_IP`) opts in to
logging the full client IP:port; client IPs are personal data, so
enable it only with matching log retention/access/privacy coverage.
See `docs/PROXY.md`.
