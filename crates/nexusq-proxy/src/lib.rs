//! `nexusq-proxy`: post-quantum hybrid TLS 1.3 reverse proxy (issue #238).
//!
//! Terminates TLS 1.3 with the hybrid `X25519MLKEM768` key-exchange group
//! preferred (classical groups as fallback unless `--hybrid-only`), then
//! forwards plain HTTP/1.1 to a single, operator-configured upstream on
//! loopback or a private network (typically nginx). The destination is
//! fixed by configuration, never chosen by the client: this is not, and
//! must never become, an open proxy.
//!
//! See `docs/PROXY.md` for deployment, trust boundaries and limits.

pub mod config;
pub mod http;
pub mod proxy;
pub mod tls;
pub mod upstream;

pub use config::{Limits, ProxyConfig};
pub use proxy::{ProxyError, run, serve};
