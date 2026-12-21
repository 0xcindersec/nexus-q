//! `nexusq inventory` — classical-cryptography inventory.
//!
//! Thin wrapper over `nexusq-inventory`: parse arguments, run the
//! inventory, render the report. The report is the only output;
//! nothing is logged. Exit code is 0 when the inventory completed —
//! findings are data, not failure (v1 decision, issue #237).

use std::{fmt::Write as _, time::Duration};

use nexusq_inventory::{
    Detail, Finding, InventoryOptions, InventoryReport, Source, TlsEndpoint, run_inventory,
};

use crate::{GlobalOptions, cli::InventoryArgs, error::CliError, output::Output};

pub fn run(args: InventoryArgs, global: &GlobalOptions) -> Result<(), CliError> {
    let mut tls_endpoints = Vec::with_capacity(args.tls_endpoints.len());
    for raw in &args.tls_endpoints {
        tls_endpoints.push(TlsEndpoint::parse(raw).map_err(CliError::Usage)?);
    }
    let options = InventoryOptions {
        paths: args.paths,
        tls_endpoints,
        timeout: Duration::from_secs(args.timeout_secs),
        include_private_keys: !args.no_keys,
        redact: args.redact,
    };
    let report = run_inventory(&options).map_err(|err| CliError::Usage(err.to_string()))?;

    let json = serde_json::to_value(&report)
        .map_err(|err| CliError::Generic(format!("cannot serialize inventory report: {err}")))?;
    let human = render_human(&report);
    if !global.quiet {
        println!("{}", Output::new(human, json).render(global.output));
    }
    Ok(())
}

fn render_human(report: &InventoryReport) -> String {
    let s = &report.summary;
    let mut out = String::new();
    let _ = writeln!(out, "Classical-cryptography inventory");
    let _ = writeln!(
        out,
        "Scanned: {} files ({} skipped), {} TLS endpoints{}",
        s.files_scanned,
        s.files_skipped,
        s.endpoints_probed,
        if report.redacted { ", redacted" } else { "" }
    );
    let _ = writeln!(
        out,
        "Findings: {} classical, {} hybrid, {} post-quantum, {} unknown",
        s.classical, s.hybrid, s.post_quantum, s.unknown
    );
    let _ = writeln!(
        out,
        "Priority: {} high, {} medium, {} low, {} info",
        s.high, s.medium, s.low, s.info
    );

    if report.findings.is_empty() {
        let _ = writeln!(
            out,
            "\nNo cryptographic material found in the supplied scope."
        );
        return out.trim_end().to_string();
    }

    for finding in &report.findings {
        let _ = writeln!(out);
        render_finding(&mut out, finding);
    }
    out.trim_end().to_string()
}

fn render_finding(out: &mut String, finding: &Finding) {
    let source = match &finding.source {
        Source::Disk { path } => path.clone(),
        Source::Tls { endpoint } => format!("tls://{endpoint}"),
    };
    let _ = writeln!(
        out,
        "[{}] {} — {}",
        finding.priority.label(),
        finding.classification.label(),
        source
    );
    let _ = writeln!(out, "  {}", finding.reason);
    match &finding.detail {
        Detail::Certificate(info) => {
            let _ = writeln!(out, "  subject: {}", info.subject);
            let _ = writeln!(out, "  issuer:  {}", info.issuer);
            let _ = writeln!(
                out,
                "  key: {} · signature: {} · expires in {} days{}",
                info.public_key_algorithm,
                info.signature_algorithm,
                info.days_to_expiry,
                if info.self_signed {
                    " · self-signed"
                } else {
                    ""
                }
            );
            if !info.san_dns_names.is_empty() {
                let _ = writeln!(out, "  SAN: {}", info.san_dns_names.join(", "));
            }
            let _ = writeln!(out, "  sha256: {}", info.sha256_fingerprint);
        }
        Detail::PrivateKey(info) => {
            let _ = writeln!(
                out,
                "  {} key, {}{}",
                info.algorithm,
                info.format,
                if info.encrypted { ", encrypted" } else { "" }
            );
        }
        Detail::PublicKey { algorithm, .. } => {
            let _ = writeln!(out, "  {algorithm} public key");
        }
        Detail::TlsEndpoint(info) => {
            if !info.reachable {
                let _ = writeln!(out, "  unreachable");
                return;
            }
            let yn = |value: Option<bool>| match value {
                Some(true) => "yes",
                Some(false) => "no",
                None => "unknown",
            };
            let _ = writeln!(
                out,
                "  hybrid X25519MLKEM768: {} · classical TLS 1.3: {} · TLS 1.2: {}",
                yn(info.hybrid_key_exchange_supported),
                yn(info.classical_tls13_supported),
                yn(info.tls12_supported)
            );
            if let (Some(version), Some(suite)) =
                (&info.negotiated_version, &info.negotiated_cipher_suite)
            {
                let _ = writeln!(out, "  negotiated: {version} {suite}");
            }
            for (index, cert) in info.chain.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "  chain[{index}]: {} key, {} signature, expires in {} days{}",
                    cert.public_key_algorithm,
                    cert.signature_algorithm,
                    cert.days_to_expiry,
                    if cert.self_signed {
                        ", self-signed"
                    } else {
                        ""
                    }
                );
                let _ = writeln!(out, "    subject: {}", cert.subject);
            }
            if let Some(trust) = &info.trust {
                let _ = writeln!(
                    out,
                    "  trust: chain of {}, hostname match {}, handshake signature {}, validation {}",
                    trust.chain_length,
                    yn(trust.hostname_matches),
                    yn(trust.handshake_signature_verified),
                    trust.validation
                );
            }
            if let Some(error) = &info.error {
                let _ = writeln!(out, "  error: {error}");
            }
        }
        Detail::Container { format } => {
            let _ = writeln!(out, "  {format} container (not opened)");
        }
        Detail::Unparsed { note } => {
            let _ = writeln!(out, "  {note}");
        }
    }
}
