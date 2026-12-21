//! `nexusq vault` — vault management.

use nexusq_core::vault::{Vault, VaultCipher};
use serde_json::json;

use crate::GlobalOptions;
use crate::cli::{
    VaultAttachAuditArgs, VaultCipherArg, VaultCommand, VaultCreateArgs, VaultMigrateArgs,
    VaultStatusArgs,
};
use crate::error::CliError;
use crate::output::Output;
use crate::passwords;

use super::mutate_vault;

/// Runs a `vault` subcommand.
pub fn run(command: VaultCommand, global: &GlobalOptions) -> Result<(), CliError> {
    match command {
        VaultCommand::Create(args) => create(args, global),
        VaultCommand::Status(args) => status(args, global),
        VaultCommand::AttachAudit(args) => attach_audit(args, global),
        VaultCommand::Migrate(args) => migrate(args, global),
    }
}

fn create(args: VaultCreateArgs, global: &GlobalOptions) -> Result<(), CliError> {
    let password = passwords::read_new(args.password_file.as_deref(), "New vault password: ")?;
    let vault = Vault::create(&args.path, &password, args.label.clone())?;

    let path = vault.path().display().to_string();
    let label = args.label.as_deref().unwrap_or("(none)");

    let human = format!("Vault created at {path}\nLabel: {label}");
    let json = json!({
        "path": path,
        "label": args.label,
        "status": "created",
    });

    if !global.quiet {
        println!("{}", Output::new(human, json).render(global.output));
    }
    Ok(())
}

fn status(args: VaultStatusArgs, global: &GlobalOptions) -> Result<(), CliError> {
    let vault = Vault::open(&args.path)?;
    let header = vault.header();
    let kdf = header.kdf;

    let path = args.path.display().to_string();
    let human = format!(
        "Path:    {path}\n\
         Format:  v{}\n\
         Cipher:  {}\n\
         KDF:     {} ({} MiB, {} iterations, parallelism {})\n\
         Salt:    {} bytes\n\
         State:   locked",
        header.version,
        header.cipher().as_str(),
        kdf.algorithm.as_str(),
        kdf.memory_kib / 1024,
        kdf.iterations,
        kdf.parallelism,
        header.salt.len(),
    );

    let json = json!({
        "path": path,
        "format_version": header.version,
        "cipher": header.cipher().as_str(),
        "flags": header.flags,
        "kdf": {
            "algorithm": kdf.algorithm.as_str(),
            "memory_kib": kdf.memory_kib,
            "iterations": kdf.iterations,
            "parallelism": kdf.parallelism,
            "output_len": kdf.output_len,
        },
        "salt_len": header.salt.len(),
        "state": "locked",
    });

    if !global.quiet {
        println!("{}", Output::new(human, json).render(global.output));
    }
    Ok(())
}

fn attach_audit(args: VaultAttachAuditArgs, global: &GlobalOptions) -> Result<(), CliError> {
    let audit_dir = args.audit_dir.clone();
    mutate_vault(&args.vault, args.password_file.as_deref(), |session| {
        session.set_audit_dir(&audit_dir).map_err(CliError::from)
    })?;

    let human = format!(
        "Audit log attached\nVault:     {}\nDirectory: {}",
        args.vault.display(),
        args.audit_dir.display(),
    );
    let json = json!({
        "vault": args.vault.to_string_lossy(),
        "audit_dir": args.audit_dir.to_string_lossy(),
    });

    if !global.quiet {
        println!("{}", Output::new(human, json).render(global.output));
    }
    Ok(())
}

fn migrate(args: VaultMigrateArgs, global: &GlobalOptions) -> Result<(), CliError> {
    let target = match args.cipher {
        VaultCipherArg::Aes256Gcm => VaultCipher::Aes256Gcm,
        VaultCipherArg::ChaCha20Poly1305 => VaultCipher::ChaCha20Poly1305,
    };
    let report = mutate_vault(&args.path, args.password_file.as_deref(), |session| {
        session.migrate_cipher(target).map_err(CliError::from)
    })?;
    let human = format!(
        "Vault cipher migration {}\nVault:    {}\nPrevious: {}\nCurrent:  {}",
        if report.changed {
            "complete"
        } else {
            "not needed"
        },
        args.path.display(),
        report.from.as_str(),
        report.to.as_str(),
    );
    let json = json!({
        "vault": args.path.to_string_lossy(),
        "previous_cipher": report.from.as_str(),
        "cipher": report.to.as_str(),
        "changed": report.changed,
    });
    if !global.quiet {
        println!("{}", Output::new(human, json).render(global.output));
    }
    Ok(())
}
