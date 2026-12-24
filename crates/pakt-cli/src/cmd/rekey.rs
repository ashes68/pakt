//! CLI adapter for the append-only rekey core (E-M3-05).

use super::{read_password_file, ParsedSecret};
use crate::error::CliError;
use crate::progress::{ProgressMode, ProgressReporter};
use pakt_crypto::identity::decode_public_key_bech32;
use pakt_engine::{
    read_identity_key, read_signing_key, rekey_archive_with_control, CancelToken, RekeyOptions,
    ShredOldSlots,
};
use std::path::Path;
use zeroize::Zeroizing;

pub(crate) const SYNOPSIS: &str = "pakt rekey ARCHIVE -o OUT (--old-plaintext | --old-password-file FILE | --old-identity KEYFILE) (--new-plaintext | --new-password-file FILE | --new-recipient PAKT1... [--new-recipient PAKT1...]) [--sign-key FILE | --drop-signature] [--shred-old-slot --confirm-shred-old-slot] [--progress | --no-progress]";

#[derive(Clone, Copy)]
enum Credential<'a> {
    Plaintext,
    PasswordFile(&'a str),
    Identity(&'a str),
}

impl Credential<'_> {
    fn read(self) -> Result<ParsedSecret, CliError> {
        match self {
            Self::Plaintext => Ok(ParsedSecret::Plaintext),
            Self::PasswordFile(path) => {
                let password = Zeroizing::new(read_password_file(Path::new(path))?);
                if password.is_empty() {
                    return Err(CliError::arg("password file must not be empty"));
                }
                Ok(ParsedSecret::Password(password))
            }
            Self::Identity(path) => Ok(ParsedSecret::Identity(Box::new(read_identity_key(
                Path::new(path),
            )?))),
        }
    }
}

struct Args<'a> {
    archive: &'a Path,
    output: &'a Path,
    old: Credential<'a>,
    new: Option<Credential<'a>>,
    recipients: Vec<&'a str>,
    sign_key: Option<&'a str>,
    drop_signature: bool,
    shred_old_slots: bool,
    progress: Option<bool>,
}

fn set<T>(slot: &mut Option<T>, value: T, error: &'static str) -> Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::arg(error));
    }
    *slot = Some(value);
    Ok(())
}

fn parse(args: &[String]) -> Result<Args<'_>, CliError> {
    let mut archive = None;
    let mut output = None;
    let mut old = None;
    let mut new = None;
    let mut recipients = Vec::new();
    let mut sign_key = None;
    let mut drop_signature = false;
    let mut shred_old_slots = false;
    let mut confirm_shred_old_slots = false;
    let mut progress_flag: Option<bool> = None;
    let mut args = args.iter().map(String::as_str);
    const OLD: &str = "choose exactly one of --old-plaintext, --old-password-file, --old-identity";
    const NEW: &str = "choose exactly one of --new-plaintext, --new-password-file, --new-recipient";
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
                .ok_or_else(|| CliError::arg(format!("missing value for {arg}")))
        };
        match arg {
            "-o" | "--output" => set(&mut output, value()?, "duplicate -o/--output")?,
            "--old-plaintext" => set(&mut old, Credential::Plaintext, OLD)?,
            "--old-password-file" => set(&mut old, Credential::PasswordFile(value()?), OLD)?,
            "--old-identity" => set(&mut old, Credential::Identity(value()?), OLD)?,
            "--new-plaintext" => set(&mut new, Credential::Plaintext, NEW)?,
            "--new-password-file" => set(&mut new, Credential::PasswordFile(value()?), NEW)?,
            "--new-recipient" => recipients.push(value()?),
            "--sign-key" => set(&mut sign_key, value()?, "duplicate --sign-key")?,
            "--drop-signature" if !drop_signature => drop_signature = true,
            "--drop-signature" => return Err(CliError::arg("duplicate --drop-signature")),
            "--shred-old-slot" if !shred_old_slots => shred_old_slots = true,
            "--shred-old-slot" => return Err(CliError::arg("duplicate --shred-old-slot")),
            "--confirm-shred-old-slot" if !confirm_shred_old_slots => {
                confirm_shred_old_slots = true
            }
            "--confirm-shred-old-slot" => {
                return Err(CliError::arg("duplicate --confirm-shred-old-slot"));
            }
            "--progress" => set(
                &mut progress_flag,
                true,
                "duplicate or conflicting --progress/--no-progress",
            )?,
            "--no-progress" => set(
                &mut progress_flag,
                false,
                "duplicate or conflicting --progress/--no-progress",
            )?,
            // Don't echo unrecognized options or unexpected arguments: they
            // could contain a password provided with a non-supported flag.
            other if other.starts_with('-') => return Err(CliError::arg("unknown rekey option")),
            "" => return Err(CliError::arg("empty input archive path")),
            other => set(&mut archive, other, "expected exactly one input archive")?,
        }
    }
    let archive = Path::new(archive.ok_or_else(|| CliError::arg("missing input archive"))?);
    let output = Path::new(output.ok_or_else(|| CliError::arg("missing -o/--output"))?);
    let old = old.ok_or_else(|| CliError::arg(OLD))?;
    if new.is_some() != recipients.is_empty() {
        return Err(CliError::arg(NEW));
    }
    if sign_key.is_some() && drop_signature {
        return Err(CliError::arg("--sign-key conflicts with --drop-signature"));
    }
    if shred_old_slots != confirm_shred_old_slots {
        return Err(CliError::arg(
            "--shred-old-slot and --confirm-shred-old-slot must be used together",
        ));
    }
    Ok(Args {
        archive,
        output,
        old,
        new,
        recipients,
        sign_key,
        drop_signature,
        shred_old_slots,
        progress: progress_flag,
    })
}

pub fn run(args: &[String]) -> Result<(), CliError> {
    run_with_cancel(args, &CancelToken::new())
}

pub fn run_with_cancel(args: &[String], cancel: &CancelToken) -> Result<(), CliError> {
    if matches!(args, [flag] if flag == "-h" || flag == "--help") {
        println!("usage: {SYNOPSIS}");
        println!("Passwords must come from files; PAKT_PASSWORD is not used. Prior slots are kept unless both shred flags are set.");
        println!("Shredding only zeroes historical key slots in OUT; it is not physical erasure and does not prevent rollback.");
        return Ok(());
    }
    let args = parse(args)?;
    if args.archive == args.output {
        return Err(CliError::arg("output must differ from input archive"));
    }
    let old = args.old.read()?;
    let new = match args.new {
        Some(credential) => credential.read()?,
        None => ParsedSecret::RecipientPublicKeys(
            args.recipients
                .iter()
                .map(|text| decode_public_key_bech32(text))
                .collect::<Result<_, _>>()?,
        ),
    };
    let signing_key = args
        .sign_key
        .map(|path| read_signing_key(Path::new(path)))
        .transpose()?;
    let progress_mode = match args.progress {
        Some(true) => ProgressMode::Always,
        Some(false) => ProgressMode::Never,
        None => ProgressMode::Auto,
    };
    let progress = ProgressReporter::new(progress_mode);
    let result = rekey_archive_with_control(
        args.archive,
        args.output,
        old.as_secret(),
        RekeyOptions {
            new_secret: new.as_secret(),
            signing_key: signing_key.as_ref(),
            drop_signature: args.drop_signature,
            shred_old_slots: if args.shred_old_slots {
                ShredOldSlots::Shred
            } else {
                ShredOldSlots::Keep
            },
        },
        progress.control(cancel),
    );
    progress.finish(result.is_ok());
    let summary = result?;
    if args.shred_old_slots {
        eprintln!("warning: irreversible in OUT: zeroing all historical key slots only; the input, backups, snapshots and SSD/COW remnants are not erased. This is not physical erasure and does not prevent rollback to an unshredded copy.");
    }
    if args.drop_signature {
        eprintln!("warning: signature dropped from the new generation");
    }
    println!(
        "rekeyed {} (generation {}, {} bytes)",
        args.output.display(),
        summary.superblock.generation,
        summary.archive_len
    );
    Ok(())
}
