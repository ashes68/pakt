//! CLI adapter for the append-only rekey core (M3-S3c).

use super::{read_identity_file, read_password_file, read_signing_key, ParsedSecret};
use crate::error::CliError;
use crate::fsutil::{ensure_new_output, write_no_replace_stream};
use crate::rekey::{write_rekey_archive, RekeyOptions};
use crate::stream::open_archive_source;
use pakt_crypto::identity::decode_public_key_bech32;
use std::path::Path;
use zeroize::Zeroizing;

pub(crate) const SYNOPSIS: &str = "pakt rekey ARCHIVE -o OUT (--old-plaintext | --old-password-file FILE | --old-identity KEYFILE) (--new-plaintext | --new-password-file FILE | --new-recipient PAKT1... [--new-recipient PAKT1...]) [--sign-key FILE | --drop-signature]";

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
            Self::Identity(path) => Ok(ParsedSecret::Identity(Box::new(read_identity_file(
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
            "--shred-old-slot" | "--confirm-shred-old-slot" => {
                return Err(CliError::arg("old-slot shredding is not supported yet"));
            }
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
    Ok(Args {
        archive,
        output,
        old,
        new,
        recipients,
        sign_key,
        drop_signature,
    })
}

pub fn run(args: &[String]) -> Result<(), CliError> {
    if matches!(args, [flag] if flag == "-h" || flag == "--help") {
        println!("usage: {SYNOPSIS}");
        println!("Passwords must come from files; PAKT_PASSWORD is not used. Prior generations remain accessible with their own credentials.");
        return Ok(());
    }
    let args = parse(args)?;
    if args.archive == args.output {
        return Err(CliError::arg("output must differ from input archive"));
    }
    // Reject every existing directory entry, which also rejects aliases to
    // the input (including hard links) without relying on path spelling.
    ensure_new_output(args.output)?;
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
    let signing_key = args.sign_key.map(read_signing_key).transpose()?;
    let source = open_archive_source(args.archive)?;
    let summary = write_no_replace_stream(args.output, |file| {
        Ok(write_rekey_archive(
            &source,
            source.len(),
            old.as_secret(),
            RekeyOptions {
                new_secret: new.as_secret(),
                signing_key: signing_key.as_ref(),
                drop_signature: args.drop_signature,
            },
            file,
        )?)
    })?;
    if args.drop_signature {
        eprintln!(
            "warning: signature dropped from the new generation; prior generations are unchanged"
        );
    }
    println!(
        "rekeyed {} (generation {}, {} bytes)",
        args.output.display(),
        summary.superblock.generation,
        summary.archive_len
    );
    Ok(())
}
