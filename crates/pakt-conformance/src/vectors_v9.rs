//! E-M3-05 golden vectors. Fixed identities, salts and wrapping randomness
//! belong to public fixtures only. The production rekey API has no RNG override.

use crate::hexutil;
use crate::vectors::{sha256_hex, VectorFile};
use pakt_crypto::hash::{blake3_hash, sb_mac};
use pakt_crypto::identity::{Identity, PUBLIC_KEY_LEN};
use pakt_crypto::keyslot::{wrap_recipient_slot_deterministic, RECIPIENT_SLOT_LABEL};
use pakt_crypto::signature::SigningKeyPair;
use pakt_engine::archive::{M1PackOptions, Secret};
use pakt_engine::fec_writer::FecParams;
use pakt_engine::source::MemorySource;
use pakt_engine::stream::{
    verify_archive_source_full, M1ArchivePlan, M1StreamEntry, M1StreamMeta, M1StreamingArchive,
    StreamError, VerifiedSummary,
};
use pakt_engine::{write_rekey_archive, EngineError, RekeyOptions, ShredOldSlots};
use pakt_spec::consts::{BRICK_DIR_ENTRY_LEN, SUPERBLOCK_MAC_COVERED_LEN, SUPERBLOCK_TAIL_LEN};
use pakt_spec::error::{ErrorCode, PaktError};
use pakt_spec::superblock::{select_from_tail, Superblock, SB_FLAG_FEC};
use std::ops::Range;

const PASSWORD: &str = "pakt-v9-public-fixture";
const WRONG_PASSWORD: &str = "pakt-v9-wrong-fixture";
const DEK: [u8; 32] = [0x97; 32];
const UUID: [u8; 16] = [0x91; 16];
const FRAME_LIMIT: u32 = 1024;
const PLAIN: Secret<'static> = Secret::Plaintext;

fn require(ok: bool, context: &'static str) -> Result<(), PaktError> {
    if ok {
        Ok(())
    } else {
        Err(PaktError::new(ErrorCode::Format, context))
    }
}

fn stream_err(err: StreamError) -> PaktError {
    match err {
        StreamError::Pakt(err) => err,
        StreamError::Io(_) => PaktError::new(ErrorCode::Format, "unexpected v9 fixture I/O"),
    }
}

fn engine_err(err: EngineError) -> PaktError {
    match err {
        EngineError::Pakt(err) => err,
        EngineError::Arg(_) => PaktError::new(ErrorCode::Arg, "v9 fixture argument rejection"),
        EngineError::Io { .. } => PaktError::new(ErrorCode::Format, "unexpected v9 fixture I/O"),
        EngineError::Cancelled => {
            PaktError::new(ErrorCode::Arg, "unexpected v9 fixture cancellation")
        }
    }
}

fn fixture(
    secret: Secret<'_>,
    signer: Option<&SigningKeyPair>,
    fec: bool,
) -> Result<Vec<u8>, PaktError> {
    let entries: Vec<_> = (0..if fec { 4 } else { 1 })
        .map(|i| M1StreamEntry {
            path: format!("v9-{i}.bin"),
            kind: 1,
            size: u64::from(FRAME_LIMIT),
            mode: 0o644,
            mtime_ns: 0,
        })
        .collect();
    let mut writer = M1StreamingArchive::new_with_plan(
        Vec::new(),
        &entries,
        &M1PackOptions {
            pad_unit: 1024,
            max_frame_raw: FRAME_LIMIT,
            ..M1PackOptions::default()
        },
        M1StreamMeta {
            created_ns: 0,
            uuid: UUID,
            salt: [0x92; 32],
            dek: &DEK,
            secret,
            signing_key: signer,
        },
        M1ArchivePlan {
            fec: if fec {
                Some(FecParams::new(4, 2)?)
            } else {
                None
            },
            ..M1ArchivePlan::default()
        },
    )?;
    for i in 0..entries.len() {
        writer.begin_file(i).map_err(stream_err)?;
        writer
            .push_file_chunk(&[b'A' + i as u8; FRAME_LIMIT as usize])
            .map_err(stream_err)?;
        writer.end_file().map_err(stream_err)?;
    }
    Ok(writer.finish().map_err(stream_err)?.0)
}

fn verify(bytes: &[u8], secret: Secret<'_>) -> Result<VerifiedSummary, PaktError> {
    verify_archive_source_full(&MemorySource::new(bytes), bytes.len() as u64, secret, None)
}

fn sb(bytes: &[u8]) -> Result<Superblock, PaktError> {
    Ok(select_from_tail(&bytes[bytes.len() - SUPERBLOCK_TAIL_LEN..])?.superblock)
}

fn slots(bytes: &[u8], block: Superblock) -> Range<usize> {
    block.key_slots_offset as usize..if block.signature_offset != 0 {
        block.signature_offset as usize
    } else {
        bytes.len() - SUPERBLOCK_TAIL_LEN
    }
}

fn write_rotation(
    input: &[u8],
    old_secret: Secret<'_>,
    options: RekeyOptions<'_>,
    output: &mut Vec<u8>,
) -> Result<Superblock, PaktError> {
    let written = write_rekey_archive(
        &MemorySource::new(input),
        input.len() as u64,
        old_secret,
        options,
        output,
    )
    .map_err(engine_err)?;
    require(
        written.archive_len == output.len() as u64,
        "v9 output length",
    )?;
    Ok(written.superblock)
}

fn plain_rotation(
    input: &[u8],
    signer: Option<&SigningKeyPair>,
    drop_signature: bool,
) -> Result<Vec<u8>, PaktError> {
    let mut out = Vec::new();
    let written = write_rotation(
        input,
        PLAIN,
        RekeyOptions {
            new_secret: PLAIN,
            signing_key: signer,
            drop_signature,
            shred_old_slots: ShredOldSlots::Keep,
        },
        &mut out,
    )?;
    let result = verify(&out, PLAIN)?;
    require(
        result.superblock == written
            && result.signature_fingerprint == signer.map(SigningKeyPair::fingerprint),
        "v9 plain verification",
    )?;
    compare_rotation(input, &out, &[])?;
    Ok(out)
}

struct Recipient {
    seed: u8,
    identity: Identity,
    public: [u8; PUBLIC_KEY_LEN],
}

impl Recipient {
    fn new(seed: u8) -> Result<Self, PaktError> {
        let identity = Identity::from_seeds(&[seed; 32], &[seed + 1; 64])?;
        let public = identity.public_key_bytes()?;
        Ok(Self {
            seed,
            identity,
            public,
        })
    }
}

fn recipient_rotation(
    input: &[u8],
    old_secret: Secret<'_>,
    recipients: &[&Recipient],
    cleared: &[Range<usize>],
) -> Result<Vec<u8>, PaktError> {
    let mut output = Vec::new();
    let keys: Vec<_> = recipients.iter().map(|r| r.public).collect();
    let mut block = write_rotation(
        input,
        old_secret,
        RekeyOptions {
            new_secret: Secret::RecipientPublicKeys(&keys),
            signing_key: None,
            drop_signature: false,
            shred_old_slots: if cleared.is_empty() {
                ShredOldSlots::Keep
            } else {
                ShredOldSlots::Shred
            },
        },
        &mut output,
    )?;
    // Establish that the real writer produced openable slots before replacing
    // only the random test material and its dependent hash/MAC/double tail.
    for r in recipients {
        require(
            verify(&output, Secret::Identity(&r.identity))?.superblock == block,
            "v9 production recipient verification",
        )?;
    }
    let mut fixed = Vec::new();
    for r in recipients {
        fixed.extend(wrap_recipient_slot_deterministic(
            &DEK,
            &r.public,
            RECIPIENT_SLOT_LABEL,
            &[r.seed + 2; 32],
            &[r.seed + 3; 32],
        )?);
    }
    let range = slots(&output, block);
    require(
        range.len() == fixed.len(),
        "v9 fixed recipient region length",
    )?;
    output[range].copy_from_slice(&fixed);
    block.key_slots_hash = blake3_hash(&fixed);
    block.sb_mac = sb_mac(&DEK, &block.to_bytes()?[..SUPERBLOCK_MAC_COVERED_LEN])?;
    let primary = output.len() - SUPERBLOCK_TAIL_LEN;
    let encoded = block.to_bytes()?;
    let (primary, mirror) = output[primary..].split_at_mut(encoded.len());
    primary.copy_from_slice(&encoded);
    mirror.copy_from_slice(&encoded);
    for r in recipients {
        verify(&output, Secret::Identity(&r.identity))?;
    }
    compare_rotation(input, &output, cleared)?;
    Ok(output)
}

fn compare_rotation(
    input: &[u8],
    output: &[u8],
    cleared: &[Range<usize>],
) -> Result<(), PaktError> {
    let mut expected = input.to_vec();
    for range in cleared {
        expected[range.clone()].fill(0);
    }
    let old = sb(input)?;
    let new = sb(output)?;
    require(
        output.starts_with(&expected),
        "v9 prefix bytes outside cleared slots",
    )?;
    let old_metadata = old.brick_dir_offset as usize..old.key_slots_offset as usize;
    let new_metadata = new.brick_dir_offset as usize..new.key_slots_offset as usize;
    require(
        new.generation == old.generation + 1
            && new.prev_superblock as usize == input.len() - SUPERBLOCK_TAIL_LEN
            && new_metadata.start == input.len()
            && input[old_metadata] == output[new_metadata]
            && new.merkle_root == old.merkle_root
            && new.manifest_brick == old.manifest_brick
            && new.manifest_brick_count == old.manifest_brick_count,
        "v9 append layout and preserved metadata",
    )
}

fn vector(name: &'static str, id: &str, bytes: &[u8]) -> VectorFile {
    VectorFile { name, contents: format!(
        "{{\n  \"vector\": \"{id}\",\n  \"archive_len\": {},\n  \"archive_sha256\": \"{}\",\n  \"archive_hex\": \"{}\"\n}}\n",
        bytes.len(), sha256_hex(bytes), hexutil::encode(bytes),
    ) }
}

fn rejected(
    result: Result<VerifiedSummary, PaktError>,
    expected: ErrorCode,
) -> Result<(), PaktError> {
    require(
        matches!(result, Err(e) if e.code == expected),
        "v9 verification rejection code",
    )
}

fn reject_rekey(
    bytes: &[u8],
    old: Secret<'_>,
    new: Secret<'_>,
    shred: bool,
    code: ErrorCode,
) -> Result<(), PaktError> {
    let mut output = b"not written".to_vec();
    let result = write_rotation(
        bytes,
        old,
        RekeyOptions {
            new_secret: new,
            signing_key: None,
            drop_signature: false,
            shred_old_slots: if shred {
                ShredOldSlots::Shred
            } else {
                ShredOldSlots::Keep
            },
        },
        &mut output,
    );
    require(
        matches!(result, Err(e) if e.code == code) && output == b"not written",
        "v9 rekey rejection and no write",
    )
}

fn patch_fixture(input: &[u8], offsets: &[usize]) -> Vec<u8> {
    let mut bytes = input.to_vec();
    for &offset in offsets {
        bytes[offset] ^= 1;
    }
    bytes
}

fn negative_vector(
    plain: &[u8],
    first: &[u8],
    second: &[u8],
    third: &[u8],
    recipients: &[Recipient; 3],
) -> Result<VectorFile, PaktError> {
    let old_primary = first.len() - SUPERBLOCK_TAIL_LEN;
    let magic = [old_primary + 504, old_primary + 1016];
    let deep_slot = [slots(first, sb(first)?).start + 60];
    let current = Secret::Identity(&recipients[2].identity);
    let second_keys = [recipients[0].public, recipients[1].public];
    let protection = Secret::RecipientPublicKeys(&second_keys);
    reject_rekey(plain, PLAIN, protection, false, ErrorCode::Arg)?;
    reject_rekey(
        first,
        Secret::Password(WRONG_PASSWORD),
        protection,
        false,
        ErrorCode::UnlockFailed,
    )?;
    reject_rekey(
        &patch_fixture(third, &magic),
        current,
        protection,
        true,
        ErrorCode::Magic,
    )?;
    reject_rekey(
        &patch_fixture(third, &deep_slot),
        current,
        protection,
        true,
        ErrorCode::HashMismatch,
    )?;
    let error = pakt_cli::cli::run(
        &[
            "rekey",
            "in.pakt",
            "-o",
            "out.pakt",
            "--old-plaintext",
            "--new-plaintext",
            "--shred-old-slot",
        ]
        .map(str::to_owned),
    )
    .unwrap_err();
    require(
        error.exit_code == 2 && error.message.starts_with("E_ARG:"),
        "v9 missing confirmation error",
    )?;
    require(second.starts_with(first), "v9 second prefix")?;
    let mut lines = Vec::new();
    for (case, code, flips) in [
        ("missing_confirmation", ErrorCode::Arg, &[][..]),
        ("protection_mode_change", ErrorCode::Arg, &[][..]),
        ("wrong_password", ErrorCode::UnlockFailed, &[][..]),
        ("deep_trailer_magic", ErrorCode::Magic, &magic[..]),
        ("deep_slot_hash", ErrorCode::HashMismatch, &deep_slot[..]),
    ] {
        let exit = if code == ErrorCode::Arg {
            2
        } else {
            code.code()
        };
        let flips = flips
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("    {{\"case\": \"{case}\", \"error\": \"{}\", \"code\": {}, \"exit\": {exit}, \"xor_one_offsets\": [{flips}]}}", code.name(), code.code()));
    }
    Ok(VectorFile {
        name: "v906_negative.json",
        contents: format!(
            "{{\n  \"vector\": \"V9.06\",\n  \"cases\": [\n{}\n  ]\n}}\n",
            lines.join(",\n")
        ),
    })
}

pub fn build_v9_vector_files() -> Result<Vec<VectorFile>, PaktError> {
    let plain = fixture(PLAIN, None, false)?;
    let basic = plain_rotation(&plain, None, false)?;
    let old = Secret::Password(PASSWORD);
    let first = fixture(old, None, false)?;
    let recipients = [
        Recipient::new(0x11)?,
        Recipient::new(0x21)?,
        Recipient::new(0x31)?,
    ];
    let [a, b, c] = &recipients;
    let second = recipient_rotation(&first, old, &[a, b], &[])?;
    let third = recipient_rotation(&second, Secret::Identity(&b.identity), &[c], &[])?;
    let ranges = [slots(&first, sb(&first)?), slots(&second, sb(&second)?)];
    let shredded = recipient_rotation(&second, Secret::Identity(&b.identity), &[c], &ranges)?;
    verify(&third[..first.len()], old)?;
    verify(&third[..second.len()], Secret::Identity(&a.identity))?;
    rejected(verify(&second, old), ErrorCode::UnlockFailed)?;
    rejected(
        verify(&third, Secret::Identity(&b.identity)),
        ErrorCode::UnlockFailed,
    )?;
    rejected(verify(&shredded[..first.len()], old), ErrorCode::Format)?;
    rejected(
        verify(&shredded[..second.len()], Secret::Identity(&a.identity)),
        ErrorCode::Format,
    )?;
    let signer_a = SigningKeyPair::from_seeds(&[0xa1; 32], &[0xa2; 32]);
    let signer_b = SigningKeyPair::from_seeds(&[0xb1; 32], &[0xb2; 32]);
    let signed = fixture(PLAIN, Some(&signer_a), false)?;
    require(
        verify(&signed, PLAIN)?.signature_fingerprint == Some(signer_a.fingerprint()),
        "v9 source signature",
    )?;
    let resigned = plain_rotation(&signed, Some(&signer_b), false)?;
    let dropped = plain_rotation(&signed, None, true)?;
    let fec = plain_rotation(&fixture(PLAIN, None, true)?, None, false)?;
    require(
        sb(&fec)?.flags & SB_FLAG_FEC != 0 && sb(&fec)?.fec_table_len > 0,
        "v9 must exercise FEC",
    )?;
    require(
        sb(&fec)?.brick_dir_offset - sb(&fec)?.prev_superblock == SUPERBLOCK_TAIL_LEN as u64
            && sb(&fec)?.fec_table_offset - sb(&fec)?.brick_dir_offset
                == sb(&fec)?.total_bricks * BRICK_DIR_ENTRY_LEN as u64,
        "v9 FEC layout",
    )?;
    Ok(vec![
        vector("v900_plain_rekey.json", "V9.00", &basic),
        vector("v901_recipient_history.json", "V9.01", &third),
        vector("v902_shredded_history.json", "V9.02", &shredded),
        vector("v903_resigned.json", "V9.03", &resigned),
        vector("v904_dropped_signature.json", "V9.04", &dropped),
        vector("v905_fec_rekey.json", "V9.05", &fec),
        negative_vector(&plain, &first, &second, &third, &recipients)?,
    ])
}
