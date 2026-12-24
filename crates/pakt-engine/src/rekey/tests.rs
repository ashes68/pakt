use super::*;
use crate::archive::M1PackOptions;
use crate::fec_writer::FecParams;
use crate::source::MemorySource;
use crate::stream::{
    verify_archive_source_with_options_unlocked, M1ArchivePlan, M1StreamEntry, M1StreamMeta,
    M1StreamingArchive, VerifiedSummary,
};
use pakt_crypto::identity::Identity;
use pakt_crypto::keyslot::unwrap_recipient_slot;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

fn fixture(secret: Secret<'_>, signer: Option<&SigningKeyPair>, fec: bool) -> Vec<u8> {
    let entries: Vec<_> = (0..4)
        .map(|i| M1StreamEntry {
            path: format!("f{i}.bin"),
            kind: 1,
            size: 50,
            mode: 0o644,
            mtime_ns: 0,
        })
        .collect();
    let mut archive = M1StreamingArchive::new_with_plan(
        Vec::new(),
        &entries,
        &M1PackOptions {
            max_frame_raw: if fec {
                50
            } else {
                crate::archive::M1_MAX_FRAME_RAW
            },
            codec: if fec {
                crate::codec::M1Codec::PaktLz
            } else {
                crate::codec::M1Codec::Store
            },
            ..M1PackOptions::default()
        },
        M1StreamMeta {
            created_ns: 0,
            uuid: [0x31; 16],
            salt: [0x42; 32],
            dek: &[0x53; 32],
            secret,
            signing_key: signer,
        },
        M1ArchivePlan {
            dictionary: if fec { Some(vec![0x41; 32]) } else { None },
            solid_members: if fec { (0..4).collect() } else { Vec::new() },
            fec: if fec {
                Some(FecParams::new(4, 2).unwrap())
            } else {
                None
            },
        },
    )
    .unwrap();
    for i in 0..4 {
        archive.begin_file(i).unwrap();
        archive.push_file_chunk(&[b'A' + i as u8; 50]).unwrap();
        archive.end_file().unwrap();
    }
    archive.finish().unwrap().0
}

fn verify(
    bytes: &[u8],
    secret: Secret<'_>,
) -> Result<(VerifiedSummary, Zeroizing<[u8; 32]>), PaktError> {
    verify_archive_source_with_options_unlocked(
        &MemorySource::new(bytes),
        bytes.len() as u64,
        secret,
        None,
        ReadOptions::sequential(),
    )
}

fn rotate(
    bytes: &[u8],
    old: Secret<'_>,
    new: Secret<'_>,
    signer: Option<&SigningKeyPair>,
    drop_signature: bool,
) -> (Vec<u8>, RekeySummary) {
    let mut out = Vec::new();
    let summary = write_rekey_archive(
        &MemorySource::new(bytes),
        bytes.len() as u64,
        old,
        RekeyOptions {
            new_secret: new,
            signing_key: signer,
            drop_signature,
            shred_old_slots: ShredOldSlots::Keep,
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(summary.archive_len, out.len() as u64);
    assert_eq!(&out[..bytes.len()], bytes);
    assert_eq!(
        &out[out.len() - 1024..out.len() - 512],
        &out[out.len() - 512..]
    );
    (out, summary)
}

fn fails(
    bytes: &[u8],
    old: Secret<'_>,
    new: Secret<'_>,
    signer: Option<&SigningKeyPair>,
    drop_signature: bool,
    expected: ErrorCode,
) {
    let mut out = b"unchanged".to_vec();
    let result = write_rekey_archive(
        &MemorySource::new(bytes),
        bytes.len() as u64,
        old,
        RekeyOptions {
            new_secret: new,
            signing_key: signer,
            drop_signature,
            shred_old_slots: ShredOldSlots::Keep,
        },
        &mut out,
    );
    match result.unwrap_err() {
        EngineError::Pakt(error) => assert_eq!(error.code, expected),
        other => panic!("unexpected error {other:?}"),
    }
    assert_eq!(out, b"unchanged");
}

#[test]
fn plaintext_generations_preserve_full_prefix_directory_and_manifest() {
    let first = crate::testutil::build_m1_fixture(true).unwrap().bytes;
    let mut current = first.clone();
    let initial = verify(&current, Secret::Plaintext).unwrap().0;
    for generation in 2..=3 {
        let old_len = current.len();
        let (next, written) = rotate(&current, Secret::Plaintext, Secret::Plaintext, None, false);
        let (summary, dek) = verify(&next, Secret::Plaintext).unwrap();
        let sb = summary.superblock;
        assert_eq!(sb, written.superblock);
        assert_eq!(sb.generation, generation);
        assert_eq!(sb.prev_superblock, old_len as u64 - 1024);
        assert_eq!(sb.brick_dir_offset, old_len as u64);
        assert_eq!(sb.merkle_root, initial.superblock.merkle_root);
        assert_eq!(sb.total_bricks, initial.superblock.total_bricks);
        assert_eq!(sb.manifest_brick, initial.superblock.manifest_brick);
        assert_eq!(
            sb.manifest_brick_count,
            initial.superblock.manifest_brick_count
        );
        assert_eq!(
            sb.max_decoder_mem_kib,
            initial.superblock.max_decoder_mem_kib
        );
        assert_eq!(sb.max_frame_raw, initial.superblock.max_frame_raw);
        assert_eq!(*dek, [0u8; 32]);
        let len = sb.total_bricks as usize * BRICK_DIR_ENTRY_LEN;
        let old_dir = initial.superblock.brick_dir_offset as usize;
        assert_eq!(
            &next[old_len..old_len + len],
            &first[old_dir..old_dir + len]
        );
        verify(&next[..old_len], Secret::Plaintext).unwrap();
        current = next;
    }
    verify(&current[..first.len()], Secret::Plaintext).unwrap();
}

#[test]
fn password_rotation_preserves_dek_and_older_credentials_only_open_history() {
    let first = fixture(Secret::Password("old password"), None, false);
    let old_sb = verify(&first, Secret::Password("old password"))
        .unwrap()
        .0
        .superblock;
    let (second, _) = rotate(
        &first,
        Secret::Password("old password"),
        Secret::Password("new password"),
        None,
        false,
    );
    let (verified, dek) = verify(&second, Secret::Password("new password")).unwrap();
    assert_eq!(*dek, [0x53; 32]);
    assert_eq!(
        verify(&second, Secret::Password("old password"))
            .unwrap_err()
            .code,
        ErrorCode::UnlockFailed
    );
    verify(&second[..first.len()], Secret::Password("old password")).unwrap();
    let slots = &second[verified.superblock.key_slots_offset as usize..second.len() - 1024];
    let (slot, used) = KeySlot::decode(slots).unwrap();
    assert_eq!(used, slots.len());
    assert_eq!(
        (slot.argon2_m_kib, slot.argon2_t, slot.argon2_p),
        (262_144, 4, 2)
    );
    let old_slots = &first[old_sb.key_slots_offset as usize..first.len() - 1024];
    assert_ne!(slot.salt, KeySlot::decode(old_slots).unwrap().0.salt);
    let (third, _) = rotate(
        &second,
        Secret::Password("new password"),
        Secret::Password("third password"),
        None,
        false,
    );
    verify(&third, Secret::Password("third password")).unwrap();
    verify(&third[..second.len()], Secret::Password("new password")).unwrap();
    verify(&third[..first.len()], Secret::Password("old password")).unwrap();
}

#[test]
fn recipient_rotation_checks_every_new_slot_and_password_interoperation() {
    let alice = Identity::from_seeds(&[1; 32], &[2; 64]).unwrap();
    let bob = Identity::from_seeds(&[3; 32], &[4; 64]).unwrap();
    let carol = Identity::from_seeds(&[5; 32], &[6; 64]).unwrap();
    let first = fixture(
        Secret::RecipientPublicKeys(&[alice.public_key_bytes().unwrap()]),
        None,
        false,
    );
    let keys = [
        bob.public_key_bytes().unwrap(),
        carol.public_key_bytes().unwrap(),
    ];
    let (second, info) = rotate(
        &first,
        Secret::Identity(&alice),
        Secret::RecipientPublicKeys(&keys),
        None,
        false,
    );
    assert_eq!(info.superblock.key_slot_count, 2);
    let mut slots = &second[info.superblock.key_slots_offset as usize..second.len() - 1024];
    for identity in [&bob, &carol] {
        let (slot, used) = KeySlot::decode(slots).unwrap();
        let readback = Zeroizing::new(unwrap_recipient_slot(&slot, identity).unwrap());
        assert_eq!(*readback, [0x53; 32]);
        verify(&second, Secret::Identity(identity)).unwrap();
        slots = &slots[used..];
    }
    assert!(slots.is_empty());
    assert_eq!(
        verify(&second, Secret::Identity(&alice)).unwrap_err().code,
        ErrorCode::UnlockFailed
    );
    verify(&second[..first.len()], Secret::Identity(&alice)).unwrap();
    let (third, _) = rotate(
        &second,
        Secret::Identity(&bob),
        Secret::Password("rotated password"),
        None,
        false,
    );
    verify(&third, Secret::Password("rotated password")).unwrap();
    let (fourth, _) = rotate(
        &third,
        Secret::Password("rotated password"),
        Secret::RecipientPublicKeys(&keys),
        None,
        false,
    );
    verify(&fourth, Secret::Identity(&carol)).unwrap();
}

#[test]
fn signatures_are_added_replaced_or_explicitly_dropped_with_fec_preserved() {
    let key_a = SigningKeyPair::from_seeds(&[7; 32], &[8; 32]);
    let key_b = SigningKeyPair::from_seeds(&[9; 32], &[10; 32]);
    let first = fixture(Secret::Plaintext, None, true);
    let original = verify(&first, Secret::Plaintext).unwrap().0.superblock;
    let table = &first[original.fec_table_offset as usize..original.key_slots_offset as usize];
    let (second, _) = rotate(
        &first,
        Secret::Plaintext,
        Secret::Plaintext,
        Some(&key_a),
        false,
    );
    let verified = verify(&second, Secret::Plaintext).unwrap().0;
    assert_eq!(verified.signature_fingerprint, Some(key_a.fingerprint()));
    let (third, _) = rotate(
        &second,
        Secret::Plaintext,
        Secret::Plaintext,
        Some(&key_b),
        false,
    );
    let verified = verify(&third, Secret::Plaintext).unwrap().0;
    assert_eq!(verified.signature_fingerprint, Some(key_b.fingerprint()));
    let (fourth, info) = rotate(&third, Secret::Plaintext, Secret::Plaintext, None, true);
    let verified = verify(&fourth, Secret::Plaintext).unwrap().0;
    assert_eq!(verified.signature_fingerprint, None);
    assert_eq!(verified.superblock.flags, SB_FLAG_FEC | SB_FLAG_PLAINTEXT);
    assert_eq!(info.superblock.signature_offset, 0);
    assert_eq!(info.superblock.signature_len, 0);
    assert_eq!(info.superblock.fec_table_hash, original.fec_table_hash);
    assert_eq!(
        &fourth
            [info.superblock.fec_table_offset as usize..info.superblock.key_slots_offset as usize],
        table
    );
    verify(&fourth[..second.len()], Secret::Plaintext).unwrap();
    verify(&fourth[..third.len()], Secret::Plaintext).unwrap();
}

#[test]
fn invalid_credentials_modes_and_signature_options_fail_before_writing() {
    let plain = fixture(Secret::Plaintext, None, false);
    let signer = SigningKeyPair::from_seeds(&[7; 32], &[8; 32]);
    fails(
        &plain,
        Secret::Password("wrong"),
        Secret::Plaintext,
        None,
        false,
        ErrorCode::UnlockFailed,
    );
    fails(
        &plain,
        Secret::Plaintext,
        Secret::Password("new"),
        None,
        false,
        ErrorCode::Arg,
    );
    fails(
        &plain,
        Secret::Plaintext,
        Secret::Plaintext,
        None,
        true,
        ErrorCode::Arg,
    );
    let signed = fixture(Secret::Plaintext, Some(&signer), false);
    fails(
        &signed,
        Secret::Plaintext,
        Secret::Plaintext,
        None,
        false,
        ErrorCode::Arg,
    );
    fails(
        &signed,
        Secret::Plaintext,
        Secret::Plaintext,
        Some(&signer),
        true,
        ErrorCode::Arg,
    );
    let identity = Identity::from_seeds(&[1; 32], &[2; 64]).unwrap();
    let encrypted = fixture(
        Secret::RecipientPublicKeys(&[identity.public_key_bytes().unwrap()]),
        None,
        false,
    );
    fails(
        &encrypted,
        Secret::Identity(&identity),
        Secret::Plaintext,
        None,
        false,
        ErrorCode::Arg,
    );
    fails(
        &encrypted,
        Secret::Identity(&identity),
        Secret::Identity(&identity),
        None,
        false,
        ErrorCode::Arg,
    );
    fails(
        &encrypted,
        Secret::Identity(&identity),
        Secret::Password(""),
        None,
        false,
        ErrorCode::Arg,
    );
    fails(
        &encrypted,
        Secret::Identity(&identity),
        Secret::RecipientPublicKeys(&[]),
        None,
        false,
        ErrorCode::Arg,
    );
    let too_many = vec![identity.public_key_bytes().unwrap(); 64];
    fails(
        &encrypted,
        Secret::Identity(&identity),
        Secret::RecipientPublicKeys(&too_many),
        None,
        false,
        ErrorCode::Format,
    );
}

#[test]
fn source_validation_rejects_hash_mac_signature_and_brick_damage_before_writing() {
    let first = fixture(Secret::Plaintext, None, false);
    let sb = verify(&first, Secret::Plaintext).unwrap().0.superblock;
    for (offset, code) in [
        (sb.brick_dir_offset as usize, ErrorCode::HashMismatch),
        (first.len() - 1024 + 240, ErrorCode::SbMac),
        (16, ErrorCode::BrickAuth),
    ] {
        let mut bad = first.clone();
        bad[offset] ^= 1;
        if code == ErrorCode::SbMac {
            bad[offset + 512] ^= 1;
        }
        fails(
            &bad,
            Secret::Plaintext,
            Secret::Plaintext,
            None,
            false,
            code,
        );
    }
    let key = SigningKeyPair::from_seeds(&[7; 32], &[8; 32]);
    let mut signed = fixture(Secret::Plaintext, Some(&key), false);
    let sb = verify(&signed, Secret::Plaintext).unwrap().0.superblock;
    signed[sb.signature_offset as usize + 42] ^= 1;
    fails(
        &signed,
        Secret::Plaintext,
        Secret::Plaintext,
        Some(&key),
        false,
        ErrorCode::Signature,
    );
    let mut fec = fixture(Secret::Plaintext, None, true);
    let sb = verify(&fec, Secret::Plaintext).unwrap().0.superblock;
    fec[sb.fec_table_offset as usize + 4] ^= 1;
    fails(
        &fec,
        Secret::Plaintext,
        Secret::Plaintext,
        None,
        false,
        ErrorCode::HashMismatch,
    );
}

#[test]
fn mirror_only_source_can_append_without_modifying_damaged_history() {
    let original = fixture(Secret::Plaintext, None, false);
    for offset in [48usize, 100, 504] {
        let mut first = original.clone();
        let pos = first.len() - 1024 + offset;
        first[pos] ^= 1;
        assert!(verify(&first, Secret::Plaintext).unwrap().0.used_mirror);
        let (second, info) = rotate(&first, Secret::Plaintext, Secret::Plaintext, None, false);
        assert_eq!(info.superblock.prev_superblock, first.len() as u64 - 1024);
        verify(&second, Secret::Plaintext).unwrap();
        let (third, _) = rotate(&second, Secret::Plaintext, Secret::Plaintext, None, false);
        verify(&third, Secret::Plaintext).unwrap();
        assert!(
            verify(&third[..first.len()], Secret::Plaintext)
                .unwrap()
                .0
                .used_mirror
        );
    }
}

#[test]
fn broken_previous_generation_returns_original_error_before_writing() {
    let first = fixture(Secret::Plaintext, None, false);
    let (second, _) = rotate(&first, Secret::Plaintext, Secret::Plaintext, None, false);
    for (offset, code) in [
        (504, ErrorCode::Magic),
        (8, ErrorCode::Version),
        (48, ErrorCode::Format),
    ] {
        let mut bad = second.clone();
        let start = first.len() - 1024;
        bad[start + offset] ^= 1;
        bad[start + 512 + offset] ^= 1;
        fails(
            &bad,
            Secret::Plaintext,
            Secret::Plaintext,
            None,
            false,
            code,
        );
    }
}

#[test]
fn generation_and_offset_arithmetic_rejects_overflow() {
    let sb = crate::testutil::build_m1_fixture(false).unwrap().superblock;
    let mut bad = sb;
    bad.generation = u64::MAX;
    assert_eq!(
        plan_generation(bad, 50_000, 61, 1, SB_FLAG_PLAINTEXT, false)
            .unwrap_err()
            .code,
        ErrorCode::Format
    );
    bad = sb;
    bad.total_bricks = u64::MAX;
    assert_eq!(
        plan_generation(bad, 50_000, 61, 1, SB_FLAG_PLAINTEXT, false)
            .unwrap_err()
            .code,
        ErrorCode::Format
    );
    for (len, slots, signed) in [
        (1, 61, false),
        (u64::MAX - 1, 61, false),
        (50_000, u64::MAX, false),
        (u64::MAX - 6_000, 61, true),
    ] {
        assert_eq!(
            plan_generation(sb, len, slots, 1, SB_FLAG_PLAINTEXT, signed)
                .unwrap_err()
                .code,
            ErrorCode::Format
        );
    }
}

#[test]
fn new_slot_readback_rejects_wrong_dek_and_trailing_bytes() {
    let plain = pakt_crypto::keyslot::wrap_plain_slot("plain").unwrap();
    assert_eq!(
        validate_new_slots(&plain, 1, Secret::Plaintext, &[1; 32])
            .unwrap_err()
            .code,
        ErrorCode::Format
    );
    let mut trailing = plain.clone();
    trailing.push(0);
    assert_eq!(
        validate_new_slots(&trailing, 1, Secret::Plaintext, &[0; 32])
            .unwrap_err()
            .code,
        ErrorCode::Format
    );
    assert_eq!(
        validate_new_slots(&plain, 0, Secret::Plaintext, &[0; 32])
            .unwrap_err()
            .code,
        ErrorCode::Format
    );
    assert_eq!(
        validate_new_slots(&plain, 1, Secret::RecipientPublicKeys(&[]), &[0; 32])
            .unwrap_err()
            .code,
        ErrorCode::Format
    );
}

#[test]
fn writer_and_copy_source_failures_propagate_and_source_bytes_stay_intact() {
    struct FailingWriter {
        remaining: usize,
    }
    impl Write for FailingWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::other("injected write failure"));
            }
            let n = self.remaining.min(bytes.len());
            self.remaining -= n;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let first = fixture(Secret::Plaintext, None, false);
    let before = first.clone();
    for limit in [0, first.len() + 5, first.len() + 4 * 16 + 61 + 100] {
        let error = write_rekey_archive(
            &MemorySource::new(&first),
            first.len() as u64,
            Secret::Plaintext,
            RekeyOptions {
                new_secret: Secret::Plaintext,
                signing_key: None,
                drop_signature: false,
                shred_old_slots: ShredOldSlots::Keep,
            },
            &mut FailingWriter { remaining: limit },
        )
        .unwrap_err();
        assert!(matches!(error, EngineError::Io { .. }));
        assert_eq!(first, before);
    }
    struct FailingCopy<'a> {
        bytes: &'a [u8],
        copied: AtomicBool,
    }
    impl BrickSource for FailingCopy<'_> {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> {
            if offset == 0 && buf.len() == self.bytes.len() {
                self.copied.store(true, Ordering::Relaxed);
                return Err(PaktError::new(
                    ErrorCode::Truncated,
                    "injected copy read failure",
                ));
            }
            MemorySource::new(self.bytes).read_at(offset, buf)
        }
    }
    let source = FailingCopy {
        bytes: &first,
        copied: AtomicBool::new(false),
    };
    let mut out = Vec::new();
    let error = write_rekey_archive(
        &source,
        first.len() as u64,
        Secret::Plaintext,
        RekeyOptions {
            new_secret: Secret::Plaintext,
            signing_key: None,
            drop_signature: false,
            shred_old_slots: ShredOldSlots::Keep,
        },
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        EngineError::Pakt(PaktError {
            code: ErrorCode::Truncated,
            ..
        })
    ));
    assert!(source.copied.load(Ordering::Relaxed));
    assert!(out.is_empty());
    assert_eq!(first, before);
}

fn shred(
    bytes: &[u8],
    old: Secret<'_>,
    new: Secret<'_>,
    signing_key: Option<&SigningKeyPair>,
    drop_signature: bool,
    out: &mut Vec<u8>,
) -> Result<RekeySummary, EngineError> {
    write_rekey_archive(
        &MemorySource::new(bytes),
        bytes.len() as u64,
        old,
        RekeyOptions {
            new_secret: new,
            signing_key,
            drop_signature,
            shred_old_slots: ShredOldSlots::Shred,
        },
        out,
    )
}

fn zero_fixture_slots(prefix: &mut [u8], len: usize, sb: Superblock) {
    let end = if sb.flags & SB_FLAG_SIGNED == 0 {
        len - SUPERBLOCK_TAIL_LEN
    } else {
        sb.signature_offset as usize
    };
    let slots = &mut prefix[sb.key_slots_offset as usize..end];
    assert!(!slots.is_empty());
    assert_eq!(blake3_hash(slots), sb.key_slots_hash);
    slots.fill(0);
    assert_ne!(blake3_hash(slots), sb.key_slots_hash);
}

#[test]
fn shred_zeroes_all_ancestor_slots_and_only_those_bytes() {
    let old = Secret::Password("test first credential");
    let signer = SigningKeyPair::from_seeds(&[10; 32], &[11; 32]);
    let first = fixture(old, Some(&signer), true);
    let first_sb = verify(&first, old).unwrap().0.superblock;
    let identity = Identity::from_seeds(&[12; 32], &[13; 64]).unwrap();
    let key = [identity.public_key_bytes().unwrap()];
    let middle = Secret::Identity(&identity);
    let (second, info) = rotate(
        &first,
        old,
        Secret::RecipientPublicKeys(&key),
        Some(&signer),
        false,
    );
    let newest = Secret::Password("test third credential");
    let (plain_copy, _) = rotate(&second, middle, newest, None, true);
    verify(&plain_copy[..first.len()], old).unwrap();
    verify(&plain_copy[..second.len()], middle).unwrap();

    let mut expected = second.clone();
    zero_fixture_slots(&mut expected, first.len(), first_sb);
    zero_fixture_slots(&mut expected, second.len(), info.superblock);
    let mut out = Vec::new();
    let result = shred(&second, middle, newest, None, true, &mut out).unwrap();
    let (verified, dek) = verify(&out, newest).unwrap();
    assert_eq!(result.superblock, verified.superblock);
    assert_eq!(result.archive_len, out.len() as u64);
    assert_eq!(result.superblock.generation, 3);
    assert_eq!(*dek, [0x53; 32]);
    assert_eq!(result.superblock.flags, SB_FLAG_FEC);
    let new_fec = result.superblock.fec_table_offset as usize;
    let old_fec = first_sb.fec_table_offset as usize;
    let fec_len = first_sb.fec_table_len as usize;
    assert_eq!(
        &out[new_fec..new_fec + fec_len],
        &first[old_fec..old_fec + fec_len]
    );
    assert_eq!(&out[..second.len()], expected);
    for (len, credential) in [(first.len(), old), (second.len(), middle)] {
        assert_eq!(
            verify(&out[..len], credential).unwrap_err().code,
            ErrorCode::Format
        );
    }
    verify(&first, old).unwrap();
    verify(&second, middle).unwrap();
}

#[test]
fn shred_accepts_mirror_only_ancestors_and_already_zeroed_slots() {
    let signer = SigningKeyPair::from_seeds(&[10; 32], &[11; 32]);
    let plain = Secret::Plaintext;
    let mut first = fixture(plain, None, false);
    let primary = first.len() - SUPERBLOCK_TAIL_LEN;
    first[primary + 504] ^= 1;
    let summary = verify(&first, plain).unwrap().0;
    assert!(summary.used_mirror);
    let mut expected = first.clone();
    zero_fixture_slots(&mut expected, first.len(), summary.superblock);
    let mut second = Vec::new();
    let info = shred(&first, plain, plain, Some(&signer), false, &mut second).unwrap();
    assert_eq!(&second[..first.len()], expected);
    assert_eq!(
        verify(&second, plain).unwrap().0.signature_fingerprint,
        Some(signer.fingerprint())
    );
    let mut expected = second.clone();
    zero_fixture_slots(&mut expected, second.len(), info.superblock);
    let mut third = Vec::new();
    shred(&second, plain, plain, Some(&signer), false, &mut third).unwrap();
    assert_eq!(&third[..second.len()], expected);
    verify(&third, plain).unwrap();
}

#[test]
fn shred_rejects_deep_ancestor_damage_before_the_first_write() {
    let plain = Secret::Plaintext;
    let signer = SigningKeyPair::from_seeds(&[10; 32], &[11; 32]);
    let first = fixture(plain, Some(&signer), false);
    let sb = verify(&first, plain).unwrap().0.superblock;
    let (second, _) = rotate(&first, plain, plain, None, true);
    let (third, _) = rotate(&second, plain, plain, None, false);
    let primary = first.len() - SUPERBLOCK_TAIL_LEN;
    for (offset, both, code) in [
        (primary + 504, true, ErrorCode::Magic),
        (primary + 8, true, ErrorCode::Version),
        (primary + 48, true, ErrorCode::Format),
        (sb.key_slots_offset as usize, false, ErrorCode::HashMismatch),
        (sb.brick_dir_offset as usize, false, ErrorCode::HashMismatch),
        (
            sb.signature_offset as usize + 42,
            false,
            ErrorCode::Signature,
        ),
    ] {
        let mut damaged = third.clone();
        damaged[offset] ^= 1;
        if both {
            damaged[offset + 512] ^= 1;
        }
        verify(&damaged, plain).unwrap();
        let mut out = b"sentinel".to_vec();
        let error = shred(&damaged, plain, plain, None, false, &mut out).unwrap_err();
        assert!(
            matches!(error, EngineError::Pakt(error) if error.code == code),
            "{error:?}"
        );
        assert_eq!(out, b"sentinel");
    }
}

#[test]
fn shred_rejects_invalid_historical_slot_bounds_count_and_mac() {
    let plain = Secret::Plaintext;
    let first = fixture(plain, None, false);
    let sb = verify(&first, plain).unwrap().0.superblock;
    let (second, _) = rotate(&first, plain, plain, None, false);
    let mut bad_offset = sb;
    bad_offset.key_slots_offset = bad_offset.brick_dir_offset;
    let mut bad_count = sb;
    bad_count.key_slot_count = 2;
    let mut bad_mac = sb;
    bad_mac.sb_mac[0] ^= 1;
    let primary = first.len() - SUPERBLOCK_TAIL_LEN;
    for (damaged_sb, code) in [
        (bad_offset, ErrorCode::Format),
        (bad_count, ErrorCode::Format),
        (bad_mac, ErrorCode::SbMac),
    ] {
        let bytes = damaged_sb.to_bytes().unwrap();
        let mut damaged = second.clone();
        damaged[primary..primary + 512].copy_from_slice(&bytes);
        damaged[primary + 512..first.len()].copy_from_slice(&bytes);
        verify(&damaged, plain).unwrap();
        let mut out = Vec::new();
        let error = shred(&damaged, plain, plain, None, false, &mut out).unwrap_err();
        assert!(
            matches!(error, EngineError::Pakt(error) if error.code == code),
            "{error:?}"
        );
        assert!(out.is_empty());
    }
}
