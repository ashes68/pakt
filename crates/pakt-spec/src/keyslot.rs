//! KeySlot byte layout and record AAD (M0 v0.4 §2.4, spec v0.7 §4.4).

use crate::consts::{
    SlotKind, ARGON2_M_KIB_MAX, ARGON2_M_KIB_MIN, ARGON2_P_MAX, ARGON2_P_MIN, ARGON2_T_MAX,
    ARGON2_T_MIN, KEYSLOT_FIXED_LEN, LABEL_KEYSLOT, MAX_SLOT_LEN,
};
use crate::error::{ErrorCode, PaktError};

pub const KEYSLOT_LABEL_MAX: usize = 64;
pub const KEYSLOT_SALT_LEN: usize = 32;
pub const KEYSLOT_WRAPPED_DEK_LEN: usize = 48;
pub const KEYSLOT_RECIPIENT_PAYLOAD_LEN: usize = 1168;
pub const KEYSLOT_AAD_MAX_LEN: usize = LABEL_KEYSLOT.len() + KEYSLOT_FIXED_LEN + KEYSLOT_LABEL_MAX;

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn kdf_range_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::KdfRange, msg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySlot<'a> {
    pub slot_kind: SlotKind,
    pub kdf_id: u8,
    pub wrap_id: u8,
    pub kdf_flags: u8,
    pub argon2_m_kib: u32,
    pub argon2_t: u32,
    pub argon2_p: u8,
    pub salt: [u8; KEYSLOT_SALT_LEN],
    pub label: &'a str,
    pub payload: &'a [u8],
}

impl<'a> KeySlot<'a> {
    /// Total record length (`slot_len` field): 58 + label_len + payload_len.
    pub const fn slot_len(&self) -> usize {
        KEYSLOT_FIXED_LEN + self.label.len() + self.payload.len()
    }

    fn validate(&self) -> Result<(), PaktError> {
        if self.label.len() > KEYSLOT_LABEL_MAX {
            return Err(format_err("keyslot label exceeds 64 bytes"));
        }
        let slot_len = self.slot_len();
        if slot_len > MAX_SLOT_LEN {
            return Err(format_err("keyslot exceeds 2048 bytes"));
        }

        match self.slot_kind {
            SlotKind::Plain => {
                if self.kdf_id != 0
                    || self.wrap_id != 0
                    || self.kdf_flags != 0
                    || self.argon2_m_kib != 0
                    || self.argon2_t != 0
                    || self.argon2_p != 0
                    || self.salt != [0u8; KEYSLOT_SALT_LEN]
                    || !self.payload.is_empty()
                {
                    return Err(format_err("illegal fields for plain keyslot"));
                }
            }
            SlotKind::Password | SlotKind::PasswordKeyfile => {
                if self.kdf_id != 1 {
                    return Err(format_err("password keyslot requires kdf_id=1"));
                }
                if self.wrap_id != 1 && self.wrap_id != 2 {
                    return Err(format_err("password keyslot wrap_id must be 1 or 2"));
                }
                if self.kdf_flags & !0x03 != 0 {
                    return Err(format_err("reserved kdf_flags bits must be zero"));
                }
                if self.payload.len() != KEYSLOT_WRAPPED_DEK_LEN {
                    return Err(format_err("password keyslot payload_len must be 48"));
                }
                if !(ARGON2_M_KIB_MIN..=ARGON2_M_KIB_MAX).contains(&self.argon2_m_kib) {
                    return Err(kdf_range_err("argon2_m_kib out of range"));
                }
                if !(ARGON2_T_MIN..=ARGON2_T_MAX).contains(&self.argon2_t) {
                    return Err(kdf_range_err("argon2_t out of range"));
                }
                if !(ARGON2_P_MIN..=ARGON2_P_MAX).contains(&self.argon2_p) {
                    return Err(kdf_range_err("argon2_p out of range"));
                }
            }
            SlotKind::Keyfile => {
                if self.kdf_id != 0
                    || self.kdf_flags != 0
                    || (self.wrap_id != 1 && self.wrap_id != 2)
                    || self.argon2_m_kib != 0
                    || self.argon2_t != 0
                    || self.argon2_p != 0
                    || self.payload.len() != KEYSLOT_WRAPPED_DEK_LEN
                {
                    return Err(format_err("illegal fields for keyfile keyslot"));
                }
            }
            SlotKind::Recipient => {
                if self.kdf_id != 0
                    || self.kdf_flags != 0
                    || self.wrap_id != 3
                    || self.argon2_m_kib != 0
                    || self.argon2_t != 0
                    || self.argon2_p != 0
                    || self.salt != [0u8; KEYSLOT_SALT_LEN]
                    || self.payload.len() != KEYSLOT_RECIPIENT_PAYLOAD_LEN
                {
                    return Err(format_err("illegal fields for recipient keyslot"));
                }
            }
        }
        Ok(())
    }

    /// Write record bytes `[slot_len .. payload_len]` (i.e. `record[0..58+label_len]`).
    fn write_prefix(&self, out: &mut [u8]) {
        let slot_len = self.slot_len();
        out[0..2].copy_from_slice(&(slot_len as u16).to_le_bytes());
        out[2] = self.slot_kind as u8;
        out[3] = self.kdf_id;
        out[4] = self.wrap_id;
        out[5] = self.kdf_flags;
        out[6..10].copy_from_slice(&self.argon2_m_kib.to_le_bytes());
        out[10..14].copy_from_slice(&self.argon2_t.to_le_bytes());
        out[14] = self.argon2_p;
        out[15..22].fill(0);
        out[22..54].copy_from_slice(&self.salt);
        let label_len = self.label.len();
        out[54..56].copy_from_slice(&(label_len as u16).to_le_bytes());
        out[56..56 + label_len].copy_from_slice(self.label.as_bytes());
        out[56 + label_len..58 + label_len]
            .copy_from_slice(&(self.payload.len() as u16).to_le_bytes());
    }

    /// Encode the complete KeySlot record; returns `slot_len`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, PaktError> {
        self.validate()?;
        let slot_len = self.slot_len();
        if out.len() < slot_len {
            return Err(PaktError::new(
                ErrorCode::Arg,
                "keyslot output buffer too small",
            ));
        }
        self.write_prefix(out);
        let payload_offset = KEYSLOT_FIXED_LEN + self.label.len();
        out[payload_offset..slot_len].copy_from_slice(self.payload);
        Ok(slot_len)
    }

    /// Decode one KeySlot record; returns `(slot, slot_len)`.
    pub fn decode(input: &'a [u8]) -> Result<(Self, usize), PaktError> {
        if input.len() < 2 {
            return Err(PaktError::new(ErrorCode::Truncated, "keyslot truncated"));
        }
        let slot_len = u16::from_le_bytes([input[0], input[1]]) as usize;
        if !(KEYSLOT_FIXED_LEN..=MAX_SLOT_LEN).contains(&slot_len) {
            return Err(format_err("slot_len out of range"));
        }
        if input.len() < slot_len {
            return Err(PaktError::new(
                ErrorCode::Truncated,
                "keyslot record truncated",
            ));
        }
        let slot_kind = match input[2] {
            0 => SlotKind::Plain,
            1 => SlotKind::Password,
            2 => SlotKind::PasswordKeyfile,
            3 => SlotKind::Keyfile,
            4 => SlotKind::Recipient,
            _ => return Err(format_err("unsupported keyslot kind")),
        };
        let kdf_id = input[3];
        let wrap_id = input[4];
        let kdf_flags = input[5];
        let argon2_m_kib = u32::from_le_bytes([input[6], input[7], input[8], input[9]]);
        let argon2_t = u32::from_le_bytes([input[10], input[11], input[12], input[13]]);
        let argon2_p = input[14];
        if input[15..22].iter().any(|&b| b != 0) {
            return Err(format_err("keyslot pad0 must be zero"));
        }
        let mut salt = [0u8; KEYSLOT_SALT_LEN];
        salt.copy_from_slice(&input[22..54]);
        let label_len = u16::from_le_bytes([input[54], input[55]]) as usize;
        if label_len > KEYSLOT_LABEL_MAX {
            return Err(format_err("keyslot label exceeds 64 bytes"));
        }
        let prefix_len = KEYSLOT_FIXED_LEN + label_len;
        if prefix_len > slot_len {
            return Err(format_err("slot_len smaller than header + label"));
        }
        let label = core::str::from_utf8(&input[56..56 + label_len])
            .map_err(|_| format_err("label not UTF-8"))?;
        let payload_len =
            u16::from_le_bytes([input[56 + label_len], input[57 + label_len]]) as usize;
        if slot_len != KEYSLOT_FIXED_LEN + label_len + payload_len {
            return Err(format_err(
                "slot_len must equal 58 + label_len + payload_len",
            ));
        }
        let payload = &input[prefix_len..slot_len];
        let slot = Self {
            slot_kind,
            kdf_id,
            wrap_id,
            kdf_flags,
            argon2_m_kib,
            argon2_t,
            argon2_p,
            salt,
            label,
            payload,
        };
        slot.validate()?;
        Ok((slot, slot_len))
    }

    /// `AAD = L_KEYSLOT || record[0..58+label_len]` (payload excluded).
    pub fn slot_aad(&self) -> Result<SlotAad, PaktError> {
        self.validate()?;
        let mut aad = SlotAad {
            bytes: [0u8; KEYSLOT_AAD_MAX_LEN],
            len: LABEL_KEYSLOT.len() + KEYSLOT_FIXED_LEN + self.label.len(),
        };
        aad.bytes[..LABEL_KEYSLOT.len()].copy_from_slice(LABEL_KEYSLOT);
        self.write_prefix(&mut aad.bytes[LABEL_KEYSLOT.len()..]);
        Ok(aad)
    }
}

/// Fixed-capacity AAD buffer (max 137 B: 15 B label + 58 B fixed + 64 B label).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotAad {
    bytes: [u8; KEYSLOT_AAD_MAX_LEN],
    len: usize,
}

impl SlotAad {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::SUITE_ID_XCHACHA20_POLY1305;

    fn plain_slot() -> KeySlot<'static> {
        KeySlot {
            slot_kind: SlotKind::Plain,
            kdf_id: 0,
            wrap_id: 0,
            kdf_flags: 0,
            argon2_m_kib: 0,
            argon2_t: 0,
            argon2_p: 0,
            salt: [0u8; 32],
            label: "plain",
            payload: &[],
        }
    }

    fn password_slot() -> KeySlot<'static> {
        KeySlot {
            slot_kind: SlotKind::Password,
            kdf_id: 1,
            wrap_id: 1,
            kdf_flags: 0,
            argon2_m_kib: 65_536,
            argon2_t: 2,
            argon2_p: 1,
            salt: [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf,
            ],
            label: "password",
            payload: &[0x5au8; 48],
        }
    }

    #[test]
    fn v006_plain_slot_is_63_bytes() {
        let slot = plain_slot();
        assert_eq!(slot.slot_len(), 63);
        let mut buf = [0u8; 64];
        let len = slot.encode(&mut buf).expect("encode plain");
        assert_eq!(len, 63);
        assert_eq!(&buf[0..2], &[0x3f, 0x00]);
        assert_eq!(buf[2], 0);
        assert_eq!(&buf[54..56], &[5, 0]);
        assert_eq!(&buf[56..61], b"plain");
        assert_eq!(&buf[61..63], &[0, 0]);
        let (decoded, used) = KeySlot::decode(&buf[..len]).expect("decode plain");
        assert_eq!(decoded, slot);
        assert_eq!(used, 63);
    }

    #[test]
    fn v006_password_slot_is_114_bytes_and_aad_excludes_payload() {
        let slot = password_slot();
        assert_eq!(slot.slot_len(), 114);
        let mut buf = [0u8; 128];
        let len = slot.encode(&mut buf).expect("encode password");
        assert_eq!(len, 114);
        assert_eq!(&buf[0..2], &[0x72, 0x00]);
        assert_eq!(&buf[54..56], &[8, 0]);
        assert_eq!(&buf[56..64], b"password");
        assert_eq!(&buf[64..66], &[48, 0]);
        assert_eq!(&buf[66..114], &[0x5au8; 48]);
        let (decoded, used) = KeySlot::decode(&buf[..len]).expect("decode password");
        assert_eq!(decoded, slot);
        assert_eq!(used, 114);

        // suite_id is independent from slot wrap_id.
        assert_eq!(SUITE_ID_XCHACHA20_POLY1305, 1);

        let aad = decoded.slot_aad().expect("aad");
        let aad_bytes = aad.as_bytes();
        assert_eq!(aad_bytes.len(), 15 + 58 + 8);
        assert_eq!(&aad_bytes[..15], LABEL_KEYSLOT);
        assert_eq!(&aad_bytes[15..], &buf[..66]);
        assert_eq!(aad_bytes[15], 114);

        // Payload is outside AAD; changing it does not change the AAD bytes.
        let mut modified = slot;
        let mut payload2 = [0x11u8; 48];
        payload2[0] = 0x5b;
        modified.payload = &payload2;
        assert_eq!(modified.slot_aad().unwrap(), aad);
    }

    #[test]
    fn kind2_kind3_and_kind4_structural_layouts() {
        let mut buf = [0u8; 2048];
        let mut salt = [0u8; 32];
        salt[0] = 1;
        let kind2 = KeySlot {
            slot_kind: SlotKind::PasswordKeyfile,
            kdf_id: 1,
            wrap_id: 2,
            kdf_flags: 0x03,
            argon2_m_kib: 4_194_304,
            argon2_t: 16,
            argon2_p: 16,
            salt,
            label: "pw+keyfile",
            payload: &[0x22u8; 48],
        };
        let len = kind2.encode(&mut buf).unwrap();
        assert_eq!(len, 58 + 10 + 48);
        assert_eq!(KeySlot::decode(&buf[..len]).unwrap().0, kind2);

        let kind3 = KeySlot {
            slot_kind: SlotKind::Keyfile,
            kdf_id: 0,
            wrap_id: 2,
            kdf_flags: 0,
            argon2_m_kib: 0,
            argon2_t: 0,
            argon2_p: 0,
            salt,
            label: "keyfile",
            payload: &[0x33u8; 48],
        };
        let len = kind3.encode(&mut buf).unwrap();
        assert_eq!(len, 58 + 7 + 48);
        assert_eq!(KeySlot::decode(&buf[..len]).unwrap().0, kind3);

        let kind4 = KeySlot {
            slot_kind: SlotKind::Recipient,
            kdf_id: 0,
            wrap_id: 3,
            kdf_flags: 0,
            argon2_m_kib: 0,
            argon2_t: 0,
            argon2_p: 0,
            salt: [0u8; 32],
            label: "recipient",
            payload: &[0x44u8; 1168],
        };
        let len = kind4.encode(&mut buf).unwrap();
        assert_eq!(len, 58 + 9 + 1168);
        assert_eq!(KeySlot::decode(&buf[..len]).unwrap().0, kind4);
    }

    #[test]
    fn plain_slot_rejects_wrap_and_nonzero_fields() {
        let mut slot = plain_slot();
        slot.wrap_id = 1;
        let mut buf = [0u8; 64];
        assert_eq!(slot.encode(&mut buf).unwrap_err().code, ErrorCode::Format);

        let mut slot = plain_slot();
        slot.kdf_flags = 1;
        assert_eq!(slot.encode(&mut buf).unwrap_err().code, ErrorCode::Format);

        let mut slot = plain_slot();
        slot.salt[0] = 1;
        assert_eq!(slot.encode(&mut buf).unwrap_err().code, ErrorCode::Format);
    }

    #[test]
    fn password_slot_kdf_params_out_of_range() {
        let mut buf = [0u8; 128];
        for (m, t, p) in [
            (65_535u32, 2u32, 1u8),
            (4_194_305, 2, 1),
            (65_536, 1, 1),
            (65_536, 17, 1),
            (65_536, 2, 0),
            (65_536, 2, 17),
        ] {
            let mut slot = password_slot();
            slot.argon2_m_kib = m;
            slot.argon2_t = t;
            slot.argon2_p = p;
            assert_eq!(
                slot.encode(&mut buf).unwrap_err().code,
                ErrorCode::KdfRange,
                "m={m} t={t} p={p}"
            );
        }
    }

    #[test]
    fn keyslot_rejects_structural_mismatches() {
        let slot = password_slot();
        let mut buf = [0u8; 128];
        let len = slot.encode(&mut buf).unwrap();

        // slot_len smaller than actual encoded record -> strict equality failure.
        let mut mismatch = buf;
        mismatch[0..2].copy_from_slice(&113u16.to_le_bytes());
        assert_eq!(
            KeySlot::decode(&mismatch[..len]).unwrap_err().code,
            ErrorCode::Format
        );

        // pad0 non-zero.
        let mut bad_pad = buf;
        bad_pad[15] = 1;
        assert_eq!(
            KeySlot::decode(&bad_pad[..len]).unwrap_err().code,
            ErrorCode::Format
        );

        // kdf_flags reserved bits.
        let mut bad_flags = buf;
        bad_flags[5] = 0x04;
        assert_eq!(
            KeySlot::decode(&bad_flags[..len]).unwrap_err().code,
            ErrorCode::Format
        );

        // slot_len > 2048 rejected even before truncation check.
        let mut over = [0u8; 2049];
        over[0..2].copy_from_slice(&2049u16.to_le_bytes());
        assert_eq!(KeySlot::decode(&over).unwrap_err().code, ErrorCode::Format);
        assert_eq!(
            KeySlot::decode(&over[..1]).unwrap_err().code,
            ErrorCode::Truncated
        );

        // Unknown kind 5.
        let mut bad_kind = buf;
        bad_kind[2] = 5;
        assert_eq!(
            KeySlot::decode(&bad_kind[..len]).unwrap_err().code,
            ErrorCode::Format
        );

        // Truncated record.
        assert_eq!(
            KeySlot::decode(&buf[..len - 1]).unwrap_err().code,
            ErrorCode::Truncated
        );
    }
}
