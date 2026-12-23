//! PAKT-1 Merkle tree (spec v0.7 §4.9, M0 v0.4 §2.7).
//!
//! Leaf: `BLAKE3(0x00 || BrickHeader(16 B) || payload)` in brick-index order.
//! Node: `BLAKE3(0x01 || left || right)`.
//! Odd final node at any layer is lifted with `BLAKE3(0x02 || node)`.
//! The root for N >= 1 is the single remaining node (N = 1 gives the leaf).

use pakt_spec::brick::BrickHeader;
use pakt_spec::consts::BRICK_HEADER_LEN;
use pakt_spec::error::{ErrorCode, PaktError};

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;
const LIFT_PREFIX: u8 = 0x02;

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

/// Incremental leaf hasher for 64 KiB streaming of large PARITY payloads.
/// Produces exactly `leaf_hash(header, payload)` when fed the payload bytes in
/// order.
pub struct LeafHasher {
    hasher: blake3::Hasher,
}

impl LeafHasher {
    pub fn new(header: &BrickHeader) -> Result<Self, PaktError> {
        let mut hdr = [0u8; BRICK_HEADER_LEN];
        let written = header.encode(&mut hdr)?;
        if written != BRICK_HEADER_LEN {
            return Err(format_err("brick header length mismatch"));
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[LEAF_PREFIX]);
        hasher.update(&hdr);
        Ok(Self { hasher })
    }

    pub fn update(&mut self, payload: &[u8]) {
        self.hasher.update(payload);
    }

    pub fn finalize(self) -> [u8; 32] {
        *self.hasher.finalize().as_bytes()
    }
}

/// `leaf_i = BLAKE3(0x00 || BrickHeader_i || payload_i)`.
pub fn leaf_hash(header: &BrickHeader, payload: &[u8]) -> Result<[u8; 32], PaktError> {
    let mut hasher = LeafHasher::new(header)?;
    hasher.update(payload);
    Ok(hasher.finalize())
}

/// `node = BLAKE3(0x01 || left || right)`.
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[NODE_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Promotion for an odd final node: `BLAKE3(0x02 || node)`.
pub fn lift_hash(node: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[LIFT_PREFIX]);
    hasher.update(node);
    *hasher.finalize().as_bytes()
}

/// Compute the PAKT-1 Merkle root over leaves in brick-index order.
/// Empty input is rejected (`E_FORMAT`); N = 1 returns that leaf unchanged.
pub fn merkle_root(leaves: &[[u8; 32]]) -> Result<[u8; 32], PaktError> {
    let last = leaves
        .last()
        .ok_or_else(|| format_err("merkle tree requires at least one leaf"))?;
    if leaves.len() == 1 {
        return Ok(*last);
    }
    let mut layer = leaves.to_vec();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        let mut i = 0;
        while i + 1 < layer.len() {
            next.push(node_hash(&layer[i], &layer[i + 1]));
            i += 2;
        }
        if i < layer.len() {
            next.push(lift_hash(&layer[i]));
        }
        layer = next;
    }
    layer
        .first()
        .copied()
        .ok_or_else(|| format_err("merkle tree produced no root"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> [u8; 32] {
        let v = hex::decode(s).expect("valid hex");
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    #[test]
    fn leaf_hash_matches_independent_python() {
        let header = BrickHeader {
            brick_index: 0,
            stored_len: 4112,
            flags: 0,
            reserved: 0,
        };
        assert_eq!(
            leaf_hash(&header, b"abc").unwrap(),
            h("9d6e8c3c5b53730d5107bdd44ba41cb47d2da02ac9001f0c77e0695abfe676ee")
        );
    }

    #[test]
    fn leaf_hasher_streaming_matches_one_shot() {
        let header = BrickHeader {
            brick_index: 7,
            stored_len: 4112,
            flags: 1,
            reserved: 0,
        };
        let payload: Vec<u8> = (0..4112).map(|i| (i * 31) as u8).collect();
        let one_shot = leaf_hash(&header, &payload).unwrap();
        let mut streaming = LeafHasher::new(&header).unwrap();
        for chunk in payload.chunks(777) {
            streaming.update(chunk);
        }
        assert_eq!(streaming.finalize(), one_shot);
    }

    #[test]
    fn root_matches_rfc_style_binary_tree_and_odd_promotion() {
        let leaves: Vec<[u8; 32]> = (0u8..5).map(|i| [i; 32]).collect();

        assert_eq!(merkle_root(&[]).unwrap_err().code, ErrorCode::Format);
        assert_eq!(merkle_root(&leaves[..1]).unwrap(), [0u8; 32]);
        let single = [[0x5au8; 32]];
        assert_eq!(merkle_root(&single).unwrap(), single[0]);
        assert_eq!(
            merkle_root(&leaves[..2]).unwrap(),
            node_hash(&leaves[0], &leaves[1])
        );
        assert_eq!(
            merkle_root(&leaves[..3]).unwrap(),
            h("392c324b8862f7a649b299796db615a9ee3bfe5ebd2f50dd280977bbad9200a0")
        );
        assert_eq!(
            merkle_root(&leaves[..5]).unwrap(),
            h("d35cf7bb81438b6cbe9b416faf8299cefb6ee8b1b8219817ab0d5fa57c3a57aa")
        );
    }
}
