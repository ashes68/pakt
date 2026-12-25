//! Bounded high-compression parser for the existing PZL1 frame format.

use super::{
    codec_err, fast_hash4, fast_hash_bits, fast_hash_insert, fast_match_length, frame_err,
    LiteralPolicy, Pzl1Writer,
};
use pakt_spec::error::{ErrorCode, PaktError};
use std::borrow::Cow;

pub const PAKTLZ_HC_MAX_FRAME_RAW: usize = 4 * 1024 * 1024;
pub const PAKTLZ_HC_WINDOW_LOG: u8 = 23;
const WINDOW: usize = 1 << PAKTLZ_HC_WINDOW_LOG;
const MAX_CHAIN: usize = 128;
const SHALLOW_CHAIN: usize = 8;
const MAX_LONG_PROBES: usize = 16;
const SHORT_PROBE: usize = 32;
const PROBE_LIMIT: usize = 192;
const MIN_MATCH: usize = 6;
const INSERT_EXTRA: usize = 64;
const LAZY_MAX: usize = 96;
const LAZY_STEPS: usize = 2;
const EXTRA_WORK_PER_BYTE: usize = 32;
const PRICE_CHUNK: usize = 16 * 1024;
const BIT: i32 = 8;
const BLOCK_TARGET: usize = 2 * 1024 * 1024;
const SPARSE_AFTER: usize = 8 * 1024;
const ANCHOR_SCAN_MAX: usize = 64;

#[derive(Clone, Copy, Debug)]
struct Candidate {
    len: usize,
    dist: usize,
    rep_index: usize,
    gain: i32,
}

impl Candidate {
    fn better_than(self, other: Self) -> bool {
        (
            self.gain,
            self.len,
            std::cmp::Reverse(self.rep_index),
            std::cmp::Reverse(self.dist),
        ) > (
            other.gain,
            other.len,
            std::cmp::Reverse(other.rep_index),
            std::cmp::Reverse(other.dist),
        )
    }
}

#[derive(Clone, Copy)]
struct Prices {
    literal: i32,
    pending_literals: usize,
}

fn len_extra(value: usize) -> i32 {
    if value < 64 {
        0
    } else {
        (value - 63).ilog2() as i32
    }
}

impl Prices {
    fn consider(self, best: &mut Option<Candidate>, len: usize, dist: usize, rep_index: usize) {
        // PZL1 stores match_len - 3 and charges no extra distance bits for
        // a rep. Symbol and sequence costs are estimates, in eighths of a bit.
        let dist_bits = if rep_index < 4 {
            1 + (rep_index / 2) as i32
        } else {
            4 + dist.ilog2() as i32
        };
        let seq_bits = 8 + len_extra(len - 3) + dist_bits;
        let literal_run_credit =
            len_extra(self.pending_literals + len) - len_extra(self.pending_literals);
        let gain = len as i32 * self.literal - (seq_bits - literal_run_credit) * BIT;
        let candidate = Candidate {
            len,
            dist,
            rep_index,
            gain,
        };
        if gain > 0 && best.is_none_or(|prev| candidate.better_than(prev)) {
            *best = Some(candidate);
        }
    }
}

fn log2_q3(value: usize) -> usize {
    let k = value.ilog2();
    let high = 1usize << k;
    k as usize * 8 + ((value - high) * 8) / high
}

fn literal_price(chunk: &[u8]) -> i32 {
    let mut counts = [0usize; 256];
    for &byte in chunk {
        counts[usize::from(byte)] += 1;
    }
    let log_total = log2_q3(chunk.len());
    let sum: usize = counts
        .into_iter()
        .filter(|&n| n > 0)
        .map(|n| n * (log_total - log2_q3(n)))
        .sum();
    (sum / chunk.len()).clamp(2 * BIT as usize, 8 * BIT as usize) as i32
}

// A long match can bypass most chunks in a frame. Price only chunks the parser
// touches, plus the near-uniform prefix inspected when choosing a block target.
struct LiteralPrices<'a> {
    raw: &'a [u8],
    prices: Vec<i32>,
}

impl<'a> LiteralPrices<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self {
            raw,
            prices: vec![0; raw.len().div_ceil(PRICE_CHUNK)],
        }
    }

    fn at(&mut self, index: usize) -> i32 {
        let price = &mut self.prices[index];
        if *price == 0 {
            let start = index * PRICE_CHUNK;
            *price = literal_price(&self.raw[start..(start + PRICE_CHUNK).min(self.raw.len())]);
        }
        *price
    }

    fn all_high_entropy(&mut self) -> bool {
        // Stop at the first non-uniform full chunk. A partial tail on its
        // own is too small to estimate near-uniformity at this threshold.
        let full = self.raw.len() / PRICE_CHUNK;
        full > 0 && (0..full).all(|i| self.at(i) >= 8 * BIT - 1)
    }
}

fn scratch_err() -> PaktError {
    PaktError::new(
        ErrorCode::LocalBudget,
        "paktlz hc encoder scratch allocation failed",
    )
}

fn links(len: usize) -> Result<Vec<u32>, PaktError> {
    let mut result = Vec::new();
    result.try_reserve_exact(len).map_err(|_| scratch_err())?;
    result.resize(len, 0);
    Ok(result)
}

struct MatchIndex<'a> {
    input: &'a [u8],
    head: Vec<u32>,
    prev: Vec<u32>,
    hash_bits: u32,
    next_insert: usize,
    extra_work: usize,
}

impl<'a> MatchIndex<'a> {
    fn new(input: &'a [u8], base: usize) -> Result<Self, PaktError> {
        let raw_len = input.len() - base;
        let hash_bits = fast_hash_bits(raw_len);
        // At most 16 MiB of heads and 48 MiB of links for an 8 MiB
        // dictionary and a 4 MiB frame; the optional joined input adds 12 MiB.
        let mut index = Self {
            input,
            head: links(1 << hash_bits)?,
            prev: links(input.len())?,
            hash_bits,
            next_insert: 0,
            extra_work: raw_len * EXTRA_WORK_PER_BYTE,
        };
        index.insert_before(base);
        Ok(index)
    }

    fn insert_before(&mut self, end: usize) {
        for pos in self.next_insert..end {
            fast_hash_insert(
                self.input,
                pos,
                self.hash_bits,
                &mut self.head,
                &mut self.prev,
            );
        }
        self.next_insert = self.next_insert.max(end);
    }

    fn advance_match(&mut self, start: usize, end: usize) {
        self.insert_before(end.min(start + 1 + INSERT_EXTRA));
        self.next_insert = end;
    }

    fn probe(&mut self, pos: usize, rep: &[usize; 4], prices: Prices) -> Option<Candidate> {
        let limit = (self.input.len() - pos).min(PROBE_LIMIT);
        if limit < MIN_MATCH {
            return None;
        }
        let input = &self.input[..pos + limit];
        let key = &input[pos..pos + MIN_MATCH];
        let mut best = None;
        for (index, &dist) in rep.iter().enumerate() {
            if dist == 0 || dist > pos || dist > WINDOW {
                continue;
            }
            let source = pos - dist;
            if &input[source..source + MIN_MATCH] == key {
                let len = fast_match_length(input, source, pos, MIN_MATCH);
                prices.consider(&mut best, len, dist, index);
                // Later rep slots and new distances cost at least as much.
                if len == limit && best.is_some() {
                    return best;
                }
            }
        }
        let word = u32::from_le_bytes(key[..4].try_into().expect("four-byte hash key"));
        let mut candidate = self.head[fast_hash4(word, self.hash_bits)];
        let mut long_probes = 0;
        let short_limit = limit.min(SHORT_PROBE);
        let short_input = &input[..pos + short_limit];
        for depth in 0..MAX_CHAIN {
            if candidate == 0 {
                break;
            }
            let source = (candidate - 1) as usize;
            candidate = self.prev[source];
            // Lazy probes may already have inserted up to two positions at or
            // after this cursor. They are not part of the decoded history.
            if source >= pos {
                continue;
            }
            let dist = pos - source;
            if dist > WINDOW {
                break;
            }
            if depth >= SHALLOW_CHAIN {
                let Some(left) = self.extra_work.checked_sub(SHORT_PROBE) else {
                    break;
                };
                self.extra_work = left;
            }
            if let Some(current) = best {
                // Rep candidates are scored first, and each chain link is older
                // than the last. A new distance cannot win without a longer match.
                if current.len == limit {
                    break;
                }
                if input[source + current.len] != input[pos + current.len] {
                    continue;
                }
            }
            if rep.contains(&dist) || &input[source..source + MIN_MATCH] != key {
                continue;
            }
            let mut len = fast_match_length(short_input, source, pos, MIN_MATCH);
            if len == short_limit && short_limit < limit && long_probes < MAX_LONG_PROBES {
                let cost = limit - short_limit;
                if long_probes == 0 || self.extra_work >= cost {
                    if long_probes != 0 {
                        self.extra_work -= cost;
                    }
                    long_probes += 1;
                    len = fast_match_length(input, source, pos, short_limit);
                }
            }
            prices.consider(&mut best, len, dist, 4);
            // A near candidate covering the entire probe is cheap. The chosen
            // candidate is extended to its full length only after committing.
            if len == limit && dist <= 16 {
                break;
            }
        }
        best
    }
}

/// Encode one PaktLZ-HC (`0x02`) frame body without a dictionary.
pub fn encode_hc(raw: &[u8]) -> Result<Vec<u8>, PaktError> {
    encode_hc_with_dict(raw, &[])
}

/// Encode one PaktLZ-HC frame body with raw-content dictionary history.
/// The search work cap reduces the search depth, never the codec or format.
pub fn encode_hc_with_dict(raw: &[u8], dict: &[u8]) -> Result<Vec<u8>, PaktError> {
    if raw.is_empty() || raw.len() > PAKTLZ_HC_MAX_FRAME_RAW {
        return Err(frame_err("paktlz hc frame raw length out of range"));
    }
    if dict.len() > WINDOW {
        return Err(codec_err("paktlz dictionary exceeds window"));
    }
    let base = dict.len();
    let input = if base == 0 {
        Cow::Borrowed(raw)
    } else {
        let mut joined = Vec::new();
        joined
            .try_reserve_exact(base + raw.len())
            .map_err(|_| scratch_err())?;
        joined.extend_from_slice(dict);
        joined.extend_from_slice(raw);
        Cow::Owned(joined)
    };
    let mut index = MatchIndex::new(&input, base)?;
    let mut literal_prices = LiteralPrices::new(raw);
    // PZL1 models reset at a block boundary. Use one block on a near-uniform
    // frame, where extra tables cost bytes without useful specialization.
    // Mixed data keeps a smaller target so its literal model can reset.
    let block_target = if literal_prices.all_high_entropy() {
        PAKTLZ_HC_MAX_FRAME_RAW
    } else {
        BLOCK_TARGET
    };
    let mut writer = Pzl1Writer::new(raw.len(), LiteralPolicy::Hc);
    let mut rep = [0; 4];
    let mut pos = base;
    let mut lit_start = base;
    let mut block_start = base;
    while pos < input.len() {
        let literal = literal_prices.at((pos - base) / PRICE_CHUNK);
        let prices = Prices {
            literal,
            pending_literals: pos - lit_start,
        };
        if let Some(mut chosen) = index.probe(pos, &rep, prices) {
            let mut start = pos;
            if chosen.len < LAZY_MAX {
                for delay in 1..=LAZY_STEPS {
                    let next = pos + delay;
                    // A literal-only transition must flush the current block
                    // before looking for a match in the next one.
                    if next + MIN_MATCH > input.len() || next - block_start >= block_target {
                        break;
                    }
                    index.insert_before(next);
                    let later = Prices {
                        literal,
                        pending_literals: next - lit_start,
                    };
                    if let Some(mut candidate) = index.probe(next, &rep, later) {
                        candidate.gain -= delay as i32 * BIT;
                        if candidate.gain > chosen.gain {
                            start = next;
                            chosen = candidate;
                        }
                    }
                }
            }
            let len = if chosen.len == PROBE_LIMIT {
                fast_match_length(&input, start - chosen.dist, start, chosen.len)
            } else {
                chosen.len
            };
            writer.push_match(&input[lit_start..start], len, chosen.dist, &mut rep)?;
            pos = start + len;
            lit_start = pos;
            index.advance_match(start, pos);
        } else {
            let next = pos + 1;
            index.insert_before(next);
            pos = if pos - lit_start >= SPARSE_AFTER && literal >= 8 * BIT - 2 {
                // Probe sparse content anchors after a long, expensive literal
                // run. Unlike fixed strides, equal bytes give the same anchor
                // after an unaligned shift. Resume dense search on cheap
                // chunks, and never step across a chunk or block decision.
                let price_end = base + ((pos - base) / PRICE_CHUNK + 1) * PRICE_CHUNK;
                let end = (next + ANCHOR_SCAN_MAX)
                    .min(input.len())
                    .min(block_start + block_target)
                    .min(price_end);
                input[next..end]
                    .iter()
                    .position(|byte| byte & 0x0f == 0)
                    .map_or(end, |off| next + off)
            } else {
                next
            };
            // The skipped positions remain literals and are not indexed.
            index.next_insert = pos;
        }
        if pos < input.len() && pos - block_start >= block_target {
            writer.finish_block(&input[lit_start..pos])?;
            lit_start = pos;
            block_start = pos;
        }
    }
    writer.finish_block(&input[lit_start..])?;
    writer.finish_frame(PAKTLZ_HC_WINDOW_LOG)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paktlz::{decode, PAKTLZ_MAGIC};

    #[test]
    fn hc_chain_reaches_past_fast_depth() {
        let motif = b"ABCDE a long prefix from older history that outlasts the decoys";
        let mut input = motif.to_vec();
        for i in 0..72 {
            input.extend_from_slice(b"ABCDE X");
            input.push(i);
        }
        let pos = input.len();
        input.extend_from_slice(motif);
        input.extend_from_slice(&[b'!'; 256]);
        let mut index = MatchIndex::new(&input, pos).unwrap();
        let prices = Prices {
            literal: 5 * BIT,
            pending_literals: 0,
        };
        let matched = index.probe(pos, &[0; 4], prices).unwrap();
        assert_eq!((matched.len, matched.dist), (motif.len(), pos));
    }

    #[test]
    fn hc_dictionary_overlap_and_rep_roundtrip() {
        const DICT: &[u8] = b"~abcde";
        let first_match = (BLOCK_TARGET / 5 + 1) * 5;
        let mut raw = b"abcde".repeat(first_match / 5);
        raw.extend_from_slice(&b"12345".repeat(16_000));
        let body = encode_hc_with_dict(&raw, DICT).unwrap();
        assert_eq!(&body[..4], &PAKTLZ_MAGIC);
        assert_eq!(body[5], PAKTLZ_HC_WINDOW_LOG);
        assert_eq!(body[6], 2);
        // Each matched block emits three dense sequence tables, while these
        // short literal streams use the existing sparse order-1 layout.
        assert!(
            body.len() < 2 * 3 * 512 + 256,
            "encoded {} bytes",
            body.len()
        );
        // The first sequence starts in the dictionary and crosses into the
        // output. The second block must retain the distance-5 rep entry.
        let mut expected = Pzl1Writer::new(raw.len(), LiteralPolicy::Hc);
        let mut rep = [0; 4];
        expected.push_match(b"", first_match, 5, &mut rep).unwrap();
        expected.finish_block(b"").unwrap();
        expected.push_match(b"12345", 79_995, 5, &mut rep).unwrap();
        expected.finish_block(b"").unwrap();
        assert_eq!(body, expected.finish_frame(PAKTLZ_HC_WINDOW_LOG).unwrap());
        assert_eq!(
            decode(&body, raw.len() as u64, Some(DICT), 24_576).unwrap(),
            raw
        );
        assert_eq!(
            decode(&body, raw.len() as u64, None, 24_576)
                .unwrap_err()
                .code,
            ErrorCode::Codec,
            "first match should use the dictionary"
        );
        assert_eq!(body, encode_hc_with_dict(&raw, DICT).unwrap());
    }

    fn noisy_bytes(len: usize) -> Vec<u8> {
        let mut state = 0x0759_e5cf_1c3c_ac55u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    #[test]
    fn hc_sparse_scan_recovers_shifted_high_entropy_repeat() {
        // Sufficient unmatched high-entropy bytes to enter sparse scanning
        // before a large exact repeat starts at a different alignment.
        let mut raw = noisy_bytes(160 * 1024 + 3);
        let repeated = 96 * 1024;
        raw.extend_from_within(..repeated);
        let body = encode_hc(&raw).unwrap();
        assert!(body.len() < raw.len() - 64 * 1024, "{} bytes", body.len());
        assert_eq!(decode(&body, raw.len() as u64, None, 24_576).unwrap(), raw);
    }

    #[test]
    fn hc_roundtrips_high_entropy_and_full_frame() {
        let noisy = noisy_bytes(PAKTLZ_HC_MAX_FRAME_RAW);
        for raw in [&noisy[..1], &noisy[..5], &noisy[..]] {
            let body = encode_hc(raw).unwrap();
            assert_eq!(decode(&body, raw.len() as u64, None, 24_576).unwrap(), raw);
            assert_eq!(body[6], 1);
        }
        let raw = vec![b'Z'; PAKTLZ_HC_MAX_FRAME_RAW];
        let body = encode_hc(&raw).unwrap();
        assert_eq!(decode(&body, raw.len() as u64, None, 24_576).unwrap(), raw);
        assert_eq!(
            decode(&body, raw.len() as u64, None, 1024)
                .unwrap_err()
                .code,
            ErrorCode::LocalBudget
        );
        assert_eq!(encode_hc(&[]).unwrap_err().code, ErrorCode::Frame);
        assert_eq!(
            encode_hc(&vec![0; PAKTLZ_HC_MAX_FRAME_RAW + 1])
                .unwrap_err()
                .code,
            ErrorCode::Frame
        );
        assert_eq!(
            encode_hc_with_dict(b"abcd", &vec![0; WINDOW + 1])
                .unwrap_err()
                .code,
            ErrorCode::Codec
        );
    }
}
