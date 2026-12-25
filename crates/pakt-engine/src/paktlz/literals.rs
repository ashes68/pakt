//! Encoder-only literal model policy; the PZL1 block grammar is shared.
use super::{
    build_starts, encode_fast_literal_section_with_scratch, normalize_counts_into, push_varint,
    varint_len, write_rans_core, FastLiteralScratch, PaktError, PAKTLZ_ORDER1_SCALE_BITS,
    PAKTLZ_ORDER1_TOTAL,
};

pub(super) const LONG_LITERAL_MIN: usize = 1024;
// In the existing decoder each active order-1 row expands to 4 KiB. Bound
// table construction for short streams independently of the size heuristic.
const SHORT_ROWS: usize = 16;
const MIN_RANS_BYTES: usize = 4 * (4 + 1); // states and zero-length lane integers
const DENSE_SECTION_MIN: usize = 2 * 256 + MIN_RANS_BYTES;

#[derive(Clone, Copy)]
pub(super) enum LiteralPolicy {
    Fast,
    Hc,
}

impl LiteralPolicy {
    pub(super) fn select(
        self,
        literals: &[u8],
        scratch: &mut FastLiteralScratch,
    ) -> Result<(u8, Vec<u8>), PaktError> {
        if matches!(self, Self::Hc) && literals.len() < LONG_LITERAL_MIN {
            match literals {
                [] => return trivial_order1(None).map(|section| (1, section)),
                [byte] => return trivial_order1(Some(*byte)).map(|section| (1, section)),
                _ => {}
            }
            // Every dense section is at least 532 B. If we can prove a
            // strict saving from the actual sparse bytes, skip encoding it.
            let short = short_order1(literals)?;
            if short.as_ref().is_some_and(|s| s.len() < DENSE_SECTION_MIN) {
                return Ok((1, short.unwrap()));
            }
            let baseline = encode_fast_literal_section_with_scratch(literals, scratch)?;
            if let Some(short) = short.filter(|s| s.len() < baseline.1.len()) {
                return Ok((1, short));
            }
            return Ok(baseline);
        }
        encode_fast_literal_section_with_scratch(literals, scratch)
    }
}

fn trivial_order1(literal: Option<u8>) -> Result<Vec<u8>, PaktError> {
    let mut section = match literal {
        None => vec![0], // no rows and no literal symbols
        Some(byte) => {
            let mut row = vec![1, 0, 1, byte]; // one row, context 0, one entry
            row.extend_from_slice(&(PAKTLZ_ORDER1_TOTAL as u16).to_le_bytes());
            row
        }
    };
    write_rans_core(
        &mut section,
        usize::from(literal.is_some()),
        PAKTLZ_ORDER1_SCALE_BITS,
        |_| (PAKTLZ_ORDER1_TOTAL, 0),
    )?;
    Ok(section)
}

fn short_order1(literals: &[u8]) -> Result<Option<Vec<u8>>, PaktError> {
    // Reject broad alphabets before zeroing or populating any matrices.
    let mut row_for = [u8::MAX; 256];
    let mut row_count = 0;
    let mut context = 0;
    for &byte in literals {
        if row_for[context] == u8::MAX {
            if row_count == SHORT_ROWS {
                return Ok(None);
            }
            row_for[context] = row_count as u8;
            row_count += 1;
        }
        context = usize::from(byte);
    }

    let mut counts = [[0u32; 256]; SHORT_ROWS];
    let mut entries = [0usize; SHORT_ROWS];
    context = 0;
    for &byte in literals {
        let row = usize::from(row_for[context]);
        let n = &mut counts[row][usize::from(byte)];
        entries[row] += usize::from(*n == 0);
        *n += 1;
        context = usize::from(byte);
    }
    let table_bytes = varint_len(row_count)
        + entries[..row_count]
            .iter()
            .map(|&n| 1 + varint_len(n) + 3 * n)
            .sum::<usize>();
    // At twelve bits per order-0 entropy symbol, at most two payload
    // bytes can be emitted per symbol. The length varints are at most two
    // bytes each for a short stream. This upper bound only skips losers.
    let dense_upper = DENSE_SECTION_MIN + 4 + 2 * literals.len();
    if table_bytes + MIN_RANS_BYTES >= dense_upper {
        return Ok(None);
    }

    let mut freq = [[0u16; 256]; SHORT_ROWS];
    let mut start = [[0u16; 256]; SHORT_ROWS];
    let mut section = Vec::with_capacity(table_bytes + MIN_RANS_BYTES);
    push_varint(&mut section, row_count as u64)?;
    for (ctx, &row) in row_for.iter().enumerate() {
        if row == u8::MAX {
            continue;
        }
        let row = usize::from(row);
        normalize_counts_into(&counts[row], PAKTLZ_ORDER1_TOTAL, &mut freq[row])?;
        start[row] = build_starts(&freq[row]);
        section.push(ctx as u8);
        push_varint(&mut section, entries[row] as u64)?;
        for (symbol, &frequency) in freq[row].iter().enumerate() {
            if frequency > 0 {
                section.push(symbol as u8);
                section.extend_from_slice(&frequency.to_le_bytes());
            }
        }
    }
    debug_assert_eq!(section.len(), table_bytes);
    write_rans_core(
        &mut section,
        literals.len(),
        PAKTLZ_ORDER1_SCALE_BITS,
        |index| {
            let ctx = if index == 0 { 0 } else { literals[index - 1] };
            let row = usize::from(row_for[usize::from(ctx)]);
            let symbol = usize::from(literals[index]);
            (u32::from(freq[row][symbol]), u32::from(start[row][symbol]))
        },
    )?;
    Ok(Some(section))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paktlz::{decode, Pzl1Writer, PAKTLZ_HC_WINDOW_LOG};

    fn select(policy: LiteralPolicy, bytes: &[u8]) -> (u8, Vec<u8>) {
        policy
            .select(bytes, &mut FastLiteralScratch::new())
            .unwrap()
    }

    #[test]
    fn trivial_sparse_sections_are_strictly_smaller_and_decodable() {
        for literals in [&b""[..], &b"Z"[..]] {
            let (model, section) = select(LiteralPolicy::Hc, literals);
            assert_eq!(model, 1);
            assert_eq!(section.len(), if literals.is_empty() { 21 } else { 26 });
            assert_eq!(select(LiteralPolicy::Fast, literals).1.len(), 532);
            // Empty literal streams are legal when a match supplies output.
            let mut writer = Pzl1Writer::new(8, LiteralPolicy::Hc);
            let mut rep = [0; 4];
            writer
                .push_match(literals, 8 - literals.len(), 1, &mut rep)
                .unwrap();
            writer.finish_block(b"").unwrap();
            let body = writer.finish_frame(PAKTLZ_HC_WINDOW_LOG).unwrap();
            assert_eq!(decode(&body, 8, Some(b"Z"), 24_576).unwrap(), b"ZZZZZZZZ");
        }
    }

    #[test]
    fn sparse_rows_roundtrip_at_short_boundary_and_wide_input_falls_back() {
        let alphabet = b"abcdefghijklmnop";
        // Context zero plus 15 letters (the final symbol is not a context).
        let edge = &alphabet[..SHORT_ROWS];
        assert_eq!(select(LiteralPolicy::Hc, edge).0, 1);
        let ample = b"abcde".repeat(205);
        for n in [LONG_LITERAL_MIN - 1, LONG_LITERAL_MIN, LONG_LITERAL_MIN + 1] {
            let literals = &ample[..n];
            let fast = select(LiteralPolicy::Fast, literals);
            let hc = select(LiteralPolicy::Hc, literals);
            if n < LONG_LITERAL_MIN {
                assert_eq!(hc.0, 1);
                assert!(hc.1.len() < fast.1.len());
            } else {
                assert_eq!(hc, fast);
            }
            let mut writer = Pzl1Writer::new(n, LiteralPolicy::Hc);
            writer.finish_block(literals).unwrap();
            let body = writer.finish_frame(PAKTLZ_HC_WINDOW_LOG).unwrap();
            assert_eq!(decode(&body, n as u64, None, 24_576).unwrap(), literals);
        }
        let broad: Vec<_> = (0..=255).collect();
        assert_eq!(
            select(LiteralPolicy::Hc, &broad),
            select(LiteralPolicy::Fast, &broad)
        );
    }
}
