//! PAKT-1 M2 mandatory length-preserving frame filters (D-M2-03, E-M2-03).
//!
//! Every filter is an in-place bijection over arbitrary byte strings,
//! including empty input and short tails. Encoding applies filters in frame
//! header order; decoding applies the inverse chain in reverse order.

#![forbid(unsafe_code)]

use pakt_spec::consts::{
    FILTER_ID_BCJ_ARM64, FILTER_ID_BCJ_X86, FILTER_ID_DELTA, FILTER_ID_NONE, FILTER_ID_SHUFFLE,
};
use pakt_spec::frame::{FilterChain, FilterSpec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Apply,
    Invert,
}

/// Apply one validated filter in place.
///
/// Transient heap memory: a SHUFFLE filter temporarily allocates one
/// `data.len()`-byte scratch buffer for the blocked transpose (freed before
/// returning); the other filters allocate nothing.
pub fn apply(spec: FilterSpec, data: &mut [u8]) -> Result<(), pakt_spec::PaktError> {
    spec.validate()?;
    apply_validated(spec, data, Direction::Apply, true);
    Ok(())
}

/// Invert one validated filter in place.
///
/// Transient heap memory: a SHUFFLE filter temporarily allocates one
/// `data.len()`-byte scratch buffer for the blocked transpose (freed before
/// returning). Callers with a strict transient-memory ceiling can use
/// [`invert_bounded`], which keeps the historical in-place cycle transpose
/// (visited bitmap of `data.len() / 8` bytes) at the cost of speed.
pub fn invert(spec: FilterSpec, data: &mut [u8]) -> Result<(), pakt_spec::PaktError> {
    spec.validate()?;
    apply_validated(spec, data, Direction::Invert, true);
    Ok(())
}

/// Invert one validated filter in place without a frame-sized scratch buffer.
///
/// The result is identical to [`invert`]; a SHUFFLE filter uses the in-place
/// cycle transpose with a `data.len() / 8`-byte visited bitmap.
pub fn invert_bounded(spec: FilterSpec, data: &mut [u8]) -> Result<(), pakt_spec::PaktError> {
    spec.validate()?;
    apply_validated(spec, data, Direction::Invert, false);
    Ok(())
}

/// Validate the whole chain first, then apply filters in header order.
pub fn apply_chain(chain: &FilterChain, data: &mut [u8]) -> Result<(), pakt_spec::PaktError> {
    chain.validate()?;
    for &spec in chain.as_slice() {
        apply_validated(spec, data, Direction::Apply, true);
    }
    Ok(())
}

/// Validate the whole chain first, then invert filters in reverse header order.
pub fn invert_chain(chain: &FilterChain, data: &mut [u8]) -> Result<(), pakt_spec::PaktError> {
    chain.validate()?;
    for &spec in chain.as_slice().iter().rev() {
        apply_validated(spec, data, Direction::Invert, true);
    }
    Ok(())
}

/// Validate the whole chain first, then invert filters in reverse header order
/// without a frame-sized scratch buffer (see [`invert_bounded`]).
pub fn invert_chain_bounded(
    chain: &FilterChain,
    data: &mut [u8],
) -> Result<(), pakt_spec::PaktError> {
    chain.validate()?;
    for &spec in chain.as_slice().iter().rev() {
        apply_validated(spec, data, Direction::Invert, false);
    }
    Ok(())
}

/// Extra heap bytes [`invert`] / [`invert_chain`] temporarily allocate beyond
/// `data` itself: `data_len` when the chain contains SHUFFLE, otherwise 0.
pub fn invert_scratch_bytes(chain: &FilterChain, data_len: usize) -> usize {
    if chain
        .as_slice()
        .iter()
        .any(|spec| spec.id == FILTER_ID_SHUFFLE)
    {
        data_len
    } else {
        0
    }
}

fn apply_validated(spec: FilterSpec, data: &mut [u8], dir: Direction, blocked_transpose: bool) {
    let invert = dir == Direction::Invert;
    match spec.id {
        FILTER_ID_NONE => {}
        FILTER_ID_DELTA => delta(data, 1usize << spec.param, invert),
        FILTER_ID_SHUFFLE => shuffle(data, 1usize << spec.param, invert, blocked_transpose),
        FILTER_ID_BCJ_X86 => bcj_x86(data, invert),
        FILTER_ID_BCJ_ARM64 => bcj_arm64(data, invert),
        _ => {}
    }
}

fn delta(data: &mut [u8], stride: usize, invert: bool) {
    if invert {
        for i in stride..data.len() {
            data[i] = data[i].wrapping_add(data[i - stride]);
        }
    } else {
        for i in (stride..data.len()).rev() {
            data[i] = data[i].wrapping_sub(data[i - stride]);
        }
    }
}

fn shuffle(data: &mut [u8], width: usize, invert: bool, blocked: bool) {
    let q = data.len() / width;
    if q <= 1 {
        return;
    }
    let full = q * width;
    let (rows, cols) = if invert { (width, q) } else { (q, width) };
    if !blocked {
        transpose_in_place(&mut data[..full], rows, cols);
        return;
    }
    let mut scratch = vec![0u8; full];
    transpose_blocked(&data[..full], &mut scratch, rows, cols);
    data[..full].copy_from_slice(&scratch);
}

/// Out-of-place blocked transpose from `rows x cols` row-major to
/// `cols x rows` row-major: `dst[j * rows + i] = src[i * cols + j]`.
///
/// Tiling keeps the strided reads and writes inside a small set of cache lines
/// instead of walking the permutation cycles of [`transpose_in_place`], and
/// needs a `rows * cols`-byte scratch buffer.
fn transpose_blocked(src: &[u8], dst: &mut [u8], rows: usize, cols: usize) {
    const TILE: usize = 64;
    debug_assert_eq!(src.len(), rows * cols);
    debug_assert_eq!(dst.len(), rows * cols);
    let mut i0 = 0usize;
    while i0 < rows {
        let i1 = (i0 + TILE).min(rows);
        let mut j0 = 0usize;
        while j0 < cols {
            let j1 = (j0 + TILE).min(cols);
            for j in j0..j1 {
                let out_row = &mut dst[j * rows + i0..j * rows + i1];
                for (offset, i) in (i0..i1).enumerate() {
                    out_row[offset] = src[i * cols + j];
                }
            }
            j0 = j1;
        }
        i0 = i1;
    }
}

/// In-place (bounded-memory) transpose from `rows x cols` row-major to
/// `cols x rows` row-major: `new[j * rows + i] = old[i * cols + j]`.
fn transpose_in_place(data: &mut [u8], rows: usize, cols: usize) {
    let n = data.len();
    debug_assert_eq!(rows * cols, n);
    if n <= 1 || rows == 1 || cols == 1 {
        return;
    }
    // One bit per element records completed permutation cycles. Bounded by
    // frame size (16 MiB max => 2 MiB bitmap).
    let mut visited = vec![0u64; n.div_ceil(64)];
    let perm = |idx: usize| (idx % cols) * rows + idx / cols;
    for start in 0..n {
        if (visited[start / 64] >> (start % 64)) & 1 != 0 {
            continue;
        }
        let first = perm(start);
        if first == start {
            visited[start / 64] |= 1u64 << (start % 64);
            continue;
        }
        let mut cur = start;
        let mut carry = data[start];
        loop {
            visited[cur / 64] |= 1u64 << (cur % 64);
            let nxt = perm(cur);
            std::mem::swap(&mut data[nxt], &mut carry);
            cur = nxt;
            if cur == start {
                break;
            }
        }
    }
}

fn bcj_x86(data: &mut [u8], invert: bool) {
    let len = data.len();
    let mut i = 0usize;
    while i + 5 <= len {
        if data[i] == 0xE8 || data[i] == 0xE9 {
            let rel = u32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]);
            let offset = (i + 5) as u32;
            let rel = if invert {
                rel.wrapping_sub(offset)
            } else {
                rel.wrapping_add(offset)
            };
            data[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
}

fn bcj_arm64(data: &mut [u8], invert: bool) {
    let full = data.len() - (data.len() % 4);
    for i in (0..full).step_by(4) {
        let word = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        let op = word & 0xFC00_0000;
        if op == 0x9400_0000 || op == 0x1400_0000 {
            let imm = word & 0x03FF_FFFF;
            let idx = (i / 4) as u32;
            let imm = if invert {
                imm.wrapping_sub(idx)
            } else {
                imm.wrapping_add(idx)
            } & 0x03FF_FFFF;
            data[i..i + 4].copy_from_slice(&(op | imm).to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pakt_spec::error::ErrorCode;
    use pakt_spec::frame::FilterSpec;

    fn spec(id: u8, param: u8) -> FilterSpec {
        FilterSpec::new(id, param).expect("valid filter spec")
    }

    fn lcg(len: usize, seed: u32) -> Vec<u8> {
        let mut state = seed;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            out.push((state >> 24) as u8);
        }
        out
    }

    fn shuffle_ref(data: &[u8], width: usize, invert: bool) -> Vec<u8> {
        let mut out = data.to_vec();
        let q = data.len() / width;
        let full = q * width;
        for i in 0..q {
            for lane in 0..width {
                if invert {
                    out[i * width + lane] = data[lane * q + i];
                } else {
                    out[lane * q + i] = data[i * width + lane];
                }
            }
        }
        out[full..].copy_from_slice(&data[full..]);
        out
    }

    #[test]
    fn frozen_sample_vectors_match_errata() {
        let cases: &[(u8, u8, &[u8], &[u8])] = &[
            (
                0x00,
                0,
                &[0x00, 0x01, 0x02, 0x03],
                &[0x00, 0x01, 0x02, 0x03],
            ),
            (
                0x01,
                0,
                &[0x01, 0x03, 0x06, 0x0a],
                &[0x01, 0x02, 0x03, 0x04],
            ),
            (
                0x01,
                1,
                &[0x01, 0x02, 0x05, 0x07, 0x09, 0x0b],
                &[0x01, 0x02, 0x04, 0x05, 0x04, 0x04],
            ),
            (
                0x02,
                1,
                &[0x01, 0x02, 0x03, 0x04, 0x05],
                &[0x01, 0x03, 0x02, 0x04, 0x05],
            ),
            (
                0x02,
                2,
                &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0xaa],
                &[0x00, 0x44, 0x11, 0x55, 0x22, 0x66, 0x33, 0x77, 0xaa],
            ),
            (
                0x10,
                0,
                &[0xe8, 0, 0, 0, 0, 0xe9, 0xfb, 0xff, 0xff, 0xff],
                &[0xe8, 5, 0, 0, 0, 0xe9, 5, 0, 0, 0],
            ),
            (
                0x10,
                0,
                &[0x90, 0xe8, 0x01, 0, 0, 0],
                &[0x90, 0xe8, 0x07, 0, 0, 0],
            ),
            (
                0x11,
                0,
                &[0x1f, 0x20, 0x03, 0xd5, 0x04, 0x00, 0x00, 0x94],
                &[0x1f, 0x20, 0x03, 0xd5, 0x05, 0x00, 0x00, 0x94],
            ),
        ];
        for &(id, param, input, expected) in cases {
            let sp = spec(id, param);
            let mut buf = input.to_vec();
            apply(sp, &mut buf).expect("apply");
            assert_eq!(buf, expected, "apply id={id:#x} param={param}");
            invert(sp, &mut buf).expect("invert");
            assert_eq!(buf, input, "invert id={id:#x} param={param}");
        }
    }

    #[test]
    fn delta_roundtrips_all_params_and_lengths() {
        for param in 0..=3u8 {
            let sp = spec(0x01, param);
            for len in 0..=80usize {
                let original = lcg(len, 0x1234_5678 ^ u32::from(param) ^ len as u32);
                let mut buf = original.clone();
                apply(sp, &mut buf).expect("apply");
                let mut again = buf.clone();
                invert(sp, &mut again).expect("invert");
                assert_eq!(again, original, "param={param} len={len}");
                if len <= (1usize << param) {
                    assert_eq!(buf, original, "short delta must be identity");
                }
            }
        }
    }

    #[test]
    fn shuffle_matches_reference_and_roundtrips() {
        for param in 1..=4u8 {
            let width = 1usize << param;
            let sp = spec(0x02, param);
            for len in 0..=97usize {
                let original = lcg(len, 0xdead_beef ^ len as u32);
                let mut buf = original.clone();
                apply(sp, &mut buf).expect("apply");
                assert_eq!(buf, shuffle_ref(&original, width, false));
                assert_eq!(
                    buf[original.len() - original.len() % width..],
                    original[original.len() - original.len() % width..],
                    "tail must stay in place"
                );
                let mut again = buf.clone();
                invert(sp, &mut again).expect("invert");
                assert_eq!(again, original);
            }
        }
    }

    #[test]
    fn blocked_shuffle_matches_reference_across_tiles_and_bounded_inverse() {
        let lengths = [
            0usize,
            1,
            2,
            3,
            63,
            64,
            65,
            127,
            255,
            1024,
            4097,
            8192,
            65 * 64 + 7,
            70 * 70 + 3,
        ];
        for param in 1..=4u8 {
            let width = 1usize << param;
            let sp = spec(0x02, param);
            for &len in &lengths {
                let original = lcg(len, 0x5eed_0000 ^ ((param as u32) << 8) ^ len as u32);
                let mut blocked = original.clone();
                apply(sp, &mut blocked).expect("blocked apply");
                assert_eq!(
                    blocked,
                    shuffle_ref(&original, width, false),
                    "apply param={param} len={len}"
                );

                let mut fast_inverse = blocked.clone();
                invert(sp, &mut fast_inverse).expect("blocked invert");
                assert_eq!(fast_inverse, original, "blocked invert len={len}");

                let mut bounded = blocked.clone();
                invert_bounded(sp, &mut bounded).expect("bounded invert");
                assert_eq!(bounded, original, "bounded invert len={len}");
            }
        }
    }

    #[test]
    fn invert_scratch_bytes_follows_shuffle_presence() {
        let with_shuffle = FilterChain::new(&[spec(0x01, 1), spec(0x02, 2)]).expect("chain");
        assert_eq!(invert_scratch_bytes(&with_shuffle, 4096), 4096);
        let without = FilterChain::new(&[spec(0x01, 1), spec(0x10, 0)]).expect("chain");
        assert_eq!(invert_scratch_bytes(&without, 4096), 0);
    }

    #[test]
    fn bcj_filters_roundtrip_arbitrary_and_tail_bytes() {
        for &(id, param) in &[(0x10u8, 0u8), (0x11, 0)] {
            let sp = spec(id, param);
            for len in 0..=130usize {
                let original = lcg(len, 0x0bad_f00d ^ len as u32);
                let mut buf = original.clone();
                apply(sp, &mut buf).expect("apply");
                let mut again = buf.clone();
                invert(sp, &mut again).expect("invert");
                assert_eq!(again, original, "id={id:#x} len={len}");
            }
        }
    }

    #[test]
    fn chain_order_matches_errata_and_roundtrips() {
        let chain = FilterChain::new(&[spec(0x01, 1), spec(0x02, 2)]).expect("chain");
        let original = vec![0x01, 0x02, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let mut buf = original.clone();
        apply_chain(&chain, &mut buf).expect("apply chain");
        assert_eq!(buf, [0x01, 0x20, 0x02, 0x20, 0x0f, 0x20, 0x1e, 0x20]);
        invert_chain(&chain, &mut buf).expect("invert chain");
        assert_eq!(buf, original);
    }

    #[test]
    fn chain_max_length_and_none_identity() {
        let specs = [spec(0x00, 0); 8];
        let chain = FilterChain::new(&specs).expect("8 entries allowed");
        assert_eq!(chain.len(), 8);
        let mut data = lcg(64, 7);
        let original = data.clone();
        apply_chain(&chain, &mut data).expect("apply none chain");
        assert_eq!(data, original);

        let nine = [spec(0x00, 0); 9];
        assert!(FilterChain::new(&nine).is_err());
    }

    #[test]
    fn invalid_specs_return_frame_and_do_not_mutate() {
        let invalid = [
            (0x00u8, 1u8),
            (0x01, 4),
            (0x02, 0),
            (0x02, 5),
            (0x10, 1),
            (0x11, 1),
            (0x12, 0),
            (0x03, 0),
            (0x20, 0),
            (0xe0, 0),
        ];
        for &(id, param) in &invalid {
            let sp = spec_raw(id, param);
            let mut buf = vec![1, 2, 3, 4];
            let before = buf.clone();
            let err = apply(sp, &mut buf).expect_err("invalid filter");
            assert_eq!(err.code, ErrorCode::Frame, "id={id:#x} param={param}");
            assert_eq!(buf, before);
            let err = invert(sp, &mut buf).expect_err("invalid filter");
            assert_eq!(err.code, ErrorCode::Frame, "id={id:#x} param={param}");
            assert_eq!(buf, before);
        }
    }

    fn spec_raw(id: u8, param: u8) -> FilterSpec {
        FilterSpec { id, param }
    }
}
