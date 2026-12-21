//! Conformance-only Reed-Solomon reference over GF(2^8) (spec v0.7 §4.7).
//!
//! Primitive polynomial 0x11D, generator alpha = 2, evaluation points
//! `x_i = alpha^i`. Data shards are treated as evaluations of a polynomial
//! of degree < k at x_0..x_{k-1}; parity shards are its evaluations at
//! x_k..x_{k+r-1}. Erasure recovery interpolates from any k survivors.
//! Production FEC integration is M3; this module exists only to generate
//! and test V0.14.

use pakt_spec::error::{ErrorCode, PaktError};

const POLY_LOW: u8 = 0x1d; // x^8 + x^4 + x^3 + x^2 + 1 = 0x11D

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            acc ^= a;
        }
        let hi = a & 0x80 != 0;
        a <<= 1;
        if hi {
            a ^= POLY_LOW;
        }
        b >>= 1;
    }
    acc
}

fn gf_pow(mut base: u8, mut exp: u16) -> u8 {
    let mut acc = 1u8;
    while exp > 0 {
        if exp & 1 != 0 {
            acc = gf_mul(acc, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    acc
}

fn gf_inv(a: u8) -> Result<u8, PaktError> {
    if a == 0 {
        return Err(format_err("division by zero in GF(256)"));
    }
    Ok(gf_pow(a, 254))
}

/// x_i = alpha^i, alpha = 2, for i in 0..count (count <= 255).
pub fn eval_points(count: usize) -> Result<Vec<u8>, PaktError> {
    if count == 0 || count > 255 {
        return Err(format_err("evaluation point count out of range"));
    }
    let mut out = Vec::with_capacity(count);
    let mut x = 1u8;
    for _ in 0..count {
        out.push(x);
        x = gf_mul(x, 2);
    }
    Ok(out)
}

fn lagrange_eval(xs: &[u8], ys: &[u8], target: u8) -> Result<u8, PaktError> {
    if xs.len() != ys.len() || xs.is_empty() {
        return Err(format_err("invalid interpolation inputs"));
    }
    let mut total = 0u8;
    for i in 0..xs.len() {
        let mut num = 1u8;
        let mut den = 1u8;
        for j in 0..xs.len() {
            if i == j {
                continue;
            }
            num = gf_mul(num, target ^ xs[j]);
            den = gf_mul(den, xs[i] ^ xs[j]);
        }
        let basis = gf_mul(num, gf_inv(den)?);
        total ^= gf_mul(ys[i], basis);
    }
    Ok(total)
}

/// Encode a single byte-position vector into r parity bytes.
pub fn parity_bytes(data: &[u8], r: usize) -> Result<Vec<u8>, PaktError> {
    let k = data.len();
    if !(4..=64).contains(&k) || !(1..=8).contains(&r) || k + r > 255 {
        return Err(format_err("RS parameters out of range"));
    }
    let points = eval_points(k + r)?;
    let mut out = Vec::with_capacity(r);
    for &target in &points[k..] {
        out.push(lagrange_eval(&points[..k], data, target)?);
    }
    Ok(out)
}

/// Recover missing shard bytes from any k survivors.
/// `shards` has length k+r; `None` marks erased positions.
pub fn recover_bytes(shards: &[Option<u8>], k: usize, r: usize) -> Result<Vec<u8>, PaktError> {
    if !(4..=64).contains(&k) || !(1..=8).contains(&r) || k + r > 255 || shards.len() != k + r {
        return Err(format_err("RS parameters out of range"));
    }
    let points = eval_points(k + r)?;
    let survivors: Vec<usize> = shards
        .iter()
        .enumerate()
        .filter_map(|(i, value)| value.map(|_| i))
        .collect();
    if survivors.len() < k {
        return Err(format_err("not enough survivors for RS recovery"));
    }
    let xs: Vec<u8> = survivors[..k].iter().map(|&i| points[i]).collect();
    let ys: Vec<u8> = survivors[..k]
        .iter()
        .map(|&i| shards[i].unwrap_or(0))
        .collect();
    let mut out = Vec::with_capacity(k);
    for i in 0..k {
        match shards[i] {
            Some(value) => out.push(value),
            None => out.push(lagrange_eval(&xs, &ys, points[i])?),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v014_rs_vectors_match_spec() {
        assert_eq!(
            parity_bytes(&[0x01, 0x02, 0x03, 0x04], 2).unwrap(),
            [0xd6, 0x36]
        );
        assert_eq!(
            parity_bytes(&[0xff, 0x00, 0xaa, 0x55], 2).unwrap(),
            [0x58, 0xbd]
        );
    }

    #[test]
    fn v014_erasure_recovery_from_any_k_shards() {
        let data = [0x01, 0x02, 0x03, 0x04];
        let parity = parity_bytes(&data, 2).unwrap();
        let full: Vec<Option<u8>> = data.iter().chain(parity.iter()).map(|b| Some(*b)).collect();
        for a in 0..6 {
            for b in (a + 1)..6 {
                let mut damaged = full.clone();
                damaged[a] = None;
                damaged[b] = None;
                assert_eq!(recover_bytes(&damaged, 4, 2).unwrap(), data);
            }
        }
        let mut three_lost = full.clone();
        three_lost[0] = None;
        three_lost[1] = None;
        three_lost[2] = None;
        assert!(recover_bytes(&three_lost, 4, 2).is_err());
    }
}
