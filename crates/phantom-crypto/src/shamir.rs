//! Shamir secret sharing (2-of-3) over GF(256).
//!
//! The multi-path tunnel shares every encrypted cell among its three circuits
//! ([`crate::multipath`]): any two shares recover it, one alone is random
//! bytes. The shares carry no authentication of their own; the MACs of the
//! paths and the tag of the cell do that.
//!
//! # Why not the `sharks` crate
//!
//! `sharks` is unmaintained and affected by RUSTSEC-2024-0398: its random
//! polynomial coefficients were drawn from `1..=255`, so a coefficient could
//! never be zero. Re-sharing the same secret many times then leaks it by
//! exclusion. This module draws **every** coefficient uniformly from
//! `0..=255`, so no value can be excluded.

use rand::RngExt;
use zeroize::Zeroizing;

/// Number of shares, one per circuit.
pub const SHARE_COUNT: usize = 3;

/// Minimum number of shares required for reconstruction.
pub const THRESHOLD: usize = 2;

/// Reduction polynomial of GF(256): `x^8 + x^4 + x^3 + x + 1` (0x11B), the AES
/// polynomial, which is irreducible.
const GF_POLY: u8 = 0x1b;

/// Multiplies two GF(256) elements (Russian peasant, constant 8 rounds, no
/// branch that depends on the operands).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        product ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (GF_POLY & carry);
        b >>= 1;
    }
    product
}

/// Multiplicative inverse in GF(256); `0` has no inverse.
fn gf_inv(value: u8) -> Option<u8> {
    if value == 0 {
        return None;
    }
    // a^254 == a^-1 in GF(256)* (Fermat), computed by square-and-multiply.
    let mut result = 1u8;
    let mut base = value;
    let mut exponent = 254u8;
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    Some(result)
}

/// Lagrange weights at `x = 0` for the points `x_a` and `x_b`.
fn weights_at_zero(x_a: u8, x_b: u8) -> Option<(u8, u8)> {
    // l_a(0) = x_b / (x_b - x_a), l_b(0) = x_a / (x_a - x_b); in GF(2^n)
    // subtraction is XOR. Equal points have no inverse.
    let denominator = gf_inv(x_a ^ x_b)?;
    Some((gf_mul(x_b, denominator), gf_mul(x_a, denominator)))
}

/// Shares `secret` among the points `1..=SHARE_COUNT`, any two of which
/// recover it. The values do not include the x coordinate.
///
/// Every byte gets its own slope, uniform over the whole field *including
/// zero* (RUSTSEC-2024-0398), so a single share is independent of `secret`.
pub(crate) fn deal(secret: &[u8]) -> [Vec<u8>; SHARE_COUNT] {
    let mut slopes = Zeroizing::new(vec![0u8; secret.len()]);
    rand::rng().fill(&mut slopes[..]);
    std::array::from_fn(|index| {
        let x = share_point(index);
        secret
            .iter()
            .zip(slopes.iter())
            .map(|(byte, slope)| byte ^ gf_mul(*slope, x))
            .collect()
    })
}

/// Recovers what [`deal`] shared from the values at two distinct points.
pub(crate) fn interpolate(x_a: u8, a: &[u8], x_b: u8, b: &[u8]) -> Option<Vec<u8>> {
    if a.len() != b.len() {
        return None;
    }
    let (weight_a, weight_b) = weights_at_zero(x_a, x_b)?;
    Some(
        a.iter()
            .zip(b)
            .map(|(a, b)| gf_mul(*a, weight_a) ^ gf_mul(*b, weight_b))
            .collect(),
    )
}

/// x coordinate of share `index`. Never 0, which would be the secret itself.
pub(crate) const fn share_point(index: usize) -> u8 {
    index as u8 + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_two_shares_recover_the_secret() {
        let secret: Vec<u8> = (0..=255).collect();
        let shares = deal(&secret);
        for (a, b) in [(0, 1), (0, 2), (1, 2), (2, 1)] {
            let recovered = interpolate(share_point(a), &shares[a], share_point(b), &shares[b]);
            assert_eq!(recovered.as_ref(), Some(&secret), "shares {a} and {b}");
        }
        assert!(
            (0..SHARE_COUNT).all(|index| share_point(index) != 0),
            "x = 0 would be the secret"
        );
    }

    /// RUSTSEC-2024-0398: coefficients must be uniform over the whole field, so
    /// a zero slope must occur. With the biased `sharks` dealer it never could.
    #[test]
    fn slope_is_uniform_including_zero() {
        // slope = (y1 ^ y2) / (x1 ^ x2)
        let denominator = gf_inv(share_point(0) ^ share_point(1)).expect("invertible");
        let shares = deal(&[0x78; 4096]);
        let zero_slopes = shares[0]
            .iter()
            .zip(&shares[1])
            .filter(|(a, b)| gf_mul(*a ^ *b, denominator) == 0)
            .count();
        // P(zero slope) = 1/256, so 4096 samples give ~16 zeros and a
        // probability below 1e-7 of observing none by chance.
        assert!(
            zero_slopes > 0,
            "zero coefficients must be possible (unbiased dealer)"
        );
    }

    #[test]
    fn shares_are_fresh_on_every_split() {
        let secret = [0x33; 32];
        assert_ne!(deal(&secret), deal(&secret));
    }

    #[test]
    fn gf_arithmetic_matches_known_values() {
        // AES field: 0x57 * 0x83 == 0xc1 (FIPS-197 example).
        assert_eq!(gf_mul(0x57, 0x83), 0xc1);
        assert_eq!(gf_mul(1, 0x42), 0x42);
        assert_eq!(gf_mul(0, 0x42), 0);
        for value in 1..=255u8 {
            let inverse = gf_inv(value).expect("invertible");
            assert_eq!(gf_mul(value, inverse), 1, "value {value:#04x}");
        }
        assert!(gf_inv(0).is_none());
        // Interpolating the line f(x) = s ^ 3x through x=1,2 must give f(0) = s.
        let s = 0x5Au8;
        let y_a = s ^ gf_mul(3, 1);
        let y_b = s ^ gf_mul(3, 2);
        assert_eq!(interpolate(1, &[y_a], 2, &[y_b]), Some(vec![s]));
        assert_eq!(interpolate(1, &[y_a], 1, &[y_b]), None);
        assert_eq!(interpolate(1, &[y_a], 2, &[y_b, 0]), None);
    }

    /// Every product and every inverse, against the definition: carry-less
    /// multiplication followed by long division by the AES polynomial.
    #[test]
    fn field_arithmetic_is_exact() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                let mut wide = (0..8)
                    .filter(|bit| b >> bit & 1 == 1)
                    .fold(0u16, |sum, bit| sum ^ u16::from(a) << bit);
                for bit in (8..16).rev() {
                    if wide >> bit & 1 == 1 {
                        wide ^= 0x11B << (bit - 8);
                    }
                }
                assert_eq!(u16::from(gf_mul(a, b)), wide, "{a} * {b}");
            }
            assert_eq!(
                gf_inv(a).map(|inverse| gf_mul(a, inverse)),
                (a != 0).then_some(1)
            );
        }
    }
}
