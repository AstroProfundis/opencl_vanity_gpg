//! How unlikely the regularity of a fingerprint is for uniformly random hex digits.
//!
//! Each statistic counts some regularity of the 40 digits, and its upper tail
//! P(stat >= x) under uniform digits is computed exactly. The rarity is -log16 of
//! that tail: the number of fixed hex digits a pattern would need to be as unlikely.
//! Statistics are combined by their smallest tail (Tippett's method), so the chance
//! of a random fingerprint passing is at most the sum of the tails at the thresholds.

use std::fmt;

use anyhow::{bail, Result};

const DIGITS: usize = 40;
const SYMBOLS: usize = 16;

/// In the order of the statistics everywhere in this module:
/// * lag-1: adjacent equal digits, high for runs such as AAAA
/// * lag-2: equal digits two apart, high for repeating pairs such as ABAB
/// * coincidences: equal pairs anywhere (index of coincidence), high when few
///   distinct digits are used, i.e. when the Rényi-2 entropy of the digits is low
const STAT_NAMES: [&str; 3] = ["lag-1", "lag-2", "coincidences"];

pub struct RarityFilter {
    /// tails[s][x] = P(stat s >= x), ending with a 0 past the largest value
    tails: [Vec<f64>; 3],
    /// Smallest value of each statistic whose tail is at most 16^-min_rarity
    thresholds: [usize; 3],
}

impl RarityFilter {
    pub fn new(min_rarity: f64) -> Result<Self> {
        if !(min_rarity.is_finite() && min_rarity > 0.0) {
            bail!("Invalid min rarity: {min_rarity}");
        }
        let tails = [
            lag_tail(DIGITS, 1),
            lag_tail(DIGITS, 2),
            coincidence_tail(DIGITS),
        ];
        // The slack keeps a tail landing exactly on the bound from being lost to rounding
        let bound = (SYMBOLS as f64).powf(-min_rarity) * (1.0 + 1e-9);
        let thresholds = tails.each_ref().map(|tail| {
            tail.iter()
                .position(|&p| p <= bound)
                .expect("tails end with 0")
        });
        let filter = Self { tails, thresholds };
        // One digit throughout is the rarest fingerprint, at 16^-39
        if filter.probability() == 0.0 {
            bail!("Min rarity {min_rarity} is beyond the rarest fingerprint, 39");
        }
        Ok(filter)
    }

    /// OpenCL expression over uint h[5], using the helpers in shader.cl
    pub fn filter(&self) -> String {
        let [lag1, lag2, coincidences] = self.thresholds;
        format!(
            "(equal_digits(h, 1) >= {lag1}) || (equal_digits(h, 2) >= {lag2}) || (coincidences(h) >= {coincidences})"
        )
    }

    /// Upper bound of the chance that a random fingerprint passes
    pub fn probability(&self) -> f64 {
        self.tails
            .iter()
            .zip(self.thresholds)
            .map(|(tail, threshold)| tail[threshold])
            .sum()
    }

    pub fn is_match(&self, fingerprint: &[u8]) -> bool {
        fingerprint.len() * 2 == DIGITS
            && stats(&digits(fingerprint))
                .iter()
                .zip(self.thresholds)
                .any(|(&stat, threshold)| stat >= threshold)
    }

    /// None for a fingerprint that is not 40 hex digits long
    pub fn measure(&self, fingerprint: &[u8]) -> Option<Rarity> {
        if fingerprint.len() * 2 != DIGITS {
            return None;
        }
        let stats = stats(&digits(fingerprint));
        let score = self
            .tails
            .iter()
            .zip(stats)
            .map(|(tail, stat)| rarity_of(tail[stat]))
            .fold(0.0, f64::max);
        Some(Rarity { stats, score })
    }
}

impl fmt::Display for RarityFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (name, threshold)) in STAT_NAMES.iter().zip(self.thresholds).enumerate() {
            if i > 0 {
                write!(f, " or ")?;
            }
            write!(f, "{name} >= {threshold}")?;
        }
        Ok(())
    }
}

pub struct Rarity {
    stats: [usize; 3],
    /// Rarity of the most unlikely statistic
    pub score: f64,
}

impl fmt::Display for Rarity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.2} (", self.score)?;
        for (i, (name, stat)) in STAT_NAMES.iter().zip(self.stats).enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            write!(f, "{name} {stat}")?;
        }
        write!(f, ")")
    }
}

/// -log16 p; abs keeps p = 1 from giving -0
fn rarity_of(p: f64) -> f64 {
    p.log(SYMBOLS as f64).abs()
}

/// Hex digits, most significant first as the fingerprint is printed
fn digits(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().flat_map(|b| [b >> 4, b & 0xF]).collect()
}

fn stats(digits: &[u8]) -> [usize; 3] {
    let equal_at = |lag: usize| {
        digits
            .iter()
            .zip(&digits[lag..])
            .filter(|(a, b)| a == b)
            .count()
    };
    let mut counts = [0usize; SYMBOLS];
    for &d in digits {
        counts[d as usize] += 1;
    }
    let coincidences = counts.iter().map(|c| c * c.saturating_sub(1) / 2).sum();
    [equal_at(1), equal_at(2), coincidences]
}

fn suffix_sums(pmf: Vec<f64>) -> Vec<f64> {
    let mut tail = vec![0.0; pmf.len() + 1];
    for x in (0..pmf.len()).rev() {
        tail[x] = tail[x + 1] + pmf[x];
    }
    tail
}

/// Tail of the number of equal digits `lag` apart among `len` uniform digits.
/// The equalities along each residue class mod `lag` form a chain of independent
/// events, so the count is exactly Binomial(len - lag, 1/16).
fn lag_tail(len: usize, lag: usize) -> Vec<f64> {
    let n = len - lag;
    let p = 1.0 / SYMBOLS as f64;
    let mut binomial = 1.0;
    let mut pmf = Vec::with_capacity(n + 1);
    for k in 0..=n {
        pmf.push(binomial * p.powi(k as i32) * (1.0 - p).powi((n - k) as i32));
        binomial = binomial * (n - k) as f64 / (k + 1) as f64;
    }
    suffix_sums(pmf)
}

/// Tail of the number of equal pairs among `len` uniform digits.
/// A digit histogram c has probability len! / 16^len * prod(1 / c_v!), so the
/// products are summed by digits placed and pairs formed, one symbol at a time.
fn coincidence_tail(len: usize) -> Vec<f64> {
    let max_pairs = len * len.saturating_sub(1) / 2;
    let inv_factorial: Vec<f64> = (0..=len)
        .scan(1.0, |f, k| {
            if k > 0 {
                *f /= k as f64;
            }
            Some(*f)
        })
        .collect();

    let mut weight = vec![vec![0.0; max_pairs + 1]; len + 1];
    weight[0][0] = 1.0;
    for _ in 0..SYMBOLS {
        let mut next = vec![vec![0.0; max_pairs + 1]; len + 1];
        for placed in 0..=len {
            for pairs in 0..=max_pairs {
                let w = weight[placed][pairs];
                if w == 0.0 {
                    continue;
                }
                for k in 0..=len - placed {
                    next[placed + k][pairs + k * k.saturating_sub(1) / 2] += w * inv_factorial[k];
                }
            }
        }
        weight = next;
    }

    let scale: f64 = (1..=len).map(|k| k as f64 / SYMBOLS as f64).product();
    suffix_sums(weight[len].iter().map(|w| w * scale).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pmf(tail: &[f64]) -> Vec<f64> {
        tail.windows(2).map(|w| w[0] - w[1]).collect()
    }

    #[test]
    fn tails_match_exhaustive_enumeration() {
        const LEN: usize = 4;
        let total = SYMBOLS.pow(LEN as u32);
        let mut counts: [Vec<usize>; 3] = Default::default();
        for (stat, max) in counts
            .iter_mut()
            .zip([LEN - 1, LEN - 2, LEN * (LEN - 1) / 2])
        {
            stat.resize(max + 1, 0);
        }
        for n in 0..total {
            let digits: Vec<u8> = (0..LEN).map(|i| (n >> (4 * i) & 0xF) as u8).collect();
            for (count, stat) in counts.iter_mut().zip(stats(&digits)) {
                count[stat] += 1;
            }
        }

        let tails = [lag_tail(LEN, 1), lag_tail(LEN, 2), coincidence_tail(LEN)];
        for (tail, count) in tails.iter().zip(&counts) {
            for (p, &c) in pmf(tail).iter().zip(count) {
                assert!((p - c as f64 / total as f64).abs() < 1e-12);
            }
        }
    }

    #[test]
    fn tails_start_at_one_and_end_at_zero() {
        for tail in [
            lag_tail(DIGITS, 1),
            lag_tail(DIGITS, 2),
            coincidence_tail(DIGITS),
        ] {
            assert!((tail[0] - 1.0).abs() < 1e-12);
            assert_eq!(*tail.last().unwrap(), 0.0);
        }
    }

    #[test]
    fn thresholds_are_the_smallest_within_the_bound() {
        for min_rarity in [4.0, 8.0, 12.5] {
            let filter = RarityFilter::new(min_rarity).unwrap();
            let bound = 16f64.powf(-min_rarity);
            for (tail, threshold) in filter.tails.iter().zip(filter.thresholds) {
                assert!(tail[threshold] <= bound);
                assert!(tail[threshold - 1] > bound);
            }
            assert!(filter.probability() <= 3.0 * bound);
        }
    }

    #[test]
    fn rarity_is_in_hex_digits() {
        let filter = RarityFilter::new(8.0).unwrap();
        // 16 of 39 adjacent pairs equal: P = 16^-7.7, see the binomial tail
        let rarity = rarity_of(filter.tails[0][16]);
        assert!((rarity - 7.7).abs() < 0.05, "{rarity}");

        // One digit throughout: every statistic hits its maximum, 16 / 16^40 = 16^-39
        let constant = filter.measure(&[0x77; 20]).unwrap();
        assert!((constant.score - 39.0).abs() < 1e-6, "{}", constant.score);
        assert!(filter.is_match(&[0x77; 20]));

        // The rarest fingerprint is still reachable at its own rarity
        let rarest = RarityFilter::new(39.0).unwrap();
        assert!(rarest.is_match(&[0x77; 20]));
    }

    #[test]
    fn regular_fingerprints_pass_and_typical_ones_do_not() {
        let filter = RarityFilter::new(8.0).unwrap();
        let typical = hex::decode("1A7C93E05BF2846D0C5A9B13E7F26D48A0B5C1E9").unwrap();
        assert!(!filter.is_match(&typical));
        assert!(filter.measure(&typical).unwrap().score < 2.0);

        // Only 0, 1 and 8 with no adjacent repeats: caught by coincidences alone
        let few_digits = hex::decode("1080181018080181081018101808018108101801").unwrap();
        let rarity = filter.measure(&few_digits).unwrap();
        assert_eq!(rarity.stats[0], 0);
        assert!(filter.is_match(&few_digits), "{rarity}");

        // Not a v4 fingerprint
        assert!(!filter.is_match(&[0x77; 32]));
        assert!(filter.measure(&[0x77; 32]).is_none());
    }

    /// Line by line port of equal_digits in shader.cl
    fn shader_equal_digits(h: &[u32; 5], lag: u32) -> usize {
        let mut count = 0;
        for i in 0..5 {
            let mut next = h[i] << (4 * lag);
            if i < 4 {
                next |= h[i + 1] >> (32 - 4 * lag);
            }
            let mut t = h[i] ^ next;
            t |= t >> 2;
            t |= t >> 1;
            let mut zero = !t & 0x11111111;
            if i == 4 {
                zero &= 0x11111111 << (4 * lag);
            }
            count += zero.count_ones() as usize;
        }
        count
    }

    /// Line by line port of coincidences in shader.cl
    fn shader_coincidences(h: &[u32; 5]) -> usize {
        let plane = |w: u32, k: u32| (w >> k) & 0x11111111;
        let lo: [u32; 4] = std::array::from_fn(|k| {
            let k = k as u32;
            plane(h[0], k) | plane(h[1], k) << 1 | plane(h[2], k) << 2 | plane(h[3], k) << 3
        });
        let hi: [u32; 4] = std::array::from_fn(|k| plane(h[4], k as u32));
        let pick =
            |p: &[u32; 4], k: usize, v: usize| if v & 1 << (k % 2) != 0 { p[k] } else { !p[k] };
        let squares: u32 = (0..16)
            .map(|v| {
                let (low, high) = (v & 3, v >> 2);
                let c = (pick(&lo, 0, low)
                    & pick(&lo, 1, low)
                    & pick(&lo, 2, high)
                    & pick(&lo, 3, high))
                .count_ones()
                    + (pick(&hi, 0, low)
                        & pick(&hi, 1, low)
                        & pick(&hi, 2, high)
                        & pick(&hi, 3, high)
                        & 0x11111111)
                        .count_ones();
                c * c
            })
            .sum();
        ((squares - 40) / 2) as usize
    }

    #[test]
    fn shader_algorithms_match_reference() {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let mut fingerprints = vec![[0u8; 20], [0x77; 20], [0x12; 20], [0xAB; 20]];
        fingerprints.extend((0..10_000).map(|_| {
            // Few distinct digits so that the counts reach high values too
            let alphabet: u8 = rng.gen_range(1..=16);
            std::array::from_fn(|_| rng.gen_range(0..alphabet) << 4 | rng.gen_range(0..alphabet))
        }));
        for fp in fingerprints {
            let h: [u32; 5] =
                std::array::from_fn(|i| u32::from_be_bytes(fp[4 * i..][..4].try_into().unwrap()));
            let expected = stats(&digits(&fp));
            assert_eq!(
                [
                    shader_equal_digits(&h, 1),
                    shader_equal_digits(&h, 2),
                    shader_coincidences(&h)
                ],
                expected,
                "{}",
                hex::encode_upper(fp)
            );
        }
    }

    #[test]
    fn rejects_invalid_min_rarity() {
        for min_rarity in [0.0, -1.0, 39.5, f64::NAN, f64::INFINITY] {
            assert!(RarityFilter::new(min_rarity).is_err());
        }
    }
}
