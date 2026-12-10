mod args;
mod device;
mod key_pool;
mod pattern;
mod rarity;
mod vanity_key;

use std::fmt::Write;

pub use args::*;
pub use device::DeviceList;
use indicatif::*;
use indicatif_log_bridge::LogWrapper;
pub use key_pool::{spawn_key_pool, PreparedCandidate};
pub use pattern::HashPattern;
pub use rarity::RarityFilter;
pub use vanity_key::{KeyCandidate, VanitySecretKey};

/// Do SHA-1 padding manually
/// A SHA-1 block is 512 bit, so the output Vec<u32> length is a multiple of 16
pub fn manually_prepare_sha1(hashdata: Vec<u8>) -> Vec<u32> {
    // Length after padding
    // Fill with 0x80 0x00 ... to 448 mod 512 bit, which is 56 mod 64 bytes
    // plus u64's 8 bytes, the length is a multiple of 64
    let padded_length = hashdata.len() + (64 - ((hashdata.len() + 8) % 64)) + 8;
    let mut result_u8 = Vec::with_capacity(padded_length);
    result_u8.extend_from_slice(&hashdata);
    result_u8.push(0x80);
    result_u8.resize(padded_length, 0);

    // SHA-1 uses big-endian words and length
    let mut result_u32: Vec<u32> = result_u8
        .chunks_exact(4)
        .map(|word| u32::from_be_bytes(word.try_into().unwrap()))
        .collect();

    let bit_length = hashdata.len() * 8;
    result_u32[padded_length / 4 - 1] = (bit_length) as u32;
    result_u32[padded_length / 4 - 2] = (bit_length >> 32) as u32;
    result_u32
}

pub fn init_logger() -> MultiProgress {
    let logger = env_logger::Builder::from_env(
        env_logger::Env::default().filter_or(env_logger::DEFAULT_FILTER_ENV, "info"),
    )
    .format_indent(None)
    .build();

    let level = logger.filter();
    let multi = MultiProgress::new();

    LogWrapper::new(multi.clone(), logger).try_init().unwrap();
    log::set_max_level(level);

    multi
}

pub fn init_progress_bar(estimate: Option<f64>) -> ProgressBar {
    let bar = match estimate {
        Some(estimate) => ProgressBar::new(estimate as u64),
        None => ProgressBar::new_spinner(),
    };

    bar.set_style(
        ProgressStyle::default_spinner()
            .template("[{elapsed_precise}] {bar:50.cyan/blue} {progress} {rate} > {eta_precise}")
            .unwrap()
            .progress_chars("##-")
            .with_key("progress", |state: &ProgressState, w: &mut dyn Write| {
                write!(
                    w,
                    "{}/{}",
                    format_number(state.pos() as f64),
                    match state.len() {
                        None => "???".to_string(),
                        Some(x) => format_number(x as f64),
                    }
                )
                .unwrap()
            })
            .with_key("rate", |state: &ProgressState, w: &mut dyn Write| {
                write!(
                    w,
                    "{} hash/s",
                    format_number((state.pos() as f64) / state.elapsed().as_secs_f64()),
                )
                .unwrap()
            }),
    );

    bar
}

pub fn format_number(v: impl Into<f64>) -> String {
    match Into::<f64>::into(v) {
        v if v >= 1e12f64 => {
            format!("{:.02}T", v / 1e12f64)
        }
        v if v >= 1e9f64 => {
            format!("{:.02}B", v / 1e9f64)
        }
        v if v >= 1e6f64 => {
            format!("{:.02}M", v / 1e6f64)
        }
        v if v >= 1e3f64 => {
            format!("{:.02}K", v / 1e3f64)
        }
        v => {
            format!("{v:.02}")
        }
    }
}

/// Refine the expected hashes per hit from observed hits.
///
/// The theoretical estimate, if any, acts as one pseudo-observation, so the
/// result starts at the prior and converges to the empirical mean as hits
/// accumulate. Without a prior, the empirical mean is used once a hit is seen.
pub fn refine_estimate(prior: Option<f64>, total_hashed: u64, hits: u64) -> Option<f64> {
    match prior {
        Some(prior) => Some((prior + total_hashed as f64) / (1 + hits) as f64),
        None if hits > 0 => Some(total_hashed as f64 / hits as f64),
        None => None,
    }
}

/// Format Unix seconds as RFC 3339, falling back to the bare number when out of range
pub fn format_timestamp(seconds: i64) -> String {
    jiff::Timestamp::from_second(seconds).map_or_else(|_| seconds.to_string(), |t| t.to_string())
}

/// How one kernel launch spreads its threads over several keys
#[derive(Debug, PartialEq, Eq)]
pub struct LaunchShape {
    pub threads_per_key: usize,
    pub keys: usize,
    /// Timestamps tried per key in one launch
    pub hashes_per_key: u64,
}

/// Keeps the per-key thread count a multiple of common work-group sizes,
/// so the driver is not forced into tiny work groups
const THREADS_PER_KEY_ALIGN: usize = 256;
/// Bounds the per-launch memory and the keys generated ahead for tiny time ranges
const MAX_KEYS_PER_LAUNCH: usize = 1 << 16;

/// Split a launch of `threads` threads doing `iteration` hashes each among keys.
///
/// A time range shorter than what one launch covers would leave most threads idle,
/// so the launch then searches several keys side by side instead.
pub fn launch_shape(threads: usize, iteration: usize, max_time_range: Option<u32>) -> LaunchShape {
    let full = threads as u64 * iteration as u64;
    let hashes_per_key = max_time_range.map_or(full, |range| full.min(range.into()));
    if hashes_per_key == full {
        return LaunchShape {
            threads_per_key: threads,
            keys: 1,
            hashes_per_key,
        };
    }

    let threads_per_key = (hashes_per_key.div_ceil(iteration as u64) as usize)
        .next_multiple_of(THREADS_PER_KEY_ALIGN)
        .min(threads);
    LaunchShape {
        threads_per_key,
        keys: (threads / threads_per_key).clamp(1, MAX_KEYS_PER_LAUNCH),
        hashes_per_key,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_timestamp_prints_rfc3339_or_falls_back() {
        assert_eq!(format_timestamp(1_640_995_200), "2022-01-01T00:00:00Z");
        assert_eq!(format_timestamp(i64::MAX), i64::MAX.to_string());
    }

    #[test]
    fn launch_shape_uses_one_key_when_the_range_fills_a_launch() {
        let expected = LaunchShape {
            threads_per_key: 1 << 20,
            keys: 1,
            hashes_per_key: 1 << 29,
        };
        assert_eq!(launch_shape(1 << 20, 512, None), expected);
        assert_eq!(launch_shape(1 << 20, 512, Some(u32::MAX)), expected);
    }

    #[test]
    fn launch_shape_splits_short_ranges_across_keys() {
        // One day needs 169 threads of 512 iterations, rounded up to 256 threads
        assert_eq!(
            launch_shape(1 << 20, 512, Some(86400)),
            LaunchShape {
                threads_per_key: 256,
                keys: 4096,
                hashes_per_key: 86400,
            }
        );
        // A range just short of a full launch still fits a single key
        assert_eq!(launch_shape(1 << 20, 512, Some((1 << 29) - 1)).keys, 1);
    }

    #[test]
    fn launch_shape_caps_keys_per_launch() {
        let shape = launch_shape(1 << 26, 512, Some(1));
        assert_eq!(shape.threads_per_key, 256);
        assert_eq!(shape.keys, MAX_KEYS_PER_LAUNCH);
    }

    #[test]
    fn manually_prepare_sha1_pads_to_big_endian_words() {
        // FIPS 180-4 example: "abc" is one block ending with the 24-bit length
        let words = manually_prepare_sha1(b"abc".to_vec());
        assert_eq!(words.len(), 16);
        assert_eq!(words[0], 0x61626380);
        assert!(words[1..15].iter().all(|&w| w == 0));
        assert_eq!(words[15], 24);

        // 56 bytes leave no room for the length, so padding spills into a second block
        let words = manually_prepare_sha1(vec![0xAB; 56]);
        assert_eq!(words.len(), 32);
        assert_eq!(words[13], 0xABABABAB);
        assert_eq!(words[14], 0x80000000);
        assert_eq!(words[31], 56 * 8);
    }

    #[test]
    fn refine_estimate_without_hits_keeps_prior() {
        assert_eq!(refine_estimate(Some(100.0), 0, 0), Some(100.0));
        assert_eq!(refine_estimate(None, 0, 0), None);
    }

    #[test]
    fn refine_estimate_without_prior_uses_empirical_mean() {
        assert_eq!(refine_estimate(None, 300, 2), Some(150.0));
    }

    #[test]
    fn refine_estimate_blends_prior_with_observations() {
        assert_eq!(refine_estimate(Some(100.0), 500, 3), Some(150.0));
        // Prior weight shrinks as hits accumulate
        let est = refine_estimate(Some(100.0), 200_000, 1_000).unwrap();
        assert!((est - 199.9).abs() < 0.01);
    }
}
