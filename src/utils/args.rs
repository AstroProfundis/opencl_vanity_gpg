use clap::{Parser, ValueEnum};
use std::{num::NonZeroUsize, sync::LazyLock};

pub static ARGS: LazyLock<Args> = LazyLock::new(if cfg!(debug_assertions) {
    Args::default
} else {
    Args::parse
});

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
pub struct Args {
    /// Cipher suite of the vanity key
    /// ed25519, ecdsa-****, rsa****, ed25519-rfc9580 => Primary key
    /// cv25519,  ecdh-****,          x25519-rfc9580  => Subkey
    /// *-rfc9580 use the native RFC 9580 algorithms, which GnuPG 2.4 cannot import:
    /// they are for RFC 9580 implementations such as Sequoia.
    /// Use gpg CLI for further editing of the key.
    #[arg(short, long, default_value_t, value_enum, verbatim_doc_comment)]
    pub cipher_suite: CipherSuite,

    /// OpenPGP compatible user ID
    #[arg(short, long, default_value_t = String::from("Dummy <dummy@example.com>"))]
    pub user_id: String,

    /// A pattern less than 40 chars for matching fingerprints
    /// Can be given multiple times to match any of the patterns
    /// > Format:
    /// * 0-9A-F are fixed, G-Z are wildcards
    /// * Other chars will be ignored
    /// * Case insensitive
    /// > Example:
    /// * 11XXXX** may output a fingerprint ends with 11222234 or 11AAAABF
    /// * 11XXYYZZ may output a fingerprint ends with 11223344 or 11AABBCC
    /// * -p 1111 -p 2222 may output a fingerprint ends with 1111 or 2222
    #[arg(short, long, verbatim_doc_comment)]
    pub pattern: Vec<String>,

    /// Also accept fingerprints at least this rare, whether or not they match a pattern
    /// Rarity is in hex digits: 8 is as unlikely as a pattern of 8 fixed digits
    /// It is the most unlikely of these regularities over all 40 digits:
    /// * lag-1: adjacent equal digits, e.g. runs like AAAA
    /// * lag-2: equal digits two apart, e.g. ABABAB
    /// * coincidences: equal digit pairs anywhere, i.e. few distinct digits used
    /// * tail-1..8: last digits repeating with that period, e.g. ...AAAA or ...739739
    #[arg(long, verbatim_doc_comment)]
    pub min_rarity: Option<f64>,

    /// OpenCL kernel function for uint h[5] for matching fingerprints
    /// Ignore the patterns and min rarity, and no estimate is given if this has been set
    /// > Example:
    /// * (h[4] & 0xFFFF)     == 0x1234     outputs a fingerprint ends with 1234
    /// * (h[0] & 0xFFFF0000) == 0xABCD0000 outputs a fingerprint starts with ABCD
    #[arg(short, long, verbatim_doc_comment)]
    pub filter: Option<String>,

    /// The dir where the vanity keys are saved
    #[arg(short, long)]
    pub output: Option<String>,

    /// Device ID to use, see --list-device
    /// Can be given multiple times to use multiple devices
    #[arg(short, long, verbatim_doc_comment)]
    pub device: Vec<usize>,

    /// Adjust it to maximum your device's usage
    #[arg(short, long)]
    pub thread: Option<usize>,

    /// Adjust it to maximum your device's usage
    #[arg(short, long, default_value_t = 1 << 9)]
    pub iteration: usize,

    /// Number of CPU threads generating keys for the devices
    /// Defaults to half of the logical CPUs, at least 1
    #[arg(long, verbatim_doc_comment)]
    pub cpu_threads: Option<NonZeroUsize>,

    /// Exit after a specified time in seconds
    #[arg(long)]
    pub timeout: Option<f64>,

    /// Exit after getting a vanity key
    #[arg(long, default_value_t = false)]
    pub oneshot: bool,

    /// Don't print progress
    #[arg(long, default_value_t = false)]
    pub no_progress: bool,

    /// Don't print armored secret key
    #[arg(long, default_value_t = false)]
    pub no_secret_key_logging: bool,

    /// Show available OpenCL devices then exit
    #[arg(long, default_value_t = false)]
    pub list_device: bool,

    /// Generate keys with future timestamps instead of past timestamps
    /// When true: search from start_timestamp forward in time (start_timestamp + 0 to max_time_range)
    /// When false: search from start_timestamp backward in time (start_timestamp - max_time_range to start_timestamp - 0)
    #[arg(long, default_value_t = false, verbatim_doc_comment)]
    pub future_timestamp: bool,

    /// Custom timestamp to start searching from (Unix timestamp)
    /// This is the base time point from which the search begins
    /// If not specified, uses current time as the starting point
    /// Example: 1640995200 (Jan 1, 2022 00:00:00 UTC)
    #[arg(long, verbatim_doc_comment)]
    pub start_timestamp: Option<i64>,

    /// Maximum time range to search in seconds
    /// future_timestamp =  true: search from start_timestamp to (start_timestamp + max_time_range)
    /// future_timestamp = false: search from (start_timestamp - max_time_range) to start_timestamp
    #[arg(long, verbatim_doc_comment, value_parser = clap::value_parser!(u32).range(1..))]
    pub max_time_range: Option<u32>,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            cipher_suite: CipherSuite::Ed25519,
            user_id: String::from("Dummy <dummy@example.com>"),
            pattern: vec![String::from("XXXYYYZZZWWW")],
            min_rarity: None,
            filter: None,
            output: None,
            device: vec![],
            thread: None,
            iteration: 512,
            cpu_threads: None,
            timeout: None,
            oneshot: true,
            no_progress: true,
            no_secret_key_logging: false,
            list_device: false,
            future_timestamp: false,
            start_timestamp: None,
            max_time_range: None,
        }
    }
}

/// Cipher Suites
#[derive(ValueEnum, Default, Clone, Copy, Debug)]
#[clap(rename_all = "kebab_case")]
pub enum CipherSuite {
    #[default]
    Ed25519,
    Cv25519,
    RSA2048,
    RSA3072,
    RSA4096,
    EcdhP256,
    EcdhP384,
    EcdhP521,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    Ed25519Rfc9580,
    X25519Rfc9580,
}
