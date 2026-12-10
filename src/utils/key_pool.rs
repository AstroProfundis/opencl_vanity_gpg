use std::thread;

use crossbeam_channel::{bounded, Receiver};
use log::error;
use rand::thread_rng;

use super::{manually_prepare_sha1, CipherSuite, KeyCandidate};

/// A key candidate with its fingerprint data padded into SHA-1 blocks
pub struct PreparedCandidate {
    pub candidate: KeyCandidate,
    pub hashdata: Vec<u32>,
}

/// Generate key candidates on background threads, so devices never wait on key generation.
///
/// At most `capacity` candidates are kept ready; the threads stop once every receiver is dropped.
pub fn spawn_key_pool(
    cipher_suite: CipherSuite,
    timestamp: u32,
    threads: usize,
    capacity: usize,
) -> Receiver<PreparedCandidate> {
    let (tx, rx) = bounded(capacity);
    for _ in 0..threads {
        let tx = tx.clone();
        thread::spawn(move || {
            let mut rng = thread_rng();
            loop {
                let candidate = match KeyCandidate::new(cipher_suite, &mut rng) {
                    Ok(candidate) => candidate,
                    Err(e) => {
                        error!("Key generation failed: {e:#}");
                        return;
                    }
                };
                let hashdata = manually_prepare_sha1(candidate.hashdata(timestamp));
                if tx
                    .send(PreparedCandidate {
                        candidate,
                        hashdata,
                    })
                    .is_err()
                {
                    return;
                }
            }
        });
    }
    rx
}
