use anyhow::{bail, Context};
use log::*;
use ocl::{Buffer, Device, Platform, ProQue};
use pgp::types::KeyDetails as _;
use rand::thread_rng;
use std::{
    fs,
    num::NonZeroUsize,
    path::Path,
    str::FromStr,
    sync::{mpsc::*, LazyLock},
    thread,
    time::{Duration, Instant},
    usize,
};
use utils::ARGS;
use utils::*;

mod utils;

fn main() -> anyhow::Result<()> {
    let bars = init_logger();

    debug!("{:#?}", LazyLock::force(&ARGS));

    let device_list = utils::DeviceList::new()?;

    if ARGS.list_device {
        info!("Available OpenCL devices: \n");
        for (i, device) in device_list.iter().enumerate() {
            println!("Device #{i} - {device:?}");
        }
        return Ok(());
    }

    let devices = if ARGS.device.is_empty() {
        vec![Device::first(Platform::default())?]
    } else {
        ARGS.device
            .iter()
            .map(|&i| match device_list.get(i) {
                Some(info) => Ok(info.device),
                None => bail!("Device #{i} not found, see --list-device"),
            })
            .collect::<anyhow::Result<Vec<_>>>()?
    };

    // Determine the starting timestamp
    let start_timestamp = ARGS
        .start_timestamp
        .unwrap_or_else(|| jiff::Timestamp::now().as_second());

    // Use the user-specified time range instead of dimension * iteration
    info!(
        "Starting search from {} and going {} in time{}",
        format_timestamp(start_timestamp),
        if ARGS.future_timestamp {
            "forward"
        } else {
            "backward"
        },
        if ARGS.max_time_range.is_some() {
            format!(" (up to {} seconds)", ARGS.max_time_range.unwrap())
        } else {
            "".to_string()
        },
    );

    if ARGS.output.is_none() {
        if ARGS.no_secret_key_logging {
            warn!("No output dir given and you disabled secret key logging. You have no chance to save generated vanity keys.");
        } else {
            warn!("No output dir given. Generated vanity keys will not be saved.");
        }
    }

    if let Some(output_dir) = ARGS.output.as_ref().filter(|dir| !Path::new(dir).exists()) {
        warn!("Output directory does not exist, creating it: {output_dir}");
        fs::create_dir_all(output_dir)?;
    }

    let patterns = ARGS
        .pattern
        .iter()
        .map(|p| HashPattern::from_str(p))
        .collect::<anyhow::Result<Vec<_>>>()?;

    // A custom filter replaces the rarity filter as it does the patterns
    let rarity = match ARGS.min_rarity.filter(|_| ARGS.filter.is_none()) {
        Some(min_rarity) => {
            let rarity = RarityFilter::new(min_rarity)?;
            if min_rarity < 8.0 {
                warn!("Min rarity below 8 may hit often, and every hit costs CPU time to build the key");
            }
            info!("Rarity filter: {rarity}");
            Some(rarity)
        }
        None => None,
    };

    let (filter, estimate) = match &ARGS.filter {
        Some(filter) => (filter.clone(), None),
        None if patterns.is_empty() && rarity.is_none() => {
            bail!("No filter, pattern or min rarity given")
        }
        None => (
            patterns
                .iter()
                .map(|p| p.filter.clone())
                .chain(rarity.as_ref().map(RarityFilter::filter))
                .map(|f| format!("({f})"))
                .collect::<Vec<_>>()
                .join(" || "),
            // Expected tries of matching anything: 1 / sum(chance_i), where the
            // rarity chance is an upper bound, so the estimate errs on the low side
            Some(
                1.0 / (patterns.iter().map(|p| 1.0 / p.possibliity).sum::<f64>()
                    + rarity.as_ref().map_or(0.0, RarityFilter::probability)),
            ),
        ),
    };
    debug!("Filter: {filter}");

    match ARGS.cipher_suite {
        CipherSuite::RSA2048 | CipherSuite::RSA3072 | CipherSuite::RSA4096 => {
            warn!("Generating RSA vanity keys is not recommended. Too slow!")
        }
        _ => (),
    };

    // Set the initial timestamp for the key
    // Ensure we use the full timestamp value, not truncated
    let initial_timestamp = if start_timestamp > u32::MAX as i64 {
        // If timestamp is too large for u32, we need to handle this carefully
        // For now, use the current approach but ensure we're aware of the limitation
        warn!(
            "Timestamp {} is too large for u32, may cause unexpected behavior",
            start_timestamp
        );
        start_timestamp as u32
    } else {
        start_timestamp as u32
    };

    info!(
        "Using base timestamp: {} ({})",
        initial_timestamp,
        format_timestamp(initial_timestamp.into())
    );

    // Every key of a cipher suite pads to the same length, so one sample sizes the kernel
    let words_per_key = manually_prepare_sha1(
        KeyCandidate::new(ARGS.cipher_suite, thread_rng())?.hashdata(initial_timestamp),
    )
    .len();

    // Build every worker before starting any, so a bad device or filter fails fast
    let workers = devices
        .into_iter()
        .enumerate()
        .map(|(i, device)| Worker::new(i, device, &filter, words_per_key))
        .collect::<anyhow::Result<Vec<_>>>()?;

    // Half of the logical CPUs roughly matches the physical cores with SMT: key generation
    // gains little from sibling threads, while every busy thread adds to the power draw
    let pool_threads = ARGS.cpu_threads.map_or_else(
        || thread::available_parallelism().map_or(1, |n| (n.get() / 2).max(1)),
        NonZeroUsize::get,
    );
    // Keep a second batch ready for every worker
    let pool_capacity = 2 * workers.iter().map(|w| w.shape.keys).sum::<usize>();
    info!("Generating keys on {pool_threads} threads");
    let pool = spawn_key_pool(
        ARGS.cipher_suite,
        initial_timestamp,
        pool_threads,
        pool_capacity,
    );

    let (tx, rx) = channel::<Event>();
    for worker in workers {
        let tx = tx.clone();
        let pool = pool.clone();
        thread::spawn(move || {
            let id = worker.id;
            if let Err(e) = worker.run(tx, pool) {
                error!("Worker #{id} stopped: {e:#}");
            }
        });
    }
    // Only workers hold senders now, so recv fails once all of them are gone
    drop(tx);
    // Likewise the key pool stops once all workers are gone
    drop(pool);

    let mut hashed = 0;
    // Across all hits, for refining the estimate
    let mut total_hashed = 0;
    let mut hits = 0;
    let mut current_estimate = estimate;
    let run_start = Instant::now();
    let mut start = run_start;

    let bar = bars.add(init_progress_bar(current_estimate));

    loop {
        let event = match ARGS.timeout {
            Some(timeout) => {
                // A negative or NaN timeout means stopping right away rather than panicking
                let remaining = Duration::try_from_secs_f64(timeout)
                    .unwrap_or_default()
                    .saturating_sub(run_start.elapsed());
                match rx.recv_timeout(remaining) {
                    Ok(event) => event,
                    Err(RecvTimeoutError::Timeout) => {
                        info!("Timeout!");
                        break;
                    }
                    Err(RecvTimeoutError::Disconnected) => bail!("All workers stopped"),
                }
            }
            None => match rx.recv() {
                Ok(event) => event,
                Err(RecvError) => bail!("All workers stopped"),
            },
        };

        let vanity_key = match event {
            Event::Progress(n) => {
                hashed += n;
                bar.inc(n);
                continue;
            }
            Event::Hit(vanity_key) => vanity_key,
        };

        let accepted = (patterns.is_empty() && rarity.is_none())
            || vanity_key.check_pattern(&patterns)
            || rarity.as_ref().is_some_and(|r| vanity_key.check_rarity(r));
        if !accepted {
            debug!("Device hit failed host verification");
            continue;
        }

        let elapsed = start.elapsed().as_secs_f64();
        // With several devices, hits can land back to back and leave the
        // per-hit window near empty, so the speed is taken over the whole run
        let speed = (total_hashed + hashed) as f64 / run_start.elapsed().as_secs_f64();
        vanity_key.log_state();
        if let Some(ref rarity) = rarity {
            for (i, fp) in vanity_key.fingerprints().enumerate() {
                if let Some(measured) = rarity.measure(fp.as_bytes()) {
                    info!("Rarity #{i}: {measured}");
                }
            }
        }

        match current_estimate {
            Some(estimate) => info!(
                "Hashed: {} ({:.02}x) Time: {:.02}s Speed: {} hash/s",
                format_number(hashed as f64),
                (hashed as f64) / estimate,
                elapsed,
                format_number(speed),
            ),
            None => info!(
                "Hashed: {} Time: {:.02}s Speed: {} hash/s",
                format_number(hashed as f64),
                elapsed,
                format_number(speed),
            ),
        }

        if let Some(ref output_dir) = ARGS.output {
            fs::write(
                Path::new(output_dir).join(format!(
                    "{}-sec.asc",
                    hex::encode_upper(vanity_key.secret_key.primary_key.fingerprint().as_bytes())
                )),
                vanity_key.to_armored_string()?,
            )?;
        }

        if ARGS.oneshot {
            bar.finish();
            bars.clear()?;
            break;
        }

        total_hashed += hashed;
        hits += 1;
        current_estimate = refine_estimate(estimate, total_hashed, hits);
        if let Some(refined) = current_estimate {
            info!(
                "Refined estimate: {} hashes per key ({} keys found)",
                format_number(refined),
                hits
            );
            bar.set_length(refined as u64);
        }

        hashed = 0;
        bar.reset();
        start = Instant::now();
    }

    Ok(())
}

enum Event {
    /// Number of hashes tried in a finished batch
    Progress(u64),
    /// A key built around the creation time the device matched
    Hit(Box<VanitySecretKey>),
}

/// Searches on one device, taking keys from the shared key pool
struct Worker {
    id: usize,
    pro_que: ProQue,
    shape: LaunchShape,
    words_per_key: usize,
}

impl Worker {
    fn new(id: usize, device: Device, filter: &str, words_per_key: usize) -> anyhow::Result<Self> {
        info!("Worker #{id} using device: {}", device.name()?);

        let dimension = match ARGS.thread {
            Some(v) => v,
            None => match device.info(ocl::core::DeviceInfo::MaxWorkItemSizes)? {
                ocl::core::DeviceInfoResult::MaxWorkItemSizes(wgs) => {
                    let dimension = usize::max(wgs[0] * wgs[1], 1048576);
                    info!("Worker #{id} auto set thread: {dimension}");
                    dimension
                }
                _ => unreachable!(),
            },
        };

        let shape = launch_shape(dimension, ARGS.iteration, ARGS.max_time_range);
        if shape.keys > 1 {
            info!(
                "Worker #{id} searching {} keys per launch with {} threads each",
                shape.keys, shape.threads_per_key
            );
        }

        let chunk = words_per_key / 16;
        let pro_que = ProQue::builder()
            .src(
                std::include_str!("shader.cl").replace(
                    "#define __INJECTS__",
                    &[
                        format!("#define FILTER(h) ({filter})"),
                        format!("#define CHUNK ({chunk})"),
                        format!(
                            "#define FUTURE_MODE ({})",
                            if ARGS.future_timestamp { 1 } else { 0 }
                        ),
                    ]
                    .join("\n"),
                ),
            )
            .device(device)
            .dims((shape.threads_per_key, shape.keys))
            .build()?;

        Ok(Self {
            id,
            pro_que,
            shape,
            words_per_key,
        })
    }

    /// Take the keys for one launch from the pool, with their data laid out back to back
    fn take_batch(
        &self,
        pool: &crossbeam_channel::Receiver<PreparedCandidate>,
    ) -> anyhow::Result<(Vec<KeyCandidate>, Vec<u32>)> {
        let mut candidates = Vec::with_capacity(self.shape.keys);
        let mut hashdata = Vec::with_capacity(self.shape.keys * self.words_per_key);
        while candidates.len() < self.shape.keys {
            let prepared = pool.recv().context("key pool stopped")?;
            if prepared.hashdata.len() != self.words_per_key {
                warn!(
                    "Skipping a key padded to {} words instead of {}",
                    prepared.hashdata.len(),
                    self.words_per_key
                );
                continue;
            }
            hashdata.extend_from_slice(&prepared.hashdata);
            candidates.push(prepared.candidate);
        }
        Ok((candidates, hashdata))
    }

    /// Returns Ok when the receiver is gone, i.e. the main thread is exiting
    fn run(
        self,
        tx: Sender<Event>,
        pool: crossbeam_channel::Receiver<PreparedCandidate>,
    ) -> anyhow::Result<()> {
        let id = self.id;
        let pro_que = &self.pro_que;
        let batch_size = self.shape.keys as u64 * self.shape.hashes_per_key;
        let mut rng = thread_rng();

        let (mut candidates, mut hashdata) = self.take_batch(&pool)?;
        let buffer_hashdata = Buffer::<u32>::builder()
            .queue(pro_que.queue().clone())
            .len(hashdata.len())
            .build()?;
        let buffer_result = Buffer::<u32>::builder()
            .queue(pro_que.queue().clone())
            .len(self.shape.keys)
            .build()?;
        let kernel = pro_que
            .kernel_builder("vanity_sha1")
            .arg(&buffer_hashdata)
            .arg(&buffer_result)
            .arg(ARGS.iteration as u64)
            .arg(ARGS.max_time_range.unwrap_or(0))
            .build()?;
        let mut results = vec![0u32; self.shape.keys];

        debug!("Worker #{id} ready");
        loop {
            buffer_hashdata.write(&hashdata[..]).enq()?;
            buffer_result.cmd().fill(0, None).enq()?;
            unsafe {
                kernel.enq()?;
            }

            // Collect the next keys while the device is busy
            let (candidates_next, hashdata_next) = self.take_batch(&pool)?;

            // Blocking read: waits for the kernel on the in-order queue
            buffer_result.read(&mut results[..]).enq()?;

            if tx.send(Event::Progress(batch_size)).is_err() {
                return Ok(());
            }
            for (candidate, &timestamp) in candidates.into_iter().zip(&results) {
                if timestamp == 0 {
                    continue;
                }
                let vanity_key = candidate.finalize(timestamp, &ARGS.user_id, &mut rng)?;
                if tx.send(Event::Hit(Box::new(vanity_key))).is_err() {
                    return Ok(());
                }
            }

            candidates = candidates_next;
            hashdata = hashdata_next;
        }
    }
}
