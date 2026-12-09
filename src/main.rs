use anyhow::bail;
use log::*;
use ocl::{Buffer, Device, Platform, ProQue};
use pgp::types::PublicKeyTrait;
use rand::rngs::ThreadRng;
use rand::thread_rng;
use std::{
    fs,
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
        .unwrap_or_else(|| chrono::Utc::now().timestamp());

    // Use the user-specified time range instead of dimension * iteration
    info!(
        "Starting search from {} and going {} in time{}",
        chrono::DateTime::from_timestamp(start_timestamp, 0)
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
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

    let (filter, estimate) = match &ARGS.filter {
        Some(filter) => (filter.clone(), None),
        None if patterns.is_empty() => bail!("No filter or pattern given"),
        None => (
            patterns
                .iter()
                .map(|p| format!("({})", p.filter))
                .collect::<Vec<_>>()
                .join(" || "),
            // Expected tries of matching any pattern: 1 / sum(1 / tries_i)
            Some(1.0 / patterns.iter().map(|p| 1.0 / p.possibliity).sum::<f64>()),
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
        chrono::DateTime::from_timestamp(initial_timestamp as i64, 0)
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    );

    // Build every worker before starting any, so a bad device or filter fails fast
    let mut rng = thread_rng();
    let workers = devices
        .into_iter()
        .enumerate()
        .map(|(i, device)| {
            Worker::new(
                i,
                device,
                &filter,
                new_vanity_key(&mut rng, initial_timestamp),
                initial_timestamp,
            )
        })
        .collect::<anyhow::Result<Vec<_>>>()?;

    let (tx, rx) = channel::<Event>();
    for worker in workers {
        let tx = tx.clone();
        thread::spawn(move || {
            let id = worker.id;
            if let Err(e) = worker.run(tx) {
                error!("Worker #{id} stopped: {e:#}");
            }
        });
    }
    // Only workers hold senders now, so recv fails once all of them are gone
    drop(tx);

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

        if !(patterns.is_empty() || vanity_key.check_pattern(&patterns)) {
            continue;
        }

        let elapsed = start.elapsed().as_secs_f64();
        // With several devices, hits can land back to back and leave the
        // per-hit window near empty, so the speed is taken over the whole run
        let speed = (total_hashed + hashed) as f64 / run_start.elapsed().as_secs_f64();
        vanity_key.log_state();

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
                    hex::encode_upper(vanity_key.secret_key.fingerprint().as_bytes())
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

fn new_vanity_key(rng: &mut ThreadRng, timestamp: u32) -> VanitySecretKey {
    let mut vanity_key = VanitySecretKey::new(ARGS.cipher_suite, ARGS.user_id.clone(), rng);
    vanity_key.edit_timestamp(timestamp);
    vanity_key
}

enum Event {
    /// Number of hashes tried in a finished batch
    Progress(u64),
    /// A key whose timestamp has been set to the one the device matched
    Hit(Box<VanitySecretKey>),
}

/// Searches on one device with its own key stream, independent of other workers
struct Worker {
    id: usize,
    pro_que: ProQue,
    batch_size: u64,
    vanity_key: VanitySecretKey,
    initial_timestamp: u32,
}

impl Worker {
    fn new(
        id: usize,
        device: Device,
        filter: &str,
        vanity_key: VanitySecretKey,
        initial_timestamp: u32,
    ) -> anyhow::Result<Self> {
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

        let chunk = manually_prepare_sha1(vanity_key.hashdata()).len() / 16;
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
            .dims(dimension)
            .build()?;

        let batch_size = std::cmp::min(
            (dimension * ARGS.iteration) as u64,
            ARGS.max_time_range.map(|x| x as u64).unwrap_or(u64::MAX),
        );

        Ok(Self {
            id,
            pro_que,
            batch_size,
            vanity_key,
            initial_timestamp,
        })
    }

    /// Returns Ok when the receiver is gone, i.e. the main thread is exiting
    fn run(self, tx: Sender<Event>) -> anyhow::Result<()> {
        let Self {
            id,
            pro_que,
            batch_size,
            mut vanity_key,
            initial_timestamp,
        } = self;
        let mut rng = thread_rng();

        let mut hashdata = manually_prepare_sha1(vanity_key.hashdata());
        let buffer_hashdata = Buffer::<u32>::builder()
            .queue(pro_que.queue().clone())
            .len(hashdata.len())
            .build()?;
        let buffer_result = Buffer::<u32>::builder()
            .queue(pro_que.queue().clone())
            .len(1)
            .build()?;
        let kernel = pro_que
            .kernel_builder("vanity_sha1")
            .arg(&buffer_hashdata)
            .arg(&buffer_result)
            .arg(ARGS.iteration as u64)
            .arg(ARGS.max_time_range.unwrap_or(0))
            .build()?;
        let mut result = [0u32];

        debug!("Worker #{id} ready");
        loop {
            buffer_hashdata.write(&hashdata[..]).enq()?;
            buffer_result.cmd().fill(0, None).enq()?;
            unsafe {
                kernel.enq()?;
            }

            // Generate the next key on the CPU while the device is busy
            let vanity_key_next = new_vanity_key(&mut rng, initial_timestamp);
            let hashdata_next = manually_prepare_sha1(vanity_key_next.hashdata());

            // Blocking read: waits for the kernel on the in-order queue
            buffer_result.read(&mut result[..]).enq()?;

            if tx.send(Event::Progress(batch_size)).is_err() {
                return Ok(());
            }
            if result[0] != 0 {
                vanity_key.edit_timestamp(result[0]);
                if tx.send(Event::Hit(Box::new(vanity_key))).is_err() {
                    return Ok(());
                }
            }

            vanity_key = vanity_key_next;
            hashdata = hashdata_next;
        }
    }
}
