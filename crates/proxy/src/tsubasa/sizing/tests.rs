use super::*;

fn reply(path: &mut Calibration, id: u32, size: u16, length: u16) -> io::Result<()> {
    let mut body = id.to_be_bytes().to_vec();
    body.extend(size.to_be_bytes());
    path.probe(&body, usize::from(length))
}

fn respond(path: &mut Calibration, request: &[u8], passes: impl Fn(u16) -> bool) -> io::Result<()> {
    let mut fields = Reader::new(request);
    assert_eq!(fields.byte()?, PROBE_REQUEST);
    let id = fields.u32()?;
    for _ in 0..fields.byte()? {
        let size = fields.u16()?;
        let count = fields.byte()?;
        if passes(size) {
            for _ in 0..count {
                reply(path, id, size, size)?;
            }
        }
    }
    assert!(fields.rest().is_empty());
    Ok(())
}

fn calibrate(
    path: &mut Calibration,
    mut now: Instant,
    passes: impl Fn(u16) -> bool + Copy,
) -> io::Result<Instant> {
    let mut out = Vec::new();
    path.write_due(now, &mut out);
    for _ in 0..ANCHOR_SIZES.len() * 2 {
        if out.first() != Some(&PROBE_REQUEST) {
            return Ok(now);
        }
        respond(path, &out, passes)?;
        now += ROUND_TIMEOUT;
        path.write_due(now, &mut out);
    }
    Err(io::Error::other("calibration did not complete"))
}

#[test]
fn advertises_a_ceiling_and_retries_until_the_current_version_is_seen() -> io::Result<()> {
    let now = Instant::now();
    let mut path = Calibration::new(now);
    let declare = calibrate(&mut path, now, |size| size <= 1232)?;
    let mut out = Vec::new();
    path.write_due(declare, &mut out);
    assert_eq!(out, [0x80, SIZES, 8, 0, 1, 0, 0, 0, 0, 4, 208, 0, 10]);
    let initial = out.clone();

    path.seen(&[SIZES, 0, 0]);
    path.write_due(declare + DECLARATION_RETRY, &mut out);
    assert_eq!(out, initial);
    path.seen(&[SIZES, 0, 1]);
    assert_eq!(path.deadline(), declare + CALIBRATION_INTERVAL);
    Ok(())
}

#[test]
fn no_probe_reply_keeps_the_peers_current_packet_size() {
    let now = Instant::now();
    let mut path = Calibration::new(now);
    let mut out = Vec::new();
    path.write_due(now, &mut out);
    assert_eq!(out.first(), Some(&PROBE_REQUEST));
    path.write_due(now + ROUND_TIMEOUT, &mut out);
    assert!(out.is_empty());
    assert_eq!(path.declare_at, None);
    assert_eq!(path.deadline(), now + ROUND_TIMEOUT + CALIBRATION_RETRY);
}

#[test]
fn rechecks_unanswered_sizes_and_ignores_stale_or_wrong_length_probes() -> io::Result<()> {
    let now = Instant::now();
    let mut path = Calibration::new(now);
    path.shape.max = 1232;
    path.version = 1;
    let mut out = Vec::new();
    path.write_due(now, &mut out);
    reply(&mut path, 0, MAX_WIRE, MAX_WIRE)?;
    reply(&mut path, 1, MAX_WIRE, 1400)?;
    respond(&mut path, &out, |size| size < MAX_WIRE)?;
    path.write_due(now + ROUND_TIMEOUT, &mut out);
    assert_eq!(out.first(), Some(&PROBE_REQUEST));
    assert_eq!(path.shape.max, 1232);
    respond(&mut path, &out, |_| true)?;
    let declare = now + 2 * ROUND_TIMEOUT;
    path.write_due(declare, &mut out);
    path.write_due(declare, &mut out);
    assert_eq!(out, [0x80, SIZES, 8, 0, 2, 0, 0, 0, 0, 5, 172, 0, 10]);
    Ok(())
}

#[test]
fn confirmed_tail_loss_caps_datagrams_and_a_middle_hole_keeps_the_larger_ceiling() -> io::Result<()>
{
    for (top_passes, expected) in [
        (
            false,
            Shape {
                low: 0,
                high: 0,
                max: 1328,
            },
        ),
        (
            true,
            Shape {
                low: 1329,
                high: 1451,
                max: 1452,
            },
        ),
    ] {
        let now = Instant::now();
        let mut path = Calibration::new(now);
        calibrate(&mut path, now, |size| {
            size <= 1328 || top_passes && size == MAX_WIRE
        })?;
        assert_eq!(path.shape, expected);
        assert_eq!(path.version, 1);
    }
    Ok(())
}

#[test]
fn burst_loss_without_enough_control_replies_does_not_lower_the_ceiling() -> io::Result<()> {
    let now = Instant::now();
    let mut path = Calibration::new(now);
    let mut out = Vec::new();
    path.write_due(now, &mut out);
    for size in [896, 576, 1152, 896] {
        reply(&mut path, 1, size, size)?;
    }
    path.write_due(now + ROUND_TIMEOUT, &mut out);
    assert_eq!(out.first(), Some(&PROBE_REQUEST));
    for _ in 0..4 {
        reply(&mut path, 2, 576, 576)?;
    }
    path.write_due(now + 2 * ROUND_TIMEOUT, &mut out);
    assert!(out.is_empty());
    assert_eq!(path.version, 0);
    assert_eq!(path.shape.max, MAX_WIRE);
    assert_eq!(path.deadline(), now + 2 * ROUND_TIMEOUT + CALIBRATION_RETRY);
    Ok(())
}

#[test]
fn finds_the_review_loss_band_and_rechecks_known_bad_sizes() -> io::Result<()> {
    let now = Instant::now();
    let mut path = Calibration::new(now);
    let end = calibrate(&mut path, now, |size| size != 1376)?;
    assert_eq!(path.loss_edges, Some((1376, 1376)));
    assert!(path.shape.low <= 1375 && path.shape.high >= 1391);
    assert_eq!(path.shape.max, MAX_WIRE);
    path.seen(&[SIZES, 0, 1]);

    let end = calibrate(&mut path, end + CALIBRATION_INTERVAL, |size| size != 1376)?;
    assert_eq!(path.loss_edges, Some((1376, 1376)));
    path.seen(&[SIZES, 0, path.version as u8]);
    calibrate(&mut path, end + CALIBRATION_INTERVAL, |_| true)?;
    assert!(path.loss_edges.is_none());
    assert_eq!(
        path.shape,
        Shape {
            low: 0,
            high: 0,
            max: MAX_WIRE
        }
    );
    Ok(())
}

#[test]
fn rotating_samples_find_a_loss_band_between_the_initial_samples() -> io::Result<()> {
    let now = Instant::now();
    let mut path = Calibration::new(now);
    let end = calibrate(&mut path, now, |size| size != 1377)?;
    assert_eq!(path.version, 0);
    calibrate(&mut path, end + CALIBRATION_INTERVAL, |size| size != 1377)?;
    assert_eq!(path.loss_edges, Some((1377, 1377)));
    assert_eq!(path.version, 1);
    Ok(())
}

#[test]
fn a_loss_hint_advances_the_periodic_probe_and_respects_round_and_retry_deadlines() -> io::Result<()>
{
    let now = Instant::now();
    let mut path = Calibration::new(now);
    let completed = calibrate(&mut path, now, |_| true)?;
    let earliest = completed + CALIBRATION_RETRY;
    assert!(path.request_probe(completed));
    assert_eq!(path.deadline(), earliest);
    assert!(!path.request_probe(completed + ROUND_TIMEOUT));

    let mut out = Vec::new();
    path.write_due(earliest, &mut out);
    assert_eq!(out.first(), Some(&PROBE_REQUEST));
    assert!(!path.request_probe(earliest));
    assert_eq!(path.deadline(), earliest + ROUND_TIMEOUT);
    path.write_due(earliest + ROUND_TIMEOUT, &mut out);
    assert!(!path.request_probe(earliest + ROUND_TIMEOUT));
    assert_eq!(
        path.deadline(),
        earliest + ROUND_TIMEOUT + CALIBRATION_RETRY
    );
    Ok(())
}

#[test]
fn unchanged_calibrations_back_off_following_loss_hints() -> io::Result<()> {
    let now = Instant::now();
    let mut path = Calibration::new(now);
    let first = calibrate(&mut path, now, |_| true)?;
    assert!(path.request_probe(first));
    let second_start = path.deadline();
    let second = calibrate(&mut path, second_start, |_| true)?;
    assert!(path.request_probe(second));
    assert_eq!(path.deadline(), second + 2 * CALIBRATION_RETRY);
    Ok(())
}

#[test]
fn healthy_periodic_calibrations_keep_the_first_loss_hint_eligible() -> io::Result<()> {
    let now = Instant::now();
    let mut path = Calibration::new(now);
    let mut completed = calibrate(&mut path, now, |_| true)?;
    for _ in 0..5 {
        let due = path.deadline();
        completed = calibrate(&mut path, due, |_| true)?;
    }
    assert!(path.request_probe(completed + Duration::from_secs(2)));
    assert_eq!(path.deadline(), completed + CALIBRATION_RETRY);
    Ok(())
}
