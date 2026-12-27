use super::*;

#[test]
fn two_receive_windows_dominated_by_recovery_request_a_probe() {
    let mut loss = ReceiveLoss::default();
    let now = Instant::now();
    let recovered = || Delivery {
        direct: 1,
        recovered: CREDIT_STEP as usize,
        repair: true,
    };
    assert!(!loss.observe(now, recovered(), false));
    assert!(!loss.observe(now + ROUND_TIMEOUT, recovered(), false));
    assert!(loss.observe(now + 2 * ROUND_TIMEOUT, recovered(), false));
    assert!(!loss.observe(now + 3 * ROUND_TIMEOUT, recovered(), false));
}

#[test]
fn an_isolated_repair_burst_and_idle_time_do_not_request_a_probe() {
    let mut loss = ReceiveLoss::default();
    let now = Instant::now();
    let recovered = || Delivery {
        recovered: CREDIT_STEP as usize,
        repair: true,
        ..Default::default()
    };
    assert!(!loss.observe(now, recovered(), false));
    assert!(!loss.observe(now + ROUND_TIMEOUT, recovered(), false));
    assert!(!loss.observe(now + 4 * ROUND_TIMEOUT, recovered(), false));
    let direct = Delivery {
        direct: CREDIT_STEP as usize * 2,
        ..Default::default()
    };
    assert!(!loss.observe(now + 5 * ROUND_TIMEOUT, direct, false));
}

#[test]
fn repairs_during_a_persistent_gap_request_a_probe_without_recovered_bytes() {
    let mut loss = ReceiveLoss::default();
    let now = Instant::now();
    let repair = || Delivery {
        repair: true,
        ..Default::default()
    };
    assert!(!loss.observe(now, repair(), true));
    assert!(!loss.observe(now + ROUND_TIMEOUT, repair(), false));
    assert!(!loss.observe(now + 2 * ROUND_TIMEOUT, repair(), true));
    assert!(!loss.observe(now + 3 * ROUND_TIMEOUT, repair(), true));
    assert!(loss.observe(now + 4 * ROUND_TIMEOUT, repair(), true));
}

#[test]
fn contiguous_data_waiting_on_the_app_is_not_a_gap() -> io::Result<()> {
    let mut download = Download::default();
    download.add(2, false, b"c")?;
    assert!(download.has_gap());
    download.add(0, false, b"ab")?;
    assert!(!download.has_gap());
    download.advance(0);
    assert!(!download.has_gap());
    Ok(())
}

#[test]
fn an_empty_fin_exposes_missing_tail_data_to_the_loss_detector() -> io::Result<()> {
    let mut download = Download::default();
    download.add(0, false, b"ab")?;
    download.advance(0);
    download.advance(2);
    download.add(4, true, b"")?;
    let now = Instant::now();
    let mut loss = ReceiveLoss::default();
    let repair = || Delivery {
        repair: true,
        ..Default::default()
    };
    assert!(!loss.observe(now, repair(), download.has_gap()));
    assert!(loss.observe(now + 2 * ROUND_TIMEOUT, repair(), download.has_gap()));

    download.add(2, false, b"cd")?;
    assert!(!download.has_gap());
    download.advance(0);
    assert!(!download.has_gap());
    download.advance(2);
    assert!(!download.has_gap());
    Ok(())
}
