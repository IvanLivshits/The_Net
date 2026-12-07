use std::time::{SystemTime, UNIX_EPOCH};

pub fn seconds_since_epoch(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
}

pub fn issue_time(now: SystemTime, started: u64) -> u64 {
    seconds_since_epoch(now).unwrap_or(started)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{issue_time, seconds_since_epoch};

    #[test]
    fn a_certificate_gets_the_time_of_the_clock_or_the_start_time_when_the_clock_is_broken() {
        let now = UNIX_EPOCH + Duration::from_secs(1_765_000_300);

        assert_eq!(issue_time(now, 1_765_000_000), 1_765_000_300);
        assert_eq!(
            issue_time(UNIX_EPOCH - Duration::from_secs(1), 1_765_000_000),
            1_765_000_000
        );
    }

    #[test]
    fn the_epoch_is_second_zero() {
        assert_eq!(seconds_since_epoch(UNIX_EPOCH), Some(0));
    }

    #[test]
    fn a_time_after_the_epoch_is_its_whole_seconds() {
        let time = UNIX_EPOCH + Duration::from_millis(1_765_000_000_999);

        assert_eq!(seconds_since_epoch(time), Some(1_765_000_000));
    }

    #[test]
    fn a_time_before_the_epoch_has_no_seconds() {
        assert_eq!(
            seconds_since_epoch(UNIX_EPOCH - Duration::from_secs(1)),
            None
        );
    }
}
