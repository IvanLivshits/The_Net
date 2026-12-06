use std::time::{SystemTime, UNIX_EPOCH};

pub fn seconds_since_epoch(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::seconds_since_epoch;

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
