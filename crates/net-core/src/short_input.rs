pub(crate) fn each_proper_prefix_is_refused(valid: &[u8], refused: impl Fn(&[u8]) -> bool) {
    for length in 0..valid.len() {
        assert!(
            refused(&valid[..length]),
            "the first {length} of {} bytes were taken as a whole input",
            valid.len()
        );
    }
}

pub(crate) fn each_proper_prefix_of_the_text_is_refused(
    valid: &str,
    refused: impl Fn(&str) -> bool,
) {
    assert!(valid.is_ascii());
    each_proper_prefix_is_refused(valid.as_bytes(), |prefix| {
        refused(std::str::from_utf8(prefix).unwrap())
    });
}
