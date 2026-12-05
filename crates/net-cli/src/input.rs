use std::{
    io::{self, BufRead},
    ops::Range,
};

use net_core::RootSlot;
use zeroize::Zeroizing;

pub const LIMIT: usize = 4096;

#[derive(Debug)]
pub enum InputError {
    TooFew,
    TooLong,
    NotText,
    Read(io::Error),
}

pub struct Backups {
    buffer: Zeroizing<Vec<u8>>,
    current: Range<usize>,
    next: Range<usize>,
}

impl Backups {
    pub fn current(&self) -> &str {
        self.text(&self.current)
    }

    pub fn next(&self) -> &str {
        self.text(&self.next)
    }

    fn text(&self, range: &Range<usize>) -> &str {
        std::str::from_utf8(&self.buffer[range.clone()]).unwrap_or_default()
    }
}

pub fn read_backups(
    input: impl BufRead,
    mut prompt: impl FnMut(RootSlot),
) -> Result<Backups, InputError> {
    let mut input = input.take(LIMIT as u64 + 1);
    let mut buffer = Zeroizing::new(Vec::with_capacity(LIMIT + 1));

    let mut line = |slot| {
        prompt(slot);
        loop {
            let start = buffer.len();
            let read = input
                .read_until(b'\n', &mut buffer)
                .map_err(InputError::Read)?;
            if buffer.len() > LIMIT {
                return Err(InputError::TooLong);
            }
            if read == 0 {
                return Err(InputError::TooFew);
            }
            let range = trim(&buffer, start);
            if !range.is_empty() {
                return Ok(range);
            }
        }
    };
    let current = line(RootSlot::Current)?;
    let next = line(RootSlot::Next)?;

    for range in [&current, &next] {
        if std::str::from_utf8(&buffer[range.clone()]).is_err() {
            return Err(InputError::NotText);
        }
    }
    Ok(Backups {
        buffer,
        current,
        next,
    })
}

fn trim(buffer: &[u8], start: usize) -> Range<usize> {
    let line = &buffer[start..];
    let leading = line
        .iter()
        .take_while(|byte| byte.is_ascii_whitespace())
        .count();
    let trailing = line[leading..]
        .iter()
        .rev()
        .take_while(|byte| byte.is_ascii_whitespace())
        .count();
    start + leading..buffer.len() - trailing
}

#[cfg(test)]
mod tests {
    use std::io::{self, BufRead, Read};

    use net_core::RootSlot;

    use super::{InputError, LIMIT, read_backups};

    fn read(input: &[u8]) -> Result<(String, String), InputError> {
        read_backups(input, |_| {})
            .map(|backups| (backups.current().to_string(), backups.next().to_string()))
    }

    #[test]
    fn the_first_line_is_the_current_key_and_the_second_is_the_next_key() {
        assert_eq!(
            read(b"tnk_one\ntnk_two\n").unwrap(),
            ("tnk_one".to_string(), "tnk_two".to_string())
        );
    }

    #[test]
    fn the_last_line_needs_no_line_end() {
        assert_eq!(
            read(b"tnk_one\ntnk_two").unwrap(),
            ("tnk_one".to_string(), "tnk_two".to_string())
        );
    }

    #[test]
    fn empty_lines_and_outer_white_space_are_skipped() {
        assert_eq!(
            read(b"\n  \r\n\t tnk_one \r\n\n\ntnk two\t\r\n").unwrap(),
            ("tnk_one".to_string(), "tnk two".to_string())
        );
    }

    #[test]
    fn lines_after_the_second_key_are_not_read() {
        let mut input: &[u8] = b"tnk_one\ntnk_two\nthe rest\n";

        let backups = read_backups(&mut input, |_| {}).unwrap();

        assert_eq!(backups.next(), "tnk_two");
        assert_eq!(input, b"the rest\n");
    }

    #[test]
    fn fewer_than_two_keys_are_refused() {
        for input in [&b""[..], b"\n\n", b"tnk_one", b"tnk_one\n \n"] {
            assert!(matches!(read(input), Err(InputError::TooFew)), "{input:?}");
        }
    }

    #[test]
    fn input_up_to_the_limit_is_accepted() {
        let mut input = b"tnk_one\n".to_vec();
        input.resize(LIMIT, b'a');

        let (_, next) = read(&input).unwrap();

        assert_eq!(next.len(), LIMIT - 8);
    }

    #[test]
    fn input_over_the_limit_is_refused() {
        let mut input = b"tnk_one\n".to_vec();
        input.resize(LIMIT + 1, b'a');

        assert!(matches!(read(&input), Err(InputError::TooLong)));
        assert!(matches!(
            read(&vec![b'a'; LIMIT * 3]),
            Err(InputError::TooLong)
        ));
    }

    #[test]
    fn the_buffer_never_grows() {
        let mut input = vec![b'\n'; LIMIT - 16];
        input.extend_from_slice(b"tnk_one\ntnk_two\n");

        let backups = read_backups(&input[..], |_| {}).unwrap();

        assert_eq!(backups.buffer.capacity(), LIMIT + 1);
    }

    #[test]
    fn input_that_is_not_text_is_refused() {
        assert!(matches!(
            read(b"tnk_one\n\xff\xfe\n"),
            Err(InputError::NotText)
        ));
        assert!(matches!(
            read(b"\xff\xfe\ntnk_two\n"),
            Err(InputError::NotText)
        ));
    }

    #[test]
    fn each_key_is_asked_for_once_and_in_order() {
        let mut asked = Vec::new();

        read_backups(&b"\n\ntnk_one\n\ntnk_two\n"[..], |slot| asked.push(slot)).unwrap();

        assert_eq!(asked, [RootSlot::Current, RootSlot::Next]);
    }

    #[test]
    fn the_next_key_is_not_asked_for_before_the_current_key_is_read() {
        let mut asked = Vec::new();

        let result = read_backups(&b""[..], |slot| asked.push(slot));

        assert!(matches!(result, Err(InputError::TooFew)));
        assert_eq!(asked, [RootSlot::Current]);
    }

    struct Broken;

    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("broken"))
        }
    }

    impl BufRead for Broken {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            Err(io::Error::other("broken"))
        }

        fn consume(&mut self, _: usize) {}
    }

    #[test]
    fn a_read_failure_is_reported() {
        assert!(matches!(
            read_backups(Broken, |_| {}),
            Err(InputError::Read(_))
        ));
    }
}
