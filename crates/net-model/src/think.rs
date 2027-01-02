const OPEN: &str = "<think>";
const CLOSE: &str = "</think>";

/// Takes the block of thinking away from the start of an answer. A model that was told not
/// to think still writes an empty block.
#[derive(Debug, Default)]
pub(crate) struct WithoutThinking {
    held: String,
    state: State,
}

#[derive(Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Start,
    Inside,
    AfterBlock,
    Answer,
}

impl WithoutThinking {
    pub(crate) fn push(&mut self, piece: &str) -> String {
        if self.state == State::Answer {
            return piece.to_string();
        }
        self.held.push_str(piece);
        loop {
            match self.state {
                State::Start => {
                    let text = self.held.trim_start();
                    if let Some(rest) = text.strip_prefix(OPEN) {
                        self.held = rest.to_string();
                        self.state = State::Inside;
                    } else if OPEN.starts_with(text) {
                        return String::new();
                    } else {
                        self.held = text.to_string();
                        self.state = State::Answer;
                    }
                }
                State::Inside => match self.held.split_once(CLOSE) {
                    Some((_, rest)) => {
                        self.held = rest.to_string();
                        self.state = State::AfterBlock;
                    }
                    None => return String::new(),
                },
                State::AfterBlock => {
                    let text = self.held.trim_start();
                    if text.is_empty() {
                        return String::new();
                    }
                    self.held = text.to_string();
                    self.state = State::Answer;
                }
                State::Answer => return std::mem::take(&mut self.held),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::WithoutThinking;

    fn through(pieces: &[&str]) -> String {
        let mut filter = WithoutThinking::default();
        pieces.iter().map(|piece| filter.push(piece)).collect()
    }

    #[test]
    fn an_answer_without_a_block_passes_whole() {
        assert_eq!(through(&["The sky", " is blue."]), "The sky is blue.");
        assert_eq!(through(&["<", "b>bold</b>"]), "<b>bold</b>");
    }

    #[test]
    fn an_empty_block_and_the_space_after_it_are_taken_away() {
        assert_eq!(
            through(&[
                "<think>",
                "\n\n",
                "</think>",
                "\n\n",
                "The sky",
                " is blue."
            ]),
            "The sky is blue."
        );
        assert_eq!(through(&["<think>\n\n</think>\n\nBlue."]), "Blue.");
    }

    #[test]
    fn a_block_that_comes_in_small_pieces_is_taken_away() {
        assert_eq!(
            through(&[
                "\n<th",
                "ink>some ",
                "thought</th",
                "ink>",
                " ",
                "Blue",
                "."
            ]),
            "Blue."
        );
    }

    #[test]
    fn only_the_first_block_is_taken_away() {
        assert_eq!(
            through(&["<think></think>A <think>word</think> stays."]),
            "A <think>word</think> stays."
        );
    }

    #[test]
    fn a_block_that_never_closes_gives_no_text() {
        assert_eq!(through(&["<think>", "and on", " and on"]), "");
    }
}
