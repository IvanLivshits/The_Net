/// What a call screen says about the own microphone while the call goes on. The other side
/// gets nothing of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MicrophoneNotice {
    /// The microphone did not open, or its stream failed. The friend does not hear the person.
    Failed,
    /// The microphone gave no sound in the first 3 seconds that it was not muted.
    Silent,
}

impl MicrophoneNotice {
    /// One sentence for the person. It names no command and no button.
    pub fn explain(&self) -> &'static str {
        match self {
            Self::Failed => {
                "The friend does not hear you, because the microphone does not work: check that this app is allowed to use the microphone and, on Windows, that the app was not started as administrator."
            }
            Self::Silent => "The microphone gives no sound.",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::MicrophoneNotice;

    #[test]
    fn each_notice_of_the_microphone_is_one_sentence_and_the_failed_one_says_what_to_check() {
        let failed = MicrophoneNotice::Failed.explain();
        let silent = MicrophoneNotice::Silent.explain();

        assert_eq!(silent, "The microphone gives no sound.");
        assert!(failed.contains("allowed to use the microphone"));
        assert!(failed.contains("not started as administrator"));
        for text in [failed, silent] {
            assert_eq!(text.matches('.').count(), 1, "{text}");
            assert!(text.ends_with('.'));
        }
    }
}
