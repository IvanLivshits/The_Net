use net_core::{RecoveryStatus, RecoveryWarning, Restores, RootMode, Severity, ShareHolder};

pub const MATCHES: &str = "matches";
pub const NO_MATCH: &str = "does not match";
pub const NO_PHRASE: &str = "this identity has no recovery phrase: its next root key is in a file. \
     `net root phrase start` gives it a phrase.";
pub const BAD_CHECK_FILE: &str = "the file with the date of the last phrase check is damaged. \
     It holds no secret: remove it and run the command again.";
pub const NO_WARNINGS: &str = "No warnings.";
pub const NOT_KNOWN: &str = "The status knows only the files of this machine. It cannot see where your phrase \
     and your devices are, or if a device lost its share later. Keep the phrase away from your devices.";

const DAY: u64 = 24 * 60 * 60;
const ROTATIONS: u8 = 16;

fn mode_text(mode: RootMode) -> &'static str {
    match mode {
        RootMode::Stored => "stored next key",
        RootMode::Phrase => "phrase",
        RootMode::Quorum => "quorum",
    }
}

fn restores_text(status: &RecoveryStatus) -> String {
    match status.restores() {
        Restores::Phrase => "the recovery phrase".to_string(),
        Restores::Quorum { threshold } => {
            let mut parts = vec!["the recovery phrase".to_string()];
            parts.extend(
                status
                    .holders()
                    .iter()
                    .filter(|holder| !holder.revoked())
                    .map(|holder| holder.device().to_string()),
            );
            format!("any {threshold} of: {}", parts.join(", "))
        }
        Restores::StoredNextKey => "the file next.key, or your backup of it".to_string(),
        _ => "unknown".to_string(),
    }
}

fn holder_text(holder: &ShareHolder) -> String {
    let state = match (holder.delivered(), holder.revoked()) {
        (true, false) => "has its share",
        (false, false) => "share waits on this machine",
        (true, true) => "revoked, has a share",
        (false, true) => "revoked, no share",
    };
    format!("{}: {state}", holder.device())
}

fn checked_text(status: &RecoveryStatus, now: u64) -> String {
    match status.phrase_checked_at() {
        None => "never".to_string(),
        Some(at) => match now.saturating_sub(at) / DAY {
            0 => "today".to_string(),
            1 => "1 day ago".to_string(),
            days => format!("{days} days ago"),
        },
    }
}

fn severity_text(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::Warning => "warning",
        Severity::Info => "info",
    }
}

fn hint(warning: &RecoveryWarning) -> Option<&'static str> {
    match warning {
        RecoveryWarning::NotRestorable { .. } => Some("Run `net listen` here and on your devices."),
        RecoveryWarning::ShareNotDelivered { .. } => {
            Some("Run `net listen` here and on that device.")
        }
        RecoveryWarning::NoShare { .. } => Some("Run `net root quorum renew`."),
        RecoveryWarning::RevokedHoldsShare { .. } => Some("Run `net root rotate`."),
        RecoveryWarning::NextKeyStored => {
            Some("`net root phrase start` or `net root quorum start` takes it off the machine.")
        }
        RecoveryWarning::PhraseNeverChecked | RecoveryWarning::PhraseNotChecked { .. } => {
            Some("Run `net root phrase check`.")
        }
        _ => None,
    }
}

pub fn warning_text(warning: &RecoveryWarning) -> String {
    match hint(warning) {
        Some(hint) => format!("{warning} {hint}"),
        None => warning.to_string(),
    }
}

pub fn status_text(status: &RecoveryStatus, now: u64) -> String {
    let mut lines = vec![
        format!("mode           : {}", mode_text(status.mode())),
        format!("restored by    : {}", restores_text(status)),
    ];
    if let Some(set) = status.set() {
        lines.push(format!("set of shares  : {set}"));
    }
    for holder in status.holders() {
        lines.push(format!("share          : {}", holder_text(holder)));
    }
    lines.push(format!(
        "rotations left : {} of {ROTATIONS}",
        status.rotations_left()
    ));
    if status.mode() != RootMode::Stored {
        lines.push(format!("phrase checked : {}", checked_text(status, now)));
    }
    if status.warnings().is_empty() {
        lines.push(NO_WARNINGS.to_string());
    }
    for warning in status.warnings() {
        lines.push(format!(
            "[{}] {}",
            severity_text(warning.severity()),
            warning_text(warning)
        ));
    }
    lines.push(NOT_KNOWN.to_string());
    lines.join("\n")
}

pub fn next_key_text(mode: RootMode, on_device: bool) -> &'static str {
    match (mode, on_device) {
        (RootMode::Phrase, _) => "from the recovery phrase",
        (RootMode::Quorum, _) => "in shares: the recovery phrase and your devices",
        (RootMode::Stored, true) => "on this device",
        (RootMode::Stored, false) => "not on this device",
    }
}

#[cfg(test)]
mod tests {
    use net_core::{RecoveryWarning, RootMode};

    use super::{next_key_text, warning_text};

    #[test]
    fn each_warning_without_a_device_has_its_own_text_with_its_numbers() {
        let texts = [
            warning_text(&RecoveryWarning::NotRestorable { have: 1, need: 2 }),
            warning_text(&RecoveryWarning::NoRotationsLeft),
            warning_text(&RecoveryWarning::TooFewDevices { have: 1, need: 2 }),
            warning_text(&RecoveryWarning::FewRotationsLeft { left: 3 }),
            warning_text(&RecoveryWarning::NextKeyStored),
            warning_text(&RecoveryWarning::PhraseNeverChecked),
            warning_text(&RecoveryWarning::PhraseNotChecked { days: 120 }),
            warning_text(&RecoveryWarning::DevicesAloneRestore { threshold: 2 }),
        ];

        for (place, text) in texts.iter().enumerate() {
            assert!(!texts[..place].contains(text), "{text}");
        }
        assert!(texts[0].contains("1 of the 2 shares"));
        assert!(texts[2].starts_with("1 devices can hold a share, and a set needs 2."));
        assert!(texts[3].contains("Only 3 of 16"));
        assert!(texts[6].contains("120 days ago"));
        assert!(texts[7].starts_with("Any 2 of your devices"));
    }

    #[test]
    fn the_next_key_line_follows_the_mode() {
        assert_eq!(next_key_text(RootMode::Stored, true), "on this device");
        assert_eq!(next_key_text(RootMode::Stored, false), "not on this device");
        for on_device in [true, false] {
            assert_eq!(
                next_key_text(RootMode::Phrase, on_device),
                "from the recovery phrase"
            );
            assert!(next_key_text(RootMode::Quorum, on_device).starts_with("in shares"));
        }
    }
}
