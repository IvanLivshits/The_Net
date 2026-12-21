use std::{
    io::{IsTerminal, stdin},
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow};
use net_core::{Error, PublicServices, PublicServicesNotice};

use crate::{
    cli::ServicesCmd,
    proof::{choose_services, chosen_services},
    reset::read_line,
};

pub const REFUSAL: &str = "the public relays are off for this device, so this command cannot reach another device. \
     Turn them on with `net services on`.";
pub const DEVICES_NOTE: &str = "note: the public relays are off for this device, so the devices are not checked. \
     Turn them on with `net services on`.";
pub const QUESTION: &str = "Use the public relays on this device? [y/N] ";
pub const NEEDS_TERMINAL: &str = "this choice needs your answer, and standard input is not a terminal. \
     Nothing was changed. Use `--yes` to turn the public relays on without the question.";
pub const NOT_CHANGED: &str = "Nothing was changed.";
pub const RESTART: &str =
    "A `net listen` that runs on this machine keeps its old choice until you start it again.";

pub fn notice_text(notice: &PublicServicesNotice) -> String {
    let mut lines = vec![notice.operator.to_string(), String::new()];
    lines.push("They see:".to_string());
    lines.extend(notice.sees.iter().map(|line| format!("  - {line}")));
    lines.push(String::new());
    lines.push("They do not see:".to_string());
    lines.extend(notice.cannot_see.iter().map(|line| format!("  - {line}")));
    lines.push(String::new());
    lines.push(notice.without.to_string());
    lines.join("\n")
}

pub fn status_text(choice: Option<PublicServices>) -> String {
    let state = match choice {
        Some(PublicServices::On) => "on",
        Some(PublicServices::Off) => "off",
        None => "off (not chosen yet)",
    };
    format!(
        "public relays and lookup: {state}\n{}",
        PublicServices::explain(choice)
    )
}

pub fn permitted(
    yes: bool,
    terminal: bool,
    ask: impl FnOnce() -> Option<String>,
) -> Result<bool, &'static str> {
    if yes {
        return Ok(true);
    }
    if !terminal {
        return Err(NEEDS_TERMINAL);
    }
    let answer = ask().unwrap_or_default();
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

pub fn services_refusal(error: &Error) -> Option<String> {
    match error {
        Error::ServicesFile { path } => Some(damaged(path)),
        Error::PublicServicesOff => Some(REFUSAL.to_string()),
        _ => None,
    }
}

fn damaged(path: &Path) -> String {
    format!(
        "{} does not hold a choice for the public relays. Nothing was changed. \
         Remove the file, then run `net services on` or `net services off`.",
        path.display()
    )
}

pub(crate) async fn services(key_file: PathBuf, cmd: Option<ServicesCmd>) -> Result<()> {
    let reading = key_file.clone();
    let before = tokio::task::spawn_blocking(move || chosen_services(&reading)).await??;
    let choice = match cmd {
        None => {
            println!("{}", status_text(before));
            println!();
            println!("{}", notice_text(&PublicServices::notice()));
            return Ok(());
        }
        Some(ServicesCmd::Off) => PublicServices::Off,
        Some(ServicesCmd::On { yes }) => {
            eprintln!("{}", notice_text(&PublicServices::notice()));
            eprintln!();
            let agreed = permitted(yes, stdin().is_terminal(), || {
                eprint!("{}", QUESTION);
                read_line(stdin().lock())
            })
            .map_err(|refusal| anyhow!(refusal))?;
            if !agreed {
                eprintln!("{}", NOT_CHANGED);
                return Ok(());
            }
            PublicServices::On
        }
    };
    tokio::task::spawn_blocking(move || choose_services(&key_file, choice)).await??;
    println!("{}", status_text(Some(choice)));
    if before != Some(choice) {
        eprintln!("{}", RESTART);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use net_core::{Error, PublicServices};

    use super::{NEEDS_TERMINAL, REFUSAL, notice_text, permitted, services_refusal, status_text};

    #[test]
    fn the_notice_shows_every_sentence_of_the_core() {
        let notice = PublicServices::notice();
        let text = notice_text(&notice);

        assert!(text.starts_with(notice.operator));
        assert!(text.ends_with(notice.without));
        for line in notice.sees.iter().chain(notice.cannot_see) {
            assert!(text.contains(&format!("  - {line}\n")), "{line}");
        }
        assert!(text.find("They see:").unwrap() < text.find("They do not see:").unwrap());
    }

    #[test]
    fn the_status_names_the_choice_and_explains_it() {
        let text = |choice| status_text(choice);

        assert_eq!(
            text(Some(PublicServices::On)),
            format!(
                "public relays and lookup: on\n{}",
                PublicServices::explain(Some(PublicServices::On))
            )
        );
        assert!(text(Some(PublicServices::Off)).starts_with("public relays and lookup: off\n"));
        assert!(text(None).starts_with("public relays and lookup: off (not chosen yet)\n"));
    }

    #[test]
    fn the_flag_yes_asks_nothing() {
        let asked = || -> Option<String> { panic!("the question was asked") };

        assert_eq!(permitted(true, true, asked), Ok(true));
        assert_eq!(permitted(true, false, asked), Ok(true));
    }

    #[test]
    fn without_a_terminal_and_without_the_flag_nothing_is_asked_and_nothing_changes() {
        let asked = || -> Option<String> { panic!("the question was asked") };

        assert_eq!(permitted(false, false, asked), Err(NEEDS_TERMINAL));
        assert!(NEEDS_TERMINAL.contains("Nothing was changed"));
        assert!(NEEDS_TERMINAL.contains("--yes"));
    }

    #[test]
    fn only_a_yes_on_the_terminal_turns_the_relays_on() {
        let answer = |text: &str| permitted(false, true, || Some(text.to_string()));

        for yes in ["y", "Y", "yes", "YES", " y \n"] {
            assert_eq!(answer(yes), Ok(true), "{yes:?}");
        }
        for no in ["", "n", "no", "\n", "yy", "ok", "on"] {
            assert_eq!(answer(no), Ok(false), "{no:?}");
        }
        assert_eq!(permitted(false, true, || None), Ok(false));
    }

    #[test]
    fn the_errors_of_the_choice_name_the_command() {
        let damaged = services_refusal(&Error::ServicesFile {
            path: PathBuf::from("/k/node.services"),
        })
        .unwrap();

        assert!(damaged.starts_with("/k/node.services does not hold a choice"));
        assert!(damaged.contains("`net services on`"));
        assert_eq!(
            services_refusal(&Error::PublicServicesOff).as_deref(),
            Some(REFUSAL)
        );
        assert!(REFUSAL.contains("`net services on`"));
        assert_eq!(services_refusal(&Error::ConnectTimeout), None);
    }
}
