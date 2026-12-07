use std::{fmt::Display, path::Path};

use net_core::{DeviceName, DeviceProof, Error, NodeId, PairFailure, PersonId};

pub const INVITE_HINT: &str = "On the new device run: net pair join <invite>\n\
                               The invite works once, for 10 minutes.";
pub const WAITING: &str = "Waiting for the new device. Stop with Ctrl-C.";
pub const NO_OUTCOME: &str =
    "The result of the pairing is not known. Run `net device show` on the new device.";
pub const BAD_NAME: &str =
    "That name is not valid: a name has at most 64 bytes and no control characters.";
pub const TOO_LATE: &str = "\nThe invite ended before you answered.";
pub const HAS_PROOF: &str = "This device already has a device proof. See it with `net device show`. \
                             Nothing was changed.";
pub const HAS_PROOF_HERE: &str = "This device already has a device proof. See it with `net device show`. \
                                  Nothing was changed.\n\
                                  To give this device to the person of the invite, add `--reset`.";
pub const NOT_WAITING: &str =
    "The root machine is not waiting for an invite. It may have been used or have expired.";
pub const CLOCK: &str = "the system clock is before 1970. Nothing was issued.";

const AGAIN: &str = "Run `net pair invite` again.";
const NEW_INVITE: &str = "Ask for a new invite: run `net pair invite` on the root machine.";

pub fn self_notice(proof: &DeviceProof) -> String {
    format!(
        "This machine is now a device of {} (name: {}).",
        proof.cert().person_id(),
        proof.cert().name()
    )
}

pub fn other_person(found: PersonId, root: PersonId, dir: &Path) -> String {
    format!(
        "this machine is a device of {found}, and the root keys in {} belong to {root}. \
         Nothing was changed.",
        dir.display()
    )
}

pub fn spaced(code: impl Display) -> String {
    let digits = code.to_string();
    match digits.split_at_checked(digits.len() / 2) {
        Some((left, right)) => format!("{left} {right}"),
        None => digits,
    }
}

pub fn code_notice(code: impl Display) -> String {
    format!(
        "Check that the root machine shows: {}\n\
         Then approve this device there. Waiting.",
        spaced(code)
    )
}

pub fn request_text(peer: NodeId, name: &DeviceName, code: impl Display) -> String {
    format!(
        "\nA device asks to join:\n\
         device : {}\n\
         name   : {name}\n\
         digits : {}",
        peer.short(),
        spaced(code)
    )
}

pub fn match_question(name: &DeviceName) -> String {
    format!("Do the 6 digits match the new device? Name: {name} [y/N, or type a new name] ")
}

pub fn rename_question(name: &DeviceName) -> String {
    format!("Approve as \"{name}\"? [y/N] ")
}

pub fn paired_notice(name: &DeviceName) -> String {
    format!("{name} is now your device.")
}

pub fn host_refusal(reason: PairFailure) -> String {
    match reason {
        PairFailure::WrongSecret => {
            "Someone used a wrong code. The invite is cancelled; run net pair invite again."
                .to_string()
        }
        PairFailure::Expired => format!("No device used the invite in 10 minutes. {AGAIN}"),
        PairFailure::Ended => format!("The invite ended before you answered. {AGAIN}"),
        PairFailure::Rejected => "The device was not added.".to_string(),
        PairFailure::NotIssued => {
            format!("The certificate could not be issued. The device was not added. {AGAIN}")
        }
        PairFailure::DeviceRevoked => {
            "A revoked device used the invite. The device was not added. \
                                       The invite is cancelled."
                .to_string()
        }
        PairFailure::NoInvite => format!("The invite is not hosted any more. {AGAIN}"),
        PairFailure::AlreadyHosting => {
            "This machine already hosts an invite. Use that one, or stop it first.".to_string()
        }
        PairFailure::NoOwnProof => {
            "This machine has no device proof of its own, so it cannot invite a device.".to_string()
        }
        PairFailure::Closed | PairFailure::NoRequest => format!(
            "The new device went away before the pairing ended. The device was not added. {AGAIN}"
        ),
        other => format!("The device was not added: {other}. {AGAIN}"),
    }
}

pub fn pair_refusal(error: &Error) -> Option<String> {
    match error {
        Error::InviteChecksum => Some(
            "the invite has a mistyped character. Check it against the root machine.".to_string(),
        ),
        Error::InvalidInvite => Some(
            "this is not an invite. An invite starts with `tni_`; `net pair invite` prints it."
                .to_string(),
        ),
        Error::PairRefused(reason) => Some(root_refusal(*reason)),
        Error::PairFailed(reason) => Some(join_failure(*reason)),
        _ => None,
    }
}

fn root_refusal(reason: PairFailure) -> String {
    match reason {
        PairFailure::WrongSecret => format!(
            "The root machine did not accept the invite: its secret is wrong. \
             That invite is now cancelled. {NEW_INVITE}"
        ),
        PairFailure::Rejected => {
            "The person on the root machine did not approve this device.".to_string()
        }
        PairFailure::Ended => format!(
            "The invite ended before the person on the root machine answered. {NEW_INVITE}"
        ),
        PairFailure::NoInvite => NOT_WAITING.to_string(),
        PairFailure::NotIssued => {
            format!("The root machine could not issue the certificate. {NEW_INVITE}")
        }
        PairFailure::DeviceRevoked => "This device is revoked, so it cannot join the person again. \
                                       Remove its node key to get a new one, and then ask for a new invite."
            .to_string(),
        PairFailure::BadRequest => "The root machine did not understand the request. \
                                    Both machines need the same version of net."
            .to_string(),
        PairFailure::UnknownRefusal => "The root machine refused for a reason that this version \
                                        of net does not know. Both machines need the same version of net."
            .to_string(),
        other => format!("The root machine refused: {other}."),
    }
}

fn join_failure(reason: PairFailure) -> String {
    match reason {
        PairFailure::NotWaiting => NOT_WAITING.to_string(),
        PairFailure::NoConnection => "The root machine cannot be reached. Check that \
                                      `net pair invite` still runs there and that both machines are online."
            .to_string(),
        PairFailure::HasProof => HAS_PROOF.to_string(),
        PairFailure::NoAnswer => format!("The root machine did not answer in time. {NEW_INVITE}"),
        PairFailure::Closed | PairFailure::BadAnswer => format!(
            "The root machine closed the connection before it gave an answer. {NEW_INVITE}"
        ),
        PairFailure::NotAProof
        | PairFailure::NotValid
        | PairFailure::RootForeign
        | PairFailure::NewForeign
        | PairFailure::TwoPersons
        | PairFailure::NotChecked => format!(
            "The root machine sent a device proof that this device does not accept: {reason}. \
             Nothing was stored."
        ),
        other => format!("Pairing failed: {other}."),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use net_core::{DeviceName, DeviceRole, Error, NodeId, PairFailure, PersonId};

    use super::{
        HAS_PROOF, INVITE_HINT, NOT_WAITING, code_notice, host_refusal, match_question,
        other_person, pair_refusal, paired_notice, rename_question, request_text, self_notice,
        spaced,
    };
    use crate::testing::{OLD_PERSON, proof_for};

    const KEY: &str = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";

    fn name(text: &str) -> DeviceName {
        text.parse().unwrap()
    }

    #[test]
    fn the_hint_names_the_command_and_the_limits_of_the_invite() {
        assert_eq!(
            INVITE_HINT,
            "On the new device run: net pair join <invite>\n\
             The invite works once, for 10 minutes."
        );
    }

    #[test]
    fn the_notice_of_the_own_proof_names_the_person_and_the_name() {
        let node: NodeId = KEY.parse().unwrap();
        let proof = proof_for(node, "study", DeviceRole::Full);

        assert_eq!(
            self_notice(&proof),
            format!("This machine is now a device of {OLD_PERSON} (name: study).")
        );
    }

    #[test]
    fn a_proof_of_another_person_names_both_persons_and_the_directory() {
        let found: PersonId = OLD_PERSON.parse().unwrap();
        let root = proof_for(KEY.parse().unwrap(), "x", DeviceRole::Full)
            .cert()
            .person_id();

        assert_eq!(
            other_person(found, root, Path::new("/home/me/.thenet/root")),
            format!(
                "this machine is a device of {OLD_PERSON}, and the root keys in \
                 /home/me/.thenet/root belong to {root}. Nothing was changed."
            )
        );
    }

    #[test]
    fn the_questions_show_the_name_and_what_to_type() {
        assert_eq!(
            match_question(&name("tablet")),
            "Do the 6 digits match the new device? Name: tablet [y/N, or type a new name] "
        );
        assert_eq!(
            rename_question(&name("kitchen tablet")),
            "Approve as \"kitchen tablet\"? [y/N] "
        );
    }

    #[test]
    fn the_notice_of_success_names_the_device() {
        assert_eq!(
            paired_notice(&name("kitchen tablet")),
            "kitchen tablet is now your device."
        );
    }

    #[test]
    fn the_root_machine_explains_every_ending_without_a_device() {
        assert_eq!(
            host_refusal(PairFailure::WrongSecret),
            "Someone used a wrong code. The invite is cancelled; run net pair invite again."
        );
        assert_eq!(
            host_refusal(PairFailure::Expired),
            "No device used the invite in 10 minutes. Run `net pair invite` again."
        );
        assert_eq!(
            host_refusal(PairFailure::Ended),
            "The invite ended before you answered. Run `net pair invite` again."
        );
        assert_eq!(
            host_refusal(PairFailure::Rejected),
            "The device was not added."
        );
        assert_eq!(
            host_refusal(PairFailure::DeviceRevoked),
            "A revoked device used the invite. The device was not added. The invite is cancelled."
        );
        assert_eq!(
            refused(PairFailure::DeviceRevoked),
            "This device is revoked, so it cannot join the person again. \
             Remove its node key to get a new one, and then ask for a new invite."
        );
        assert_eq!(
            host_refusal(PairFailure::NotIssued),
            "The certificate could not be issued. The device was not added. \
             Run `net pair invite` again."
        );
        assert_eq!(
            host_refusal(PairFailure::NoInvite),
            "The invite is not hosted any more. Run `net pair invite` again."
        );
        assert_eq!(
            host_refusal(PairFailure::AlreadyHosting),
            "This machine already hosts an invite. Use that one, or stop it first."
        );
        assert_eq!(
            host_refusal(PairFailure::NoOwnProof),
            "This machine has no device proof of its own, so it cannot invite a device."
        );
        for reason in [PairFailure::Closed, PairFailure::NoRequest] {
            assert_eq!(
                host_refusal(reason),
                "The new device went away before the pairing ended. The device was not added. \
                 Run `net pair invite` again."
            );
        }
        assert_eq!(
            host_refusal(PairFailure::BadRequest),
            "The device was not added: the request is not well formed. \
             Run `net pair invite` again."
        );
    }

    fn refused(reason: PairFailure) -> String {
        pair_refusal(&Error::PairRefused(reason)).unwrap()
    }

    fn failed(reason: PairFailure) -> String {
        pair_refusal(&Error::PairFailed(reason)).unwrap()
    }

    const NEW_INVITE: &str = "Ask for a new invite: run `net pair invite` on the root machine.";

    #[test]
    fn the_new_device_explains_every_refusal_of_the_root_machine() {
        assert_eq!(
            refused(PairFailure::WrongSecret),
            format!(
                "The root machine did not accept the invite: its secret is wrong. \
                 That invite is now cancelled. {NEW_INVITE}"
            )
        );
        assert_eq!(
            refused(PairFailure::Rejected),
            "The person on the root machine did not approve this device."
        );
        assert_eq!(
            refused(PairFailure::Ended),
            format!(
                "The invite ended before the person on the root machine answered. {NEW_INVITE}"
            )
        );
        assert_eq!(refused(PairFailure::NoInvite), NOT_WAITING);
        assert_eq!(
            refused(PairFailure::NotIssued),
            format!("The root machine could not issue the certificate. {NEW_INVITE}")
        );
        assert_eq!(
            refused(PairFailure::BadRequest),
            "The root machine did not understand the request. \
             Both machines need the same version of net."
        );
        assert_eq!(
            refused(PairFailure::UnknownRefusal),
            "The root machine refused for a reason that this version of net does not know. \
             Both machines need the same version of net."
        );
        assert_eq!(
            refused(PairFailure::Expired),
            "The root machine refused: the invite was not used in time."
        );
    }

    #[test]
    fn the_new_device_explains_every_failure_of_its_own() {
        assert_eq!(
            failed(PairFailure::NotWaiting),
            "The root machine is not waiting for an invite. It may have been used or have expired."
        );
        assert_eq!(
            failed(PairFailure::NoConnection),
            "The root machine cannot be reached. Check that `net pair invite` still runs there \
             and that both machines are online."
        );
        assert_eq!(failed(PairFailure::HasProof), HAS_PROOF);
        assert_eq!(
            failed(PairFailure::NoAnswer),
            format!("The root machine did not answer in time. {NEW_INVITE}")
        );
        for reason in [PairFailure::Closed, PairFailure::BadAnswer] {
            assert_eq!(
                failed(reason),
                format!(
                    "The root machine closed the connection before it gave an answer. {NEW_INVITE}"
                )
            );
        }
        for reason in [
            PairFailure::NotAProof,
            PairFailure::NotValid,
            PairFailure::RootForeign,
            PairFailure::NewForeign,
            PairFailure::TwoPersons,
            PairFailure::NotChecked,
        ] {
            assert_eq!(
                failed(reason),
                format!(
                    "The root machine sent a device proof that this device does not accept: \
                     {reason}. Nothing was stored."
                )
            );
        }
        assert_eq!(
            failed(PairFailure::AlreadyHosting),
            "Pairing failed: this node already hosts an invite."
        );
    }

    #[test]
    fn a_bad_invite_says_what_is_wrong_and_other_errors_have_no_special_text() {
        assert_eq!(
            pair_refusal(&Error::InviteChecksum).unwrap(),
            "the invite has a mistyped character. Check it against the root machine."
        );
        assert_eq!(
            pair_refusal(&Error::InvalidInvite).unwrap(),
            "this is not an invite. An invite starts with `tni_`; `net pair invite` prints it."
        );
        assert_eq!(pair_refusal(&Error::WrongPassphrase), None);
    }

    #[test]
    fn the_digits_are_shown_in_two_groups_of_three() {
        assert_eq!(spaced("120054"), "120 054");
        assert_eq!(spaced("000007"), "000 007");
        assert_eq!(
            code_notice("120054"),
            "Check that the root machine shows: 120 054\n\
             Then approve this device there. Waiting."
        );
    }

    #[test]
    fn a_request_shows_the_short_id_the_name_and_the_digits() {
        let node: NodeId = KEY.parse().unwrap();

        assert_eq!(
            request_text(node, &name("tablet"), "000007"),
            format!(
                "\nA device asks to join:\n\
                 device : {}\n\
                 name   : tablet\n\
                 digits : 000 007",
                node.short()
            )
        );
    }
}
