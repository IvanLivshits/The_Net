#![cfg(debug_assertions)]

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use net_core::{
    DeviceProof, DeviceRole, Identity, Locations, Passphrase, PersonId, RecoveryPhrase,
    RecoveryWarning, RootMode, RootStore,
};
use zeroize::Zeroizing;

use crate::{
    bridge::{Device, IdentityState, read_identity, warning},
    plant::{Check, Planting, Refusal, finish, name_hint},
};

const NOW: u64 = 1_780_000_000;
pub(super) const PASSPHRASE: &str = "a long passphrase";

pub(super) struct TempDir(pub(super) PathBuf);

impl TempDir {
    pub(super) fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("net-app-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub(super) fn locations(&self) -> Locations {
        Locations {
            key_file: self.0.join("node.key"),
            root_dir: self.0.join("root"),
        }
    }

    pub(super) fn small(&self) -> RootStore {
        RootStore::with_small_recovery(&self.0.join("root"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn secret(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_string())
}

pub(super) fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

pub(super) async fn only_the_key_is_left(dir: &Path) {
    let waiting = async {
        while names(dir) != ["node.key"] {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    let waited = tokio::time::timeout(std::time::Duration::from_secs(10), waiting).await;
    assert!(
        waited.is_ok(),
        "not in time: the reset left only the node key, found {:?}",
        names(dir)
    );
}

pub(super) async fn a_running_node_that_met_a_device_holds(dir: &Path, wanted: &[&str]) {
    let waiting = async {
        while of_a_running_node(dir) != wanted {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    let waited = tokio::time::timeout(std::time::Duration::from_secs(10), waiting).await;
    assert!(
        waited.is_ok(),
        "not in time: the node wrote the devices that it met, found {:?}",
        names(dir)
    );
}

pub(super) fn of_a_running_node(dir: &Path) -> Vec<String> {
    let mut names = names(dir);
    let markers = names
        .extract_if(.., |name| name.starts_with("node.running."))
        .count();
    assert_eq!(markers, 1, "{names:?}");
    names
}

fn started(store: &RootStore) -> Planting {
    let planting = Planting::default();
    planting
        .start(store, secret(PASSPHRASE), secret(PASSPHRASE))
        .unwrap();
    planting
}

fn named(store: &RootStore) -> (Planting, String) {
    let planting = started(store);
    planting.name("desk".to_string()).unwrap();
    let phrase = planting.phrase().unwrap().join(" ");
    (planting, phrase)
}

fn changed(phrase: &str, place: usize) -> String {
    let mut words: Vec<&str> = phrase.split(' ').collect();
    words[place] = if words[place] == "zoom" {
        "abacus"
    } else {
        "zoom"
    };
    words.join(" ")
}

fn planted(dir: &TempDir) -> (IdentityState, String) {
    let store = dir.small();
    let (planting, phrase) = named(&store);
    assert_eq!(planting.check(secret(&phrase)), Ok(Check::Matches));
    let draft = planting.take_checked().unwrap();
    let state = finish(&store, &dir.locations(), draft, None, NOW).unwrap();
    assert!(planting.is_empty());
    (state, phrase)
}

#[test]
fn a_machine_without_an_identity_has_none_and_gets_no_file() {
    let dir = TempDir::new("absent");

    assert_eq!(
        read_identity(&dir.small(), &dir.locations(), NOW),
        IdentityState::None
    );
    assert!(names(&dir.0).is_empty());
}

#[test]
fn a_node_key_alone_is_not_an_identity() {
    let dir = TempDir::new("node-only");
    Identity::load_or_create(&dir.locations().key_file).unwrap();

    assert_eq!(
        read_identity(&dir.small(), &dir.locations(), NOW),
        IdentityState::None
    );
}

#[test]
fn an_identity_without_a_node_key_has_no_node_and_gets_no_key() {
    let dir = TempDir::new("no-node");
    let store = dir.small();
    let person = store.init(&Passphrase::new(PASSPHRASE.into())).unwrap();

    let IdentityState::Present {
        person: shown,
        node,
        name,
        root,
        proved,
        devices,
        protection,
        ..
    } = read_identity(&store, &dir.locations(), NOW)
    else {
        panic!("the identity was not read");
    };

    assert_eq!(shown, person.to_string());
    assert_eq!((node, name), (None, None));
    assert!(root && !proved && devices.is_empty());
    assert_eq!(protection.unwrap().mode, "stored");
    assert_eq!(names(&dir.0), ["root"]);
}

#[test]
fn a_damaged_root_directory_is_unreadable_and_not_absent() {
    let dir = TempDir::new("damaged-root");
    let store = dir.small();
    store.init(&Passphrase::new(PASSPHRASE.into())).unwrap();
    fs::remove_file(dir.locations().root_dir.join("current.key")).unwrap();

    let IdentityState::Unreadable { message } = read_identity(&store, &dir.locations(), NOW) else {
        panic!("a root directory without its current key was read");
    };
    assert!(message.contains("root"), "{message}");
}

#[test]
fn a_damaged_node_key_is_unreadable() {
    let dir = TempDir::new("damaged-node");
    let store = dir.small();
    store.init(&Passphrase::new(PASSPHRASE.into())).unwrap();
    fs::write(dir.locations().key_file, b"short").unwrap();

    let IdentityState::Unreadable { message } = read_identity(&store, &dir.locations(), NOW) else {
        panic!("a node key of 5 bytes was read");
    };
    assert!(message.contains("node.key"), "{message}");
}

#[test]
fn the_passphrase_is_refused_with_the_text_of_the_core_and_nothing_starts() {
    let dir = TempDir::new("passphrase");
    let store = dir.small();
    let planting = Planting::default();
    let weak = Passphrase::new("short".into()).check_new().unwrap_err();

    assert_eq!(
        planting.start(&store, secret(PASSPHRASE), secret("another passphrase")),
        Err(Refusal::Mismatch)
    );
    assert_eq!(
        planting.start(&store, secret("short"), secret("short")),
        Err(Refusal::Core {
            message: weak.to_string()
        })
    );
    assert!(planting.is_empty());
    assert_eq!(planting.phrase(), Err(Refusal::NoDraft));
    assert!(names(&dir.0).is_empty());
}

#[test]
fn a_machine_with_an_identity_starts_no_second_one() {
    let dir = TempDir::new("exists");
    planted(&dir);
    let planting = Planting::default();

    assert_eq!(
        planting.start(&dir.small(), secret(PASSPHRASE), secret(PASSPHRASE)),
        Err(Refusal::Exists)
    );
    assert!(planting.is_empty());
}

#[test]
fn the_name_of_the_device_follows_the_rules_of_the_core_and_comes_before_the_phrase() {
    let dir = TempDir::new("name");
    let planting = started(&dir.small());
    let long = "n".repeat(65);
    let refused = net_core::DeviceName::try_from(long.clone()).unwrap_err();

    assert_eq!(planting.phrase(), Err(Refusal::NoName));
    assert_eq!(
        planting.name(long),
        Err(Refusal::Core {
            message: refused.to_string()
        })
    );
    assert!(matches!(
        planting.name("desk\u{7}".to_string()),
        Err(Refusal::Core { .. })
    ));
    assert_eq!(planting.phrase(), Err(Refusal::NoName));
    assert_eq!(planting.name("desk".to_string()), Ok(()));
    assert_eq!(planting.phrase().unwrap().len(), 7);
    assert_eq!(
        Planting::default().name("desk".to_string()),
        Err(Refusal::NoDraft)
    );
}

#[test]
fn the_phrase_is_seven_words_of_the_core_and_stays_the_same_until_the_end() {
    let dir = TempDir::new("phrase");
    let (planting, phrase) = named(&dir.small());

    assert!(RecoveryPhrase::parse(&phrase).is_ok());
    assert_eq!(
        planting.check(secret(&changed(&phrase, 2))).unwrap(),
        Check::Differs { position: 3 }
    );
    assert_eq!(planting.phrase().unwrap().join(" "), phrase);
    let (_, other) = named(&dir.small());
    assert_ne!(other, phrase);
}

#[test]
fn a_wrong_repeated_phrase_names_the_first_wrong_word_and_writes_nothing() {
    let dir = TempDir::new("repeat");
    let (planting, phrase) = named(&dir.small());
    let both = changed(&changed(&phrase, 6), 1);
    let unknown = RecoveryPhrase::parse("abacus notaword zoom zoom zoom zoom zoom").unwrap_err();
    let short = RecoveryPhrase::parse("abacus zoom").unwrap_err();

    assert_eq!(
        planting.check(secret(&changed(&phrase, 6))),
        Ok(Check::Differs { position: 7 })
    );
    assert_eq!(
        planting.check(secret(&both)),
        Ok(Check::Differs { position: 2 })
    );
    assert_eq!(
        planting.check(secret("abacus notaword zoom zoom zoom zoom zoom")),
        Ok(Check::Refused {
            message: unknown.to_string()
        })
    );
    assert_eq!(
        planting.check(secret("abacus zoom")),
        Ok(Check::Refused {
            message: short.to_string()
        })
    );
    assert_eq!(planting.take_checked().err(), Some(Refusal::NotChecked));
    assert!(!planting.is_empty());
    assert!(names(&dir.0).is_empty());
}

#[test]
fn a_right_phrase_in_any_case_matches_and_a_later_wrong_one_takes_the_match_back() {
    let dir = TempDir::new("match");
    let (planting, phrase) = named(&dir.small());

    assert_eq!(
        planting.check(secret(&format!("  {}  ", phrase.to_uppercase()))),
        Ok(Check::Matches)
    );
    assert_eq!(
        planting.check(secret(&changed(&phrase, 0))),
        Ok(Check::Differs { position: 1 })
    );
    assert_eq!(planting.take_checked().err(), Some(Refusal::NotChecked));
    assert!(names(&dir.0).is_empty());
}

#[test]
fn cancel_at_each_step_drops_the_draft_and_writes_nothing() {
    let dir = TempDir::new("cancel");
    let store = dir.small();

    let planting = started(&store);
    planting.cancel();
    assert!(planting.is_empty());

    let (planting, phrase) = named(&store);
    planting.cancel();
    assert_eq!(planting.phrase(), Err(Refusal::NoDraft));

    let (planting, phrase_again) = named(&store);
    assert_eq!(planting.check(secret(&phrase_again)), Ok(Check::Matches));
    planting.cancel();
    assert_eq!(planting.take_checked().err(), Some(Refusal::NoDraft));
    assert_eq!(planting.check(secret(&phrase)), Err(Refusal::NoDraft));

    assert!(names(&dir.0).is_empty());
    assert_eq!(
        read_identity(&store, &dir.locations(), NOW),
        IdentityState::None
    );
}

#[test]
fn nothing_is_written_before_the_last_step() {
    let dir = TempDir::new("before");
    let (planting, phrase) = named(&dir.small());

    assert_eq!(planting.check(secret(&phrase)), Ok(Check::Matches));

    assert!(names(&dir.0).is_empty());
}

#[test]
fn planting_makes_an_identity_in_phrase_mode_and_this_machine_its_device() {
    let dir = TempDir::new("plant");
    let (state, phrase) = planted(&dir);
    let (store, locations) = (dir.small(), dir.locations());

    let status = store.status().unwrap();
    let node = Identity::load_or_create(&locations.key_file).unwrap().id();
    let proof = DeviceProof::load(&locations.proof_file()).unwrap();
    let phrase = RecoveryPhrase::parse(&phrase).unwrap();

    assert_eq!(status.mode(), RootMode::Phrase);
    assert!(!status.next_on_device());
    assert!(status.encrypted());
    assert!(!locations.root_dir.join("next.key").exists());
    assert!(
        store
            .load_current(Some(&Passphrase::new(PASSPHRASE.into())))
            .is_ok()
    );
    assert!(
        store
            .load_current(Some(&Passphrase::new("another passphrase".into())))
            .is_err()
    );
    assert!(store.check_phrase(&phrase, NOW).unwrap());
    proof.verify().unwrap();
    assert_eq!(proof.cert().node(), node);
    assert_eq!(proof.cert().person_id(), *status.person_id());
    assert_eq!(*proof.cert().role(), DeviceRole::Full);
    assert_eq!(proof.cert().name().as_str(), "desk");
    assert_eq!(proof.cert().issued_at(), NOW);
    assert_eq!(store.devices().unwrap().len(), 1);
    assert_eq!(
        store
            .own_device(
                node,
                &locations.proof_file(),
                "other".parse().unwrap(),
                NOW,
                None
            )
            .unwrap(),
        None
    );
    assert_eq!(names(&dir.0), ["node.key", "node.proof", "root"]);

    let recovery = store.recovery_status(node, NOW).unwrap();
    let IdentityState::Present {
        person,
        node: shown,
        name,
        role,
        root,
        proved,
        devices,
        protection,
        after_removal,
    } = state
    else {
        panic!("planting gave no identity");
    };
    let protection = protection.unwrap();
    assert_eq!(person.parse::<PersonId>().unwrap(), *status.person_id());
    assert_eq!(shown, Some(node.to_string()));
    assert_eq!(name.as_deref(), Some("desk"));
    assert_eq!(role.as_deref(), Some("full"));
    assert!(root && proved);
    assert_eq!(after_removal, None);
    assert_eq!(
        devices,
        [Device {
            node: node.to_string(),
            name: "desk".into(),
            role: "full".into(),
            own: true,
        }]
    );
    assert_eq!(recovery.phrase_checked_at(), Some(NOW));
    assert_eq!(
        (protection.mode, protection.restores, protection.threshold),
        ("phrase", "phrase", None)
    );
    assert_eq!(protection.rotations_left, recovery.rotations_left());
    assert_eq!(protection.checked_days, Some(0));
    assert_eq!(
        protection.warnings,
        recovery.warnings().iter().map(warning).collect::<Vec<_>>()
    );
}

#[test]
fn the_status_keeps_the_order_and_the_sentences_of_the_core() {
    let dir = TempDir::new("status");
    let store = dir.small();
    store.init(&Passphrase::new(PASSPHRASE.into())).unwrap();
    let recovery = store.recovery_status(None, NOW).unwrap();

    let IdentityState::Present { protection, .. } = read_identity(&store, &dir.locations(), NOW)
    else {
        panic!("the identity was not read");
    };
    let shown = protection.unwrap().warnings;

    assert!(!shown.is_empty());
    assert_eq!(
        shown
            .iter()
            .map(|warning| warning.text.clone())
            .collect::<Vec<_>>(),
        recovery
            .warnings()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    );
    assert_eq!(shown[0].kind, "next_key_stored");
    assert_eq!(shown[0].severity, "warning");
}

#[test]
fn each_warning_has_its_own_kind_and_the_severity_of_the_core() {
    let warnings = [
        RecoveryWarning::NotRestorable { have: 1, need: 2 },
        RecoveryWarning::NoRotationsLeft,
        RecoveryWarning::TooFewDevices { have: 1, need: 2 },
        RecoveryWarning::FewRotationsLeft { left: 2 },
        RecoveryWarning::NextKeyStored,
        RecoveryWarning::PhraseNeverChecked,
        RecoveryWarning::PhraseNotChecked { days: 120 },
        RecoveryWarning::DevicesAloneRestore { threshold: 2 },
    ];
    let shown: Vec<_> = warnings.iter().map(warning).collect();

    for (place, entry) in shown.iter().enumerate() {
        assert_ne!(entry.kind, "other");
        assert!(shown[..place].iter().all(|other| other.kind != entry.kind));
        assert_eq!(entry.text, warnings[place].to_string());
    }
    assert_eq!(shown[0].severity, "critical");
    assert_eq!(shown[4].severity, "warning");
    assert_eq!(shown[6].severity, "info");
}

const FIXED_PHRASE: &str = "handset glimmer bonding prowess curve smile campus";

#[test]
fn no_error_and_no_debug_text_holds_the_passphrase_or_the_phrase() {
    let dir = TempDir::new("secrets");
    let store = dir.small();
    let planting = Planting::default();
    let mut texts = Vec::new();
    let mut note = |text: String| texts.push(text);

    note(format!(
        "{:?}",
        planting.start(
            &store,
            secret("my secret passphrase"),
            secret("not the same one")
        )
    ));
    note(format!(
        "{:?}",
        planting.start(&store, secret("tiny one"), secret("tiny one"))
    ));
    planting
        .start_with(&store, secret("my secret passphrase"), FIXED_PHRASE)
        .unwrap();
    note(format!(
        "{:?}",
        planting.name("desk\u{7}secret".to_string())
    ));
    planting.name("desk".to_string()).unwrap();
    let phrase = planting.phrase().unwrap().join(" ");
    assert_eq!(phrase, FIXED_PHRASE);
    let wrong = changed(&phrase, 3);
    for typed in [
        wrong.as_str(),
        "abacus hiddenword zoom zoom zoom zoom zoom",
        "hiddenword",
    ] {
        let check = planting.check(secret(typed)).unwrap();
        note(format!("{check:?}"));
        note(serde_json::to_string(&check).unwrap());
    }
    note(format!("{planting:?}"));
    note(format!("{:?}", planting.take_checked()));
    planting.check(secret(&phrase)).unwrap();
    let draft = planting.take_checked().unwrap();
    note(format!("{draft:?}"));
    let state = finish(&store, &dir.locations(), draft, None, NOW).unwrap();
    note(format!("{state:?}"));
    note(serde_json::to_string(&state).unwrap());
    note(format!(
        "{:?}",
        planting.start(
            &store,
            secret("my secret passphrase"),
            secret("my secret passphrase")
        )
    ));

    for text in &texts {
        for hidden in [
            "my secret passphrase",
            "not the same one",
            "tiny one",
            "hiddenword",
            "secret",
        ] {
            assert!(!text.contains(hidden), "{text}");
        }
        assert!(!text.contains(&phrase), "{text}");
        assert!(!text.contains(&wrong), "{text}");
        for word in phrase.split(' ').filter(|word| word.len() > 5) {
            assert!(!text.contains(word), "{word} in {text}");
        }
    }
}

#[test]
fn the_name_hint_is_the_first_name_that_the_core_accepts() {
    let text = |text: &str| Some(text.to_string());

    assert_eq!(name_hint([text("desk"), text("tower")]), "desk");
    assert_eq!(name_hint([None, text(" tower\n")]), "tower");
    assert_eq!(name_hint([text("  "), text("tower")]), "tower");
    assert_eq!(name_hint([text(&"n".repeat(65)), None]), "");
    assert_eq!(name_hint([None, None]), "");
}

#[test]
fn the_results_cross_the_bridge_as_tagged_objects() {
    let json = |state: &IdentityState| serde_json::to_string(state).unwrap();

    assert_eq!(json(&IdentityState::None), r#"{"state":"none"}"#);
    assert_eq!(
        json(&IdentityState::Present {
            person: "tnp_a".into(),
            node: None,
            name: None,
            role: None,
            root: true,
            proved: false,
            devices: vec![Device {
                node: "ab".into(),
                name: "desk".into(),
                role: "full".into(),
                own: true,
            }],
            protection: None,
            after_removal: None,
        }),
        concat!(
            r#"{"state":"present","person":"tnp_a","node":null,"name":null,"role":null,"#,
            r#""root":true,"proved":false,"#,
            r#""devices":[{"node":"ab","name":"desk","role":"full","own":true}],"protection":null,"#,
            r#""after_removal":null}"#
        )
    );
    assert_eq!(
        json(&IdentityState::Unreadable {
            message: "broken".into(),
        }),
        r#"{"state":"unreadable","message":"broken"}"#
    );
    assert_eq!(
        serde_json::to_string(&Check::Differs { position: 3 }).unwrap(),
        r#"{"kind":"differs","position":3}"#
    );
    assert_eq!(
        serde_json::to_string(&Check::Matches).unwrap(),
        r#"{"kind":"matches"}"#
    );
    assert_eq!(
        serde_json::to_string(&Refusal::NotChecked).unwrap(),
        r#"{"kind":"not_checked"}"#
    );
    assert_eq!(
        serde_json::to_string(&Refusal::Core {
            message: "no".into()
        })
        .unwrap(),
        r#"{"kind":"core","message":"no"}"#
    );
    assert_eq!(
        serde_json::to_string(&warning(&RecoveryWarning::PhraseNeverChecked)).unwrap(),
        format!(
            r#"{{"severity":"warning","kind":"phrase_never_checked","text":"{}"}}"#,
            RecoveryWarning::PhraseNeverChecked
        )
    );
}

#[test]
fn the_window_may_call_each_command_of_the_bridge_and_nothing_else() {
    let listed = |text: &str, open: &str, close: char| -> Vec<String> {
        let from = text.find(open).unwrap() + open.len();
        let to = from + text[from..].find(close).unwrap();
        text[from..to]
            .split(',')
            .map(|name| name.trim().trim_matches('"').to_string())
            .filter(|name| !name.is_empty())
            .collect()
    };
    let main = include_str!("main.rs");
    let mut commands: Vec<String> = main
        .split("#[tauri::command]")
        .skip(1)
        .map(|rest| {
            let rest = &rest[rest.find("fn ").unwrap() + 3..];
            rest[..rest.find(['(', '<']).unwrap()].to_string()
        })
        .collect();
    commands.retain(|name| name != "]");
    let handled = listed(main, "generate_handler![", ']');
    let built = listed(include_str!("../build.rs"), ".commands(&[", ']');
    let allowed = |file: &str| listed(file, "\"permissions\": [", ']');
    let permission = |name: &String| format!("allow-{}", name.replace('_', "-"));
    let of_the_small_window = ["call_watch", "main_show"];

    assert_eq!(commands.len(), 55);
    assert_eq!(handled, commands);
    assert_eq!(built, commands);
    assert_eq!(
        allowed(include_str!("../capabilities/main.json")),
        commands
            .iter()
            .filter(|name| !of_the_small_window.contains(&name.as_str()))
            .map(permission)
            .collect::<Vec<_>>()
    );
}

#[test]
fn the_small_window_may_call_its_five_commands_and_drag_itself_and_nothing_else() {
    let file: serde_json::Value =
        serde_json::from_str(include_str!("../capabilities/call.json")).unwrap();

    assert_eq!(file["windows"], serde_json::json!(["call"]));
    assert_eq!(
        file["permissions"],
        serde_json::json!([
            "allow-call-answer",
            "allow-call-hang-up",
            "allow-call-mute",
            "allow-call-watch",
            "allow-main-show",
            "core:window:allow-start-dragging"
        ])
    );
    let main: serde_json::Value =
        serde_json::from_str(include_str!("../capabilities/main.json")).unwrap();
    assert_eq!(main["windows"], serde_json::json!(["main"]));
}

#[test]
fn an_identity_made_with_the_real_cost_opens_with_a_store_of_a_release() {
    let dir = TempDir::new("real");
    let (store, locations) = (RootStore::new(&dir.0.join("root")), dir.locations());
    let (planting, phrase) = named(&store);
    planting.check(secret(&phrase)).unwrap();

    let state = finish(
        &store,
        &locations,
        planting.take_checked().unwrap(),
        None,
        NOW,
    )
    .unwrap();

    let status = RootStore::new(&locations.root_dir).status().unwrap();
    assert_eq!(status.mode(), RootMode::Phrase);
    assert!(!locations.root_dir.join("next.key").exists());
    assert!(DeviceProof::load(&locations.proof_file()).is_ok());
    assert!(matches!(
        state,
        IdentityState::Present {
            protection: Some(_),
            ..
        }
    ));
}

mod assistant;
mod call_window;
mod calls;
mod devices;
mod friends;
mod model;
mod numbers;
mod pairing;
mod services;
mod shared;
mod sound;
mod tones;
mod window;
