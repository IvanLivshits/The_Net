use std::{
    ffi::OsString,
    fs::{read, read_to_string, write},
    path::PathBuf,
    time::Duration,
};

use super::{
    GIB, Machine, Model, ModelDownloads, ModelFit, ModelList, ModelNote, ModelProgress,
    TrialNumbers, models_dir,
};
use crate::{error::Error, fs::testing::TempDir, locations::Locations};

const HELLO: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

fn small(sha256: &str) -> Model {
    Model {
        id: "small".to_string(),
        name: "Small".to_string(),
        file: "small.gguf".to_string(),
        bytes: 5,
        memory: 10,
        from_memory: 0,
        licence: "MIT".to_string(),
        good_for: "Tests.".to_string(),
        url: "http://127.0.0.1/small.gguf".to_string(),
        sha256: sha256.to_string(),
        after_request: " /no_think".to_string(),
    }
}

fn machine(gigabytes: u64) -> Machine {
    Machine {
        memory: gigabytes * GIB - GIB / 4,
        cores: 8,
    }
}

#[test]
fn the_list_of_the_app_has_three_models_from_the_smallest_to_the_largest() {
    let list = ModelList::built_in();
    let models = list.models();

    assert_eq!(models.len(), 3);
    assert!(models.is_sorted_by_key(|model| model.bytes));
    assert!(models.is_sorted_by_key(|model| model.memory));
    assert!(models.is_sorted_by_key(|model| model.from_memory));
    for model in models {
        assert!(
            model.url.starts_with("https://huggingface.co/Qwen/"),
            "{}",
            model.url
        );
        assert!(model.url.ends_with(&model.file), "{}", model.url);
        assert!(!model.url.contains("/main/"), "{}", model.url);
        assert_eq!(model.sha256.len(), 64);
        assert!(
            model
                .sha256
                .chars()
                .all(|letter| letter.is_ascii_digit() || ('a'..='f').contains(&letter))
        );
        assert_eq!(model.licence, "Apache-2.0");
        assert!(model.memory > model.bytes);
        assert!(model.good_for.ends_with('.'));
    }
}

#[test]
fn each_kind_of_machine_gets_its_own_recommended_model() {
    use ModelFit::{Fits, Recommended, TooLarge};
    let list = ModelList::built_in();

    assert_eq!(list.fits(&machine(8)), [Recommended, Fits, TooLarge]);
    assert_eq!(list.fits(&machine(16)), [Fits, Recommended, Fits]);
    assert_eq!(list.fits(&machine(32)), [Fits, Fits, Recommended]);
    assert_eq!(list.fits(&machine(64)), [Fits, Fits, Recommended]);
}

#[test]
fn a_machine_too_small_for_each_model_has_no_recommended_model() {
    let list = ModelList::built_in();

    assert_eq!(list.fits(&machine(1)), [ModelFit::TooLarge; 3]);
}

#[test]
fn only_a_fit_that_the_person_must_know_has_a_text() {
    assert!(ModelFit::Recommended.explain().is_some());
    assert!(ModelFit::TooLarge.explain().is_some());
    assert_eq!(ModelFit::Fits.explain(), None);
}

#[test]
fn a_name_outside_the_list_is_refused() {
    let list = ModelList::built_in();

    assert_eq!(list.find("qwen3-4b").unwrap().name, "Qwen3 4B");
    assert!(matches!(
        list.find("/etc/passwd"),
        Err(Error::ModelNotListed { id }) if id == "/etc/passwd"
    ));
    assert!(matches!(list.find(""), Err(Error::ModelNotListed { .. })));
}

#[test]
fn the_engine_gets_half_of_the_cores_and_at_least_one() {
    let threads = |cores| Machine { memory: 0, cores }.engine_threads();

    assert_eq!(threads(0), 1);
    assert_eq!(threads(1), 1);
    assert_eq!(threads(2), 1);
    assert_eq!(threads(3), 1);
    assert_eq!(threads(8), 4);
    assert_eq!(threads(16), 8);
}

#[test]
fn the_line_of_the_machine_says_its_memory_and_its_cores() {
    assert_eq!(
        machine(16).line(),
        "This machine has 16 GB of memory and 8 processor cores."
    );
    assert_eq!(
        Machine {
            memory: GIB,
            cores: 1
        }
        .line(),
        "This machine has 1 GB of memory and 1 processor core."
    );
}

#[test]
fn a_finished_download_with_the_hash_of_the_list_gets_the_name_of_the_model() {
    let dir = TempDir::new("model-accept");
    let model = small(HELLO);
    write(model.part(&dir.file("")), "hello").unwrap();

    model.accept(&dir.file("")).unwrap();

    assert_eq!(read(dir.file("small.gguf")).unwrap(), b"hello");
    assert!(!dir.file("small.gguf.part").exists());
    assert!(model.is_there(&dir.file("")).unwrap());
}

#[test]
fn a_finished_download_with_another_hash_is_deleted() {
    let dir = TempDir::new("model-wrong-hash");
    let model = small(HELLO);
    write(model.part(&dir.file("")), "hullo").unwrap();

    let refused = model.accept(&dir.file(""));

    assert!(
        matches!(refused, Err(Error::ModelHashMismatch { path }) if path == dir.file("small.gguf.part"))
    );
    assert!(!dir.file("small.gguf.part").exists());
    assert!(!dir.file("small.gguf").exists());
    assert!(!model.is_there(&dir.file("")).unwrap());
}

#[test]
fn a_file_that_somebody_put_in_the_place_of_a_model_is_deleted() {
    let dir = TempDir::new("model-swapped");
    let model = small(HELLO);
    write(dir.file("small.gguf"), "another model").unwrap();

    let refused = model.is_there(&dir.file(""));

    assert!(matches!(refused, Err(Error::ModelHashMismatch { .. })));
    assert!(!dir.file("small.gguf").exists());
}

#[test]
fn a_model_that_changed_after_its_check_is_checked_again() {
    let dir = TempDir::new("model-changed");
    let model = small(HELLO);
    write(model.part(&dir.file("")), "hello").unwrap();
    model.accept(&dir.file("")).unwrap();
    write(dir.file("small.gguf"), "longer than before").unwrap();

    assert!(matches!(
        model.is_there(&dir.file("")),
        Err(Error::ModelHashMismatch { .. })
    ));
    assert!(!dir.file("small.gguf").exists());
    assert!(!dir.file("small.gguf.checked").exists());
}

#[test]
fn a_note_of_another_hash_does_not_spare_the_check() {
    let dir = TempDir::new("model-note-of-another");
    let model = small(HELLO);
    write(model.part(&dir.file("")), "hello").unwrap();
    model.accept(&dir.file("")).unwrap();
    let other = small(&"0".repeat(64));

    assert!(matches!(
        other.is_there(&dir.file("")),
        Err(Error::ModelHashMismatch { .. })
    ));
}

#[test]
fn the_bytes_of_the_note_of_a_check_are_pinned() {
    let dir = TempDir::new("model-note-golden");
    let model = small(HELLO);
    write(model.part(&dir.file("")), "hello").unwrap();
    model.accept(&dir.file("")).unwrap();

    let note = read_to_string(dir.file("small.gguf.checked")).unwrap();
    let mut lines = note.lines();

    assert_eq!(lines.next(), Some("thenet-model v1"));
    assert_eq!(lines.next(), Some(format!("sha256: {HELLO}").as_str()));
    assert_eq!(lines.next(), Some("bytes: 5"));
    assert!(lines.next().unwrap().starts_with("modified: "));
    assert_eq!(lines.next(), None);
    assert!(note.ends_with('\n'));
}

#[test]
fn a_directory_in_the_place_of_a_model_is_an_error_and_stays() {
    let dir = TempDir::new("model-directory");
    let model = small(HELLO);
    std::fs::create_dir(dir.file("small.gguf")).unwrap();

    assert!(matches!(
        model.is_there(&dir.file("")),
        Err(Error::ModelFile { .. })
    ));
    assert!(dir.file("small.gguf").exists());
}

#[test]
fn a_deleted_model_leaves_no_file() {
    let dir = TempDir::new("model-delete");
    let model = small(HELLO);
    write(model.part(&dir.file("")), "hello").unwrap();
    model.accept(&dir.file("")).unwrap();
    write(model.part(&dir.file("")), "he").unwrap();

    model.delete(&dir.file("")).unwrap();
    model.delete(&dir.file("")).unwrap();

    assert_eq!(std::fs::read_dir(dir.file("")).unwrap().count(), 0);
}

#[test]
fn a_download_needs_room_only_for_the_bytes_that_did_not_arrive() {
    let dir = TempDir::new("model-room");
    let model = small(HELLO);

    assert!(model.room(&dir.file(""), 5).is_ok());
    assert!(matches!(
        model.room(&dir.file(""), 4),
        Err(Error::ModelNoRoom { needed: 5, free: 4 })
    ));
    write(model.part(&dir.file("")), "hel").unwrap();
    assert_eq!(model.fetched(&dir.file("")), 3);
    assert!(model.room(&dir.file(""), 2).is_ok());
    assert!(matches!(
        model.room(&dir.file(""), 1),
        Err(Error::ModelNoRoom { needed: 2, free: 1 })
    ));
}

#[test]
fn the_sentence_of_too_little_room_says_how_much_is_needed_and_how_much_is_there() {
    let error = Error::ModelNoRoom {
        needed: 2_497_280_256,
        free: 310_000_000,
    };

    assert_eq!(
        error.to_string(),
        "Not enough free space for the model: the file needs 2.4 GB, and 310 MB is free."
    );
}

#[test]
fn the_trial_request_turns_the_thinking_off() {
    let list = ModelList::built_in();

    for model in list.models() {
        assert_eq!(
            model.trial_request("  Why is the sky blue?\n"),
            "Why is the sky blue? /no_think"
        );
    }
    assert!(!Model::TRIAL_REQUEST.is_empty());
}

#[test]
fn the_line_of_a_download_says_the_bytes_the_percent_and_the_speed() {
    let progress = ModelProgress {
        fetched: 160_000_000,
        total: 639_446_688,
        per_second: 3_400_000,
    };

    assert_eq!(progress.percent(), 25);
    assert_eq!(progress.line(), "160 MB of 639 MB, 25 %, 3 MB per second");
    assert_eq!(progress.kept(), "160 MB of 639 MB, 25 %");
    let empty = ModelProgress {
        fetched: 7,
        total: 0,
        per_second: 0,
    };
    assert_eq!(empty.percent(), 0);
    let over = ModelProgress {
        fetched: 9,
        total: 5,
        per_second: 0,
    };
    assert_eq!(over.percent(), 100);
}

#[test]
fn the_numbers_of_a_trial_have_a_label_and_a_value_each() {
    let numbers = TrialNumbers {
        load: Duration::from_millis(1240),
        memory: 1_530_000_000,
        tokens_per_second: 41.26,
    };

    assert_eq!(
        numbers.lines(),
        [
            ("Load time", "1.2 s".to_string()),
            ("Memory of the engine", "1.5 GB".to_string()),
            ("Speed", "41.3 tokens per second".to_string()),
        ]
    );
}

#[test]
fn the_size_line_of_a_model_says_the_file_and_the_memory() {
    let list = ModelList::built_in();

    assert_eq!(
        list.find("qwen3-0.6b").unwrap().size_line(),
        "File: 639 MB. Memory: about 800 MB."
    );
}

#[test]
fn no_text_for_the_person_names_a_command() {
    let notice = ModelDownloads::notice();
    let mut texts = vec![notice.source, notice.after, notice.asked_once];
    texts.extend(notice.sees);
    texts.extend(notice.cannot_see);
    texts.extend(
        [
            ModelNote::EngineStopped,
            ModelNote::EngineMissing,
            ModelNote::ProcessorTooOld,
            ModelNote::DownloadCut,
            ModelNote::HostRefused,
            ModelNote::Paused,
            ModelNote::Deleted,
            ModelNote::EngineFailed,
            ModelNote::RequestRefused,
            ModelNote::NotThere,
            ModelNote::Checking,
        ]
        .map(ModelNote::explain),
    );
    texts.extend(ModelFit::Recommended.explain());
    texts.extend(ModelFit::TooLarge.explain());

    for text in texts {
        assert!(!text.split_whitespace().any(|word| word == "net"), "{text}");
        assert!(!text.contains('`'), "{text}");
        assert!(text.ends_with('.'), "{text}");
    }
}

#[test]
fn the_notice_names_both_hosts_and_says_that_they_see_the_file() {
    let notice = ModelDownloads::notice();

    assert_eq!(notice.hosts, ["huggingface.co", "cdn.hf.co"]);
    assert!(notice.sees.iter().any(|line| line.contains("address")));
    assert!(notice.sees.iter().any(|line| line.contains("Which file")));
    assert!(notice.after.contains("without any network"));
    assert!(notice.asked_once.contains("one time"));
}

#[test]
fn a_missing_file_of_the_answer_is_no_answer() {
    let dir = TempDir::new("models-missing");

    assert_eq!(
        ModelDownloads::load(&dir.file("node.models")).unwrap(),
        None
    );
}

#[test]
fn the_bytes_of_the_file_of_the_answer_are_pinned() {
    let dir = TempDir::new("models-golden");
    let path = dir.file("node.models");

    ModelDownloads::Allowed.store(&path).unwrap();

    assert_eq!(
        read(&path).unwrap(),
        b"thenet-models v1\ndownload: allowed\n"
    );
    assert_eq!(
        ModelDownloads::load(&path).unwrap(),
        Some(ModelDownloads::Allowed)
    );
}

#[test]
fn a_file_with_anything_else_is_never_read_as_an_answer() {
    let dir = TempDir::new("models-damaged");
    let path = dir.file("node.models");

    for text in [
        "",
        "thenet-models v1\n",
        "thenet-models v2\ndownload: allowed\n",
        "thenet-models v1\ndownload: yes\n",
        "thenet-models v1\ndownload: allowed\nmore\n",
        "download: allowed\n",
    ] {
        write(&path, text).unwrap();
        assert!(
            matches!(ModelDownloads::load(&path), Err(Error::ModelDownloadsFile { path: found }) if found == path),
            "{text:?}"
        );
    }
    write(&path, vec![b'a'; 300]).unwrap();
    assert!(matches!(
        ModelDownloads::load(&path),
        Err(Error::ModelDownloadsFile { .. })
    ));
}

#[test]
fn the_answer_lies_next_to_the_key_file_and_is_asked_once() {
    let dir = TempDir::new("models-locations");
    let locations = Locations {
        key_file: dir.file("node.key"),
        root_dir: dir.file("root"),
    };

    assert_eq!(locations.model_downloads_file(), dir.file("node.models"));
    assert_eq!(locations.model_downloads().unwrap(), None);
    locations.allow_model_downloads().unwrap();
    assert_eq!(
        locations.model_downloads().unwrap(),
        Some(ModelDownloads::Allowed)
    );
}

#[test]
fn the_models_lie_outside_the_directory_of_the_identity() {
    let at = |named: Option<&str>, home: Option<&str>, profile: Option<&str>| {
        models_dir(
            named.map(OsString::from),
            home.map(OsString::from),
            profile.map(OsString::from),
        )
    };

    assert_eq!(
        at(None, Some("/home/a"), None),
        PathBuf::from("/home/a/.thenet-models")
    );
    assert_eq!(
        at(None, None, Some("/users/a")),
        PathBuf::from("/users/a/.thenet-models")
    );
    assert_eq!(at(None, None, None), PathBuf::from("./.thenet-models"));
    assert_eq!(
        at(Some("/big/models"), Some("/home/a"), None),
        PathBuf::from("/big/models")
    );
    assert!(!at(None, Some("/home/a"), None).starts_with("/home/a/.thenet"));
}
