const SHARED_RELAY: [(&str, &str); 3] = [
    ("NET_SHARED_RELAY_KEY", "key"),
    ("NET_SHARED_RELAY_ADDRESS", "address"),
    ("NET_SHARED_RELAY_RECORD", "record"),
];

fn shared_relay() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../shared-relay");
    println!("cargo:rerun-if-changed={}", dir.display());
    for (variable, file) in SHARED_RELAY {
        println!("cargo:rerun-if-env-changed={variable}");
        if std::env::var_os(variable).is_some() {
            continue;
        }
        let path = dir.join(file);
        if !path.exists() {
            continue;
        }
        let bytes = std::fs::read(&path)?;
        let value = match file {
            "record" => bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
            _ => String::from_utf8(bytes)?.trim().to_string(),
        };
        println!("cargo:rustc-env={variable}={value}");
    }
    Ok(())
}

const WINDOW_STACK: usize = 8 * 1024 * 1024;

fn window_stack() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/STACK:{WINDOW_STACK}");
    } else {
        println!("cargo:rustc-link-arg-bins=-Wl,--stack,{WINDOW_STACK}");
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    shared_relay()?;
    window_stack();
    let manifest = tauri_build::AppManifest::new().commands(&[
        "identity",
        "events",
        "services",
        "services_set",
        "name_hint",
        "plant_start",
        "plant_name",
        "plant_phrase",
        "plant_check",
        "plant_finish",
        "plant_cancel",
        "device_finish",
        "invite_start",
        "invite_answer",
        "invite_cancel",
        "join",
        "join_place",
        "join_cancel",
        "devices_probe",
        "device_remove",
        "device_reset",
        "friends",
        "friend_invite_start",
        "friend_invite_paste",
        "friend_answer",
        "friend_cancel",
        "friend_ping",
        "friend_remove",
        "call_start",
        "call_answer",
        "call_hang_up",
        "call_dismiss",
        "call_mute",
        "call_watch",
        "main_show",
        "sound_view",
        "sound_choose",
        "numbers_set",
        "noise_set",
        "numbers_text",
        "sounds_set",
        "sounds_listen",
        "sound_test",
        "sound_open",
        "sound_close",
        "assistant_view",
        "assistant_say",
        "model_view",
        "model_allow",
        "model_download",
        "model_pause",
        "model_cancel",
        "model_delete",
        "model_ask",
        "model_close",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))?;
    Ok(())
}
