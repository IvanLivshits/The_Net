fn main() -> Result<(), Box<dyn std::error::Error>> {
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
        "join_cancel",
        "devices_probe",
        "device_remove",
        "device_reset",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))?;
    Ok(())
}
