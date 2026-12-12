fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = tauri_build::AppManifest::new().commands(&[
        "identity",
        "plant_start",
        "plant_name_hint",
        "plant_name",
        "plant_phrase",
        "plant_check",
        "plant_finish",
        "plant_cancel",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))?;
    Ok(())
}
