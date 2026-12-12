#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bridge;
mod plant;
#[cfg(test)]
mod tests;

use std::time::{SystemTime, UNIX_EPOCH};

use net_core::{Locations, RootStore};
use tauri::State;
use zeroize::Zeroizing;

use crate::{
    bridge::{IdentityState, read_identity},
    plant::{Check, Planting, Refusal, finish, name_hint},
};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
}

fn store(locations: &Locations) -> RootStore {
    RootStore::new(&locations.root_dir)
}

#[tauri::command]
async fn identity() -> IdentityState {
    tauri::async_runtime::spawn_blocking(|| {
        let locations = Locations::from_env();
        read_identity(&store(&locations), &locations, now())
    })
    .await
    .unwrap_or_else(|error| IdentityState::Unreadable {
        message: error.to_string(),
    })
}

#[tauri::command]
fn plant_start(
    planting: State<'_, Planting>,
    passphrase: String,
    repeat: String,
) -> Result<(), Refusal> {
    let (passphrase, repeat) = (Zeroizing::new(passphrase), Zeroizing::new(repeat));
    planting.start(&store(&Locations::from_env()), passphrase, repeat)
}

#[tauri::command]
fn plant_name_hint() -> String {
    name_hint(
        std::env::var("HOSTNAME").ok(),
        std::env::var("COMPUTERNAME").ok(),
    )
}

#[tauri::command]
fn plant_name(planting: State<'_, Planting>, name: String) -> Result<(), Refusal> {
    planting.name(name)
}

#[tauri::command]
fn plant_phrase(planting: State<'_, Planting>) -> Result<Vec<String>, Refusal> {
    planting.phrase()
}

#[tauri::command]
fn plant_check(planting: State<'_, Planting>, typed: String) -> Result<Check, Refusal> {
    planting.check(Zeroizing::new(typed))
}

#[tauri::command]
async fn plant_finish(planting: State<'_, Planting>) -> Result<IdentityState, Refusal> {
    let draft = planting.take_checked()?;
    tauri::async_runtime::spawn_blocking(move || {
        let locations = Locations::from_env();
        finish(&store(&locations), &locations, draft, now())
    })
    .await
    .unwrap_or_else(|error| {
        Err(Refusal::Core {
            message: error.to_string(),
        })
    })
}

#[tauri::command]
fn plant_cancel(planting: State<'_, Planting>) {
    planting.cancel();
}

fn main() -> tauri::Result<()> {
    tauri::Builder::default()
        .manage(Planting::default())
        .invoke_handler(tauri::generate_handler![
            identity,
            plant_start,
            plant_name_hint,
            plant_name,
            plant_phrase,
            plant_check,
            plant_finish,
            plant_cancel
        ])
        .run(tauri::generate_context!())
}
