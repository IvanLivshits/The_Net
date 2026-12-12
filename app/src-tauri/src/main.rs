#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bridge;

use net_core::Locations;

use crate::bridge::{IdentityState, read_identity};

#[tauri::command]
async fn identity() -> IdentityState {
    tauri::async_runtime::spawn_blocking(|| read_identity(&Locations::from_env()))
        .await
        .unwrap_or_else(|error| IdentityState::Unreadable {
            message: error.to_string(),
        })
}

fn main() -> tauri::Result<()> {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![identity])
        .run(tauri::generate_context!())
}
