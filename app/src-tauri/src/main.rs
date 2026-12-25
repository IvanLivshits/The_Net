#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bridge;
mod plant;
mod qr;
mod session;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use net_core::{Discovery, Locations, RootStore};
use tauri::{
    Manager, State,
    ipc::{Channel, InvokeBody, InvokeResponseBody, Request},
    webview::{PermissionKind, PermissionResponse},
};
use zeroize::Zeroizing;

use crate::{
    bridge::{IdentityState, Services},
    plant::{Check, Planting, Refusal, finish, name_hint as hint_from},
    session::{
        Answered, AppEvent, CallSetup, CallView, FriendCode, FriendInvite, FriendRow, InviteShown,
        Pinged, Probed, Session, call_setup as setup_of_calls, now,
    },
};

type Shared<'a> = State<'a, Arc<Session>>;

#[tauri::command]
async fn identity(session: Shared<'_>) -> Result<IdentityState, ()> {
    Ok(session.identity().await)
}

#[tauri::command]
fn events(session: Shared<'_>, channel: Channel<AppEvent>) {
    session.listen(Arc::new(move |event| {
        let _ = channel.send(event);
    }));
}

#[tauri::command]
async fn services(session: Shared<'_>) -> Result<Services, String> {
    session.services().await
}

#[tauri::command]
async fn services_set(session: Shared<'_>, on: bool) -> Result<Services, String> {
    session.services_set(on).await
}

const KERNEL_HOSTNAME: &str = "/proc/sys/kernel/hostname";

#[tauri::command]
fn name_hint() -> String {
    hint_from([
        std::env::var("HOSTNAME").ok(),
        std::fs::read_to_string(KERNEL_HOSTNAME).ok(),
        std::env::var("COMPUTERNAME").ok(),
    ])
}

#[tauri::command]
fn plant_start(
    session: Shared<'_>,
    planting: State<'_, Planting>,
    passphrase: String,
    repeat: String,
) -> Result<(), Refusal> {
    let (passphrase, repeat) = (Zeroizing::new(passphrase), Zeroizing::new(repeat));
    planting.start(session.store(), passphrase, repeat)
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
async fn plant_finish(
    session: Shared<'_>,
    planting: State<'_, Planting>,
) -> Result<IdentityState, Refusal> {
    let draft = planting.take_checked()?;
    let (store, locations) = (session.store().clone(), session.locations().clone());
    let planted =
        tauri::async_runtime::spawn_blocking(move || finish(&store, &locations, draft, now()))
            .await
            .unwrap_or_else(|error| {
                Err(Refusal::Core {
                    message: error.to_string(),
                })
            })?;
    session.start().await;
    Ok(planted)
}

#[tauri::command]
fn plant_cancel(planting: State<'_, Planting>) {
    planting.cancel();
}

#[tauri::command]
async fn device_finish(
    session: Shared<'_>,
    passphrase: String,
    name: String,
) -> Result<IdentityState, String> {
    session
        .device_finish(Zeroizing::new(passphrase), name)
        .await
}

#[tauri::command]
async fn invite_start(
    session: Shared<'_>,
    passphrase: String,
    role: String,
) -> Result<InviteShown, String> {
    session
        .invite_start(Zeroizing::new(passphrase), &role)
        .await
}

#[tauri::command]
fn invite_answer(session: Shared<'_>, approve: bool, name: String) -> Result<(), String> {
    session.invite_answer(approve, name)
}

#[tauri::command]
async fn invite_cancel(session: Shared<'_>) -> Result<(), ()> {
    session.invite_cancel().await;
    Ok(())
}

#[tauri::command]
async fn join(session: Shared<'_>, name: String, invite: String) -> Result<IdentityState, String> {
    session.join(name, Zeroizing::new(invite)).await
}

#[tauri::command]
fn join_cancel(session: Shared<'_>) {
    session.join_cancel();
}

#[tauri::command]
async fn devices_probe(session: Shared<'_>) -> Result<Probed, String> {
    session.devices_probe().await
}

#[tauri::command]
async fn device_remove(
    session: Shared<'_>,
    device: String,
    name: String,
    passphrase: String,
) -> Result<IdentityState, String> {
    session
        .device_remove(device, name, Zeroizing::new(passphrase))
        .await
}

#[tauri::command]
async fn device_reset(session: Shared<'_>) -> Result<IdentityState, String> {
    session.device_reset().await
}

#[tauri::command]
fn friends(session: Shared<'_>) -> Result<Vec<FriendRow>, String> {
    session.friends()
}

#[tauri::command]
async fn friend_invite_start(session: Shared<'_>) -> Result<FriendInvite, String> {
    session.friend_invite_start().await
}

#[tauri::command]
async fn friend_invite_paste(session: Shared<'_>, invite: String) -> Result<FriendCode, String> {
    session.friend_invite_paste(Zeroizing::new(invite)).await
}

#[tauri::command]
async fn friend_answer(
    session: Shared<'_>,
    matches: bool,
    name: String,
) -> Result<Answered, String> {
    session.friend_answer(matches, name).await
}

#[tauri::command]
async fn friend_cancel(session: Shared<'_>) -> Result<(), ()> {
    session.friend_cancel().await;
    Ok(())
}

#[tauri::command]
async fn friend_ping(session: Shared<'_>, person: String) -> Result<Pinged, String> {
    session.friend_ping(person).await
}

#[tauri::command]
async fn friend_remove(session: Shared<'_>, person: String) -> Result<(), String> {
    session.friend_remove(person).await
}

#[tauri::command]
fn call_start(session: Shared<'_>, person: String) -> Result<(), String> {
    session.call_start(person)
}

#[tauri::command]
fn call_answer(session: Shared<'_>, accept: bool) {
    session.call_answer(accept);
}

#[tauri::command]
fn call_hang_up(session: Shared<'_>) {
    session.call_hang_up();
}

#[tauri::command]
fn call_dismiss(session: Shared<'_>) {
    session.call_dismiss();
}

#[tauri::command]
fn call_view(session: Shared<'_>) -> CallView {
    session.call_view()
}

#[tauri::command]
fn call_setup() -> CallSetup {
    setup_of_calls()
}

#[tauri::command]
fn call_frames(session: Shared<'_>, channel: Channel<InvokeResponseBody>) {
    session.call_frames(Arc::new(move |seq, frame| {
        let mut bytes = Vec::with_capacity(4 + frame.len());
        bytes.extend_from_slice(&seq.to_be_bytes());
        bytes.extend_from_slice(&frame);
        let _ = channel.send(InvokeResponseBody::Raw(bytes));
    }));
}

#[tauri::command]
fn call_send(session: Shared<'_>, request: Request<'_>) -> Result<(), String> {
    match request.body() {
        InvokeBody::Raw(frame) => session.call_send(frame),
        InvokeBody::Json(_) => session.call_send(&[]),
    }
}

fn main() -> tauri::Result<()> {
    let locations = Locations::from_env();
    let store = RootStore::new(&locations.root_dir);
    let session = Session::new(locations, store, Discovery::Public { relay: None });
    tauri::Builder::default()
        .manage(Planting::default())
        .manage(session)
        .on_permission_request(|_, kind| match kind {
            PermissionKind::Microphone => PermissionResponse::Allow,
            _ => PermissionResponse::Default,
        })
        .setup(|app| {
            let session = Arc::clone(app.state::<Arc<Session>>().inner());
            tauri::async_runtime::spawn(async move { session.start().await });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            identity,
            events,
            services,
            services_set,
            name_hint,
            plant_start,
            plant_name,
            plant_phrase,
            plant_check,
            plant_finish,
            plant_cancel,
            device_finish,
            invite_start,
            invite_answer,
            invite_cancel,
            join,
            join_cancel,
            devices_probe,
            device_remove,
            device_reset,
            friends,
            friend_invite_start,
            friend_invite_paste,
            friend_answer,
            friend_cancel,
            friend_ping,
            friend_remove,
            call_start,
            call_answer,
            call_hang_up,
            call_dismiss,
            call_view,
            call_setup,
            call_frames,
            call_send
        ])
        .run(tauri::generate_context!())
}
