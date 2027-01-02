#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bridge;
mod call_window;
mod plant;
mod qr;
mod session;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use net_core::{Discovery, Locations, RootStore, SharedRelay};
use tauri::{AppHandle, Manager, Runtime, State, ipc::Channel};
use zeroize::Zeroizing;

use crate::{
    bridge::{IdentityState, Services},
    plant::{Check, Planting, Refusal, finish, name_hint as hint_from},
    session::{
        Answered, AppEvent, AssistantView, CallTold, FriendCode, FriendInvite, FriendRow,
        InviteShown, JoinPlace, Pinged, Probed, Session, SoundView, TalkView, TrialView, now,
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
    Box::pin(session.services_set(on)).await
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
    let shared = session.shared_relay().cloned();
    let planted = tauri::async_runtime::spawn_blocking(move || {
        finish(&store, &locations, draft, shared.as_ref(), now())
    })
    .await
    .unwrap_or_else(|error| {
        Err(Refusal::Core {
            message: error.to_string(),
        })
    })?;
    Box::pin(session.start()).await;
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
    Box::pin(session.device_finish(Zeroizing::new(passphrase), name)).await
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
    Box::pin(session.join(name, Zeroizing::new(invite))).await
}

#[tauri::command]
fn join_place(session: Shared<'_>, invite: String) -> Result<JoinPlace, String> {
    session.join_place(&Zeroizing::new(invite))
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
fn call_mute(session: Shared<'_>, muted: bool) {
    session.call_mute(muted);
}

#[tauri::command]
fn call_watch(session: Shared<'_>, channel: Channel<CallTold>) {
    session.call_watch(Arc::new(move |call| {
        let _ = channel.send(call);
    }));
}

#[tauri::command]
fn main_show<R: Runtime>(app: AppHandle<R>) {
    call_window::main_forward(&app);
}

#[tauri::command]
async fn sound_view(session: Shared<'_>) -> Result<SoundView, String> {
    session.sound_view().await
}

#[tauri::command]
async fn sound_choose(
    session: Shared<'_>,
    microphone: bool,
    id: Option<String>,
) -> Result<SoundView, String> {
    session.sound_choose(microphone, id).await
}

#[tauri::command]
async fn numbers_set(session: Shared<'_>, on: bool) -> Result<SoundView, String> {
    session.numbers_set(on).await
}

#[tauri::command]
async fn noise_set(session: Shared<'_>, on: bool) -> Result<SoundView, String> {
    session.noise_set(on).await
}

#[tauri::command]
fn numbers_text(session: Shared<'_>) -> Result<String, String> {
    session.numbers_text()
}

#[tauri::command]
async fn sounds_set(session: Shared<'_>, sound: String, on: bool) -> Result<SoundView, String> {
    session.sounds_set(sound, on).await
}

#[tauri::command]
async fn sounds_listen(session: Shared<'_>, sound: String) -> Result<Option<&'static str>, String> {
    session.sounds_listen(sound).await
}

#[tauri::command]
async fn sound_test(session: Shared<'_>) -> Result<Option<&'static str>, String> {
    session.sound_test().await
}

#[tauri::command]
async fn sound_open(session: Shared<'_>) -> Result<(), String> {
    session.sound_open();
    Ok(())
}

#[tauri::command]
async fn sound_close(session: Shared<'_>) -> Result<(), String> {
    session.sound_close().await;
    Ok(())
}

#[tauri::command]
fn assistant_view(session: Shared<'_>) -> TalkView {
    session.assistant_view()
}

#[tauri::command]
async fn assistant_say(session: Shared<'_>, words: String) -> Result<TalkView, String> {
    Ok(Box::pin(session.assistant_say(words)).await)
}

#[tauri::command]
async fn model_view(session: Shared<'_>) -> Result<AssistantView, String> {
    session.model_view().await
}

#[tauri::command]
async fn model_allow(session: Shared<'_>) -> Result<AssistantView, String> {
    session.model_allow().await
}

#[tauri::command]
async fn model_download(session: Shared<'_>, id: String) -> Result<AssistantView, String> {
    session.model_download(id).await
}

#[tauri::command]
async fn model_pause(session: Shared<'_>) -> Result<AssistantView, String> {
    session.model_pause().await
}

#[tauri::command]
async fn model_cancel(session: Shared<'_>, id: String) -> Result<AssistantView, String> {
    session.model_cancel(id).await
}

#[tauri::command]
async fn model_delete(session: Shared<'_>, id: String) -> Result<AssistantView, String> {
    session.model_delete(id).await
}

#[tauri::command]
async fn model_ask(session: Shared<'_>, id: String, request: String) -> Result<TrialView, String> {
    session.model_ask(id, request).await
}

#[tauri::command]
async fn model_close(session: Shared<'_>) -> Result<(), String> {
    session.model_close().await;
    Ok(())
}

fn shared_relay() -> Option<SharedRelay> {
    let key = option_env!("NET_SHARED_RELAY_KEY")?;
    let address = option_env!("NET_SHARED_RELAY_ADDRESS")?;
    let record = option_env!("NET_SHARED_RELAY_RECORD")?;
    match SharedRelay::from_build(key, address, record) {
        Ok(relay) => Some(relay),
        Err(error) => {
            eprintln!("{error}");
            None
        }
    }
}

fn handler<R: tauri::Runtime>() -> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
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
        join_place,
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
        call_mute,
        call_watch,
        main_show,
        sound_view,
        sound_choose,
        numbers_set,
        noise_set,
        numbers_text,
        sounds_set,
        sounds_listen,
        sound_test,
        sound_open,
        sound_close,
        assistant_view,
        assistant_say,
        model_view,
        model_allow,
        model_download,
        model_pause,
        model_cancel,
        model_delete,
        model_ask,
        model_close
    ]
}

fn main() -> tauri::Result<()> {
    let locations = Locations::from_env();
    let store = RootStore::new(&locations.root_dir);
    let discovery = Discovery::Public { relay: None };
    let session = Session::with_shared_relay(locations, store, discovery, shared_relay());
    tauri::Builder::default()
        .manage(Planting::default())
        .manage(session)
        .setup(|app| {
            let session = Arc::clone(app.state::<Arc<Session>>().inner());
            call_window::open(app.handle(), &session)?;
            tauri::async_runtime::spawn(async move { session.start().await });
            Ok(())
        })
        .invoke_handler(handler())
        .run(tauri::generate_context!())
}
