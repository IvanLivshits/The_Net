import { Channel, invoke } from "@tauri-apps/api/core";

export type Severity = "critical" | "warning" | "info";

export type Warning = { severity: Severity; kind: string; text: string };

export type Protection = {
  mode: "stored" | "phrase" | "quorum";
  restores: "phrase" | "quorum" | "stored" | "other";
  threshold: number | null;
  rotations_left: number;
  checked_days: number | null;
  warnings: Warning[];
};

export type Device = { node: string; name: string; role: string; own: boolean };

export type NodeState =
  | "stopped"
  | "starting"
  | "online"
  | "local"
  | "offline"
  | "norelay"
  | "ownrelay"
  | "ownrelaydown"
  | "paused"
  | "failed"
  | "removed";

export type Reach = {
  node: string;
  online: boolean;
  route: "direct" | "relay" | "other" | null;
  ms: number | null;
  text: string;
};

export type Probed = { at: number; devices: Reach[] };

export type AppEvent =
  | { kind: "node"; state: NodeState; message: string | null }
  | { kind: "pair_request"; device: string; name: string; code: string }
  | { kind: "paired"; name: string }
  | { kind: "pair_ended"; text: string }
  | { kind: "join_code"; code: string }
  | { kind: "devices" }
  | { kind: "friend_request"; code: string }
  | { kind: "friend_ended"; text: string }
  | { kind: "friends" }
  | { kind: "call"; call: CallView }
  | ({ kind: "sound_level" } & SoundLevel)
  | ModelEvent;

export type ModelEvent =
  | { kind: "model" }
  | { kind: "model_progress"; id: string; line: string; percent: number }
  | { kind: "model_piece"; text: string };

export type ModelConsent = {
  source: string;
  hosts: string[];
  sees: string[];
  cannot_see: string[];
  after: string;
  asked_once: string;
};

export type ModelRowState =
  | { kind: "absent" }
  | { kind: "part"; line: string; percent: number }
  | { kind: "downloading"; line: string; percent: number }
  | { kind: "checking"; line: string }
  | { kind: "there" };

export type ModelRow = {
  id: string;
  name: string;
  size: string;
  good_for: string;
  licence: string;
  fit: string | null;
  recommended: boolean;
  state: ModelRowState;
  path: string;
};

export type TalkTurn = { said: string; answer: string };

export type TalkView = { label: string; example: string; turns: TalkTurn[] };

export type AssistantView = {
  machine: string;
  consent: ModelConsent | null;
  models: ModelRow[];
  note: string | null;
  request: string;
  running: string | null;
};

export type TrialView = { answer: string; numbers: { label: string; value: string }[] };

export type SoundLevel = {
  level: number;
  failed: string | null;
  fallback: string | null;
  noise: string | null;
  in_call: boolean;
};

export type Listed = { id: string; name: string; there: boolean };

export type SoundView = {
  microphones: Listed[];
  speakers: Listed[];
  microphone: string | null;
  speaker: string | null;
  not_there: string;
  numbers: boolean;
  numbers_label: string;
  copy_label: string;
  copied: string;
  sounds: SoundSwitch[];
  noise: boolean;
  noise_label: string;
  noise_cost: string;
};

export type AppSound = "ring" | "waiting" | "ended";
export type SoundSwitch = { id: AppSound; on: boolean };

export type NumbersView = {
  label: string;
  now: string;
  minute: string;
  graph: (number | null)[];
  graph_text: string;
  values: { label: string; value: string }[];
};

export type CallTold =
  | { kind: "call"; call: CallView }
  | { kind: "numbers"; numbers: NumbersView | null };

export type CallView =
  | { kind: "none" }
  | { kind: "calling"; person: string }
  | { kind: "incoming"; person: string; name: string | null }
  | {
      kind: "talking";
      person: string;
      name: string | null;
      since: number;
      muted: boolean;
      line: string;
      trouble: string | null;
      delay: string | null;
      microphone: string | null;
      devices: string | null;
    }
  | { kind: "ended"; person: string; text: string };


export type Pinged = { answered: boolean; ms: number | null; text: string; at: number };

export type FriendRow = {
  person: string;
  name: string;
  devices: number;
  last: Pinged | null;
  note: string | null;
};

export type FriendInvite = { text: string; minutes: number; note: string | null };

export type FriendCode = { code: string };

export type FriendAnswered =
  | { kind: "added"; friend: FriendRow }
  | { kind: "declined" }
  | { kind: "ended"; text: string };

export type Notice = { operator: string; sees: string[]; cannot_see: string[]; without: string };

export type Services = {
  choice: "on" | "off" | "unset";
  line: string;
  notice: Notice;
  shared: string | null;
  uses_shared: boolean;
};

export type Qr = { size: number; path: string };

export type InviteShown = { text: string; qr: Qr; minutes: number; note: string | null };

export type Told<T> = { ok: true; value: T } | { ok: false; text: string };

export type IdentityState =
  | { state: "none" }
  | {
      state: "present";
      person: string;
      node: string | null;
      name: string | null;
      role: string | null;
      root: boolean;
      proved: boolean;
      devices: Device[];
      protection: Protection | null;
      after_removal: string | null;
    }
  | { state: "unreadable"; message: string };

export type Refusal =
  | { kind: "mismatch" | "exists" | "no_draft" | "no_name" | "not_checked" }
  | { kind: "core"; message: string };

export type Check =
  | { kind: "matches" }
  | { kind: "differs"; position: number }
  | { kind: "refused"; message: string };

export type Answer<T> = { ok: true; value: T } | { ok: false; refusal: Refusal };

export function refusalOf(error: unknown): Refusal {
  if (typeof error === "object" && error !== null && "kind" in error) {
    return error as Refusal;
  }
  return { kind: "core", message: String(error) };
}

async function ask<T>(command: string, args?: Record<string, unknown>): Promise<Answer<T>> {
  try {
    return { ok: true, value: await invoke<T>(command, args) };
  } catch (error) {
    return { ok: false, refusal: refusalOf(error) };
  }
}

export async function loadIdentity(): Promise<IdentityState> {
  try {
    return await invoke<IdentityState>("identity");
  } catch (error) {
    return { state: "unreadable", message: String(error) };
  }
}

export const plantStart = (passphrase: string, repeat: string) =>
  ask<null>("plant_start", { passphrase, repeat });
export const nameHint = () => ask<string>("name_hint");
export const plantName = (name: string) => ask<null>("plant_name", { name });
export const plantPhrase = () => ask<string[]>("plant_phrase");
export const plantCheck = (typed: string) => ask<Check>("plant_check", { typed });
export const plantFinish = () => ask<IdentityState>("plant_finish");
export const plantCancel = () => ask<null>("plant_cancel");

async function tell<T>(command: string, args?: Record<string, unknown>): Promise<Told<T>> {
  try {
    return { ok: true, value: await invoke<T>(command, args) };
  } catch (error) {
    return { ok: false, text: String(error) };
  }
}

export function listen(onEvent: (event: AppEvent) => void): void {
  const channel = new Channel<AppEvent>();
  channel.onmessage = onEvent;
  void invoke("events", { channel });
}

export const loadServices = () => tell<Services>("services");
export const setServices = (on: boolean) => tell<Services>("services_set", { on });
export const deviceFinish = (passphrase: string, name: string) =>
  tell<IdentityState>("device_finish", { passphrase, name });
export const inviteStart = (passphrase: string, role: string) =>
  tell<InviteShown>("invite_start", { passphrase, role });
export const inviteAnswer = (approve: boolean, name: string) =>
  tell<null>("invite_answer", { approve, name });
export const inviteCancel = () => tell<null>("invite_cancel");
export const join = (name: string, invite: string) => tell<IdentityState>("join", { name, invite });
export type JoinPlace = { shared: string | null };

export const joinPlace = (invite: string) => tell<JoinPlace>("join_place", { invite });
export const joinCancel = () => tell<null>("join_cancel");
export const devicesProbe = () => tell<Probed>("devices_probe");
export const deviceRemove = (device: string, name: string, passphrase: string) =>
  tell<IdentityState>("device_remove", { device, name, passphrase });
export const deviceReset = () => tell<IdentityState>("device_reset");
export const friendsList = () => tell<FriendRow[]>("friends");
export const friendInviteStart = () => tell<FriendInvite>("friend_invite_start");
export const friendInvitePaste = (invite: string) =>
  tell<FriendCode>("friend_invite_paste", { invite });
export const friendAnswer = (matches: boolean, name: string) =>
  tell<FriendAnswered>("friend_answer", { matches, name });
export const friendCancel = () => tell<null>("friend_cancel");
export const friendPing = (person: string) => tell<Pinged>("friend_ping", { person });
export const friendRemove = (person: string) => tell<null>("friend_remove", { person });
export const callStart = (person: string) => tell<null>("call_start", { person });
export const callAnswer = (accept: boolean) => tell<null>("call_answer", { accept });
export const callHangUp = () => tell<null>("call_hang_up");
export const callDismiss = () => tell<null>("call_dismiss");
export const callMute = (muted: boolean) => tell<null>("call_mute", { muted });
export const mainShow = () => tell<null>("main_show");

export function callWatch(
  onCall: (call: CallView) => void,
  onNumbers: (numbers: NumbersView | null) => void,
): void {
  const channel = new Channel<CallTold>();
  channel.onmessage = (told) => {
    if (told.kind === "call") {
      onCall(told.call);
    } else {
      onNumbers(told.numbers);
    }
  };
  void invoke("call_watch", { channel });
}

export const soundView = () => tell<SoundView>("sound_view");
export const soundChoose = (microphone: boolean, id: string | null) =>
  tell<SoundView>("sound_choose", { microphone, id });
export const numbersSet = (on: boolean) => tell<SoundView>("numbers_set", { on });
export const noiseSet = (on: boolean) => tell<SoundView>("noise_set", { on });
export const numbersText = () => tell<string>("numbers_text");
export const soundsSet = (sound: AppSound, on: boolean) =>
  tell<SoundView>("sounds_set", { sound, on });
export const soundsListen = (sound: AppSound) => tell<string | null>("sounds_listen", { sound });
export const soundTest = () => tell<string | null>("sound_test");
export const soundOpen = () => tell<null>("sound_open");
export const soundClose = () => tell<null>("sound_close");
export const assistantView = () => tell<TalkView>("assistant_view");
export const assistantSay = (words: string) => tell<TalkView>("assistant_say", { words });
export const modelView = () => tell<AssistantView>("model_view");
export const modelAllow = () => tell<AssistantView>("model_allow");
export const modelDownload = (id: string) => tell<AssistantView>("model_download", { id });
export const modelPause = () => tell<AssistantView>("model_pause");
export const modelCancel = (id: string) => tell<AssistantView>("model_cancel", { id });
export const modelDelete = (id: string) => tell<AssistantView>("model_delete", { id });
export const modelAsk = (id: string, request: string) =>
  tell<TrialView>("model_ask", { id, request });
export const modelClose = () => tell<null>("model_close");
