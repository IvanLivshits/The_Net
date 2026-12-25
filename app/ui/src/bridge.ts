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
  | { kind: "call"; call: CallView };

export type CallView =
  | { kind: "none" }
  | { kind: "calling"; person: string }
  | { kind: "incoming"; person: string }
  | { kind: "talking"; person: string; route: "direct" | "relay" | "other" | null; ms: number | null }
  | { kind: "ended"; person: string; text: string };

export type CallSetup = { frame_ms: number | null; buffer_frames: number | null };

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

export type Services = { choice: "on" | "off" | "unset"; line: string; notice: Notice };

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
export const callView = () => tell<CallView>("call_view");
export const callSetup = () => tell<CallSetup>("call_setup");

export function callFrames(onFrame: (seq: number, data: Uint8Array) => void): void {
  const channel = new Channel<ArrayBuffer>();
  channel.onmessage = (buffer) => {
    if (buffer.byteLength > 4) {
      onFrame(new DataView(buffer).getUint32(0), new Uint8Array(buffer, 4));
    }
  };
  void invoke("call_frames", { channel });
}

export function callSend(frame: Uint8Array): void {
  invoke("call_send", frame).catch(() => undefined);
}
