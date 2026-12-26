import type {
  AppEvent,
  Check,
  Device,
  FriendInvite,
  FriendRow,
  IdentityState,
  InviteShown,
  NodeState,
  Probed,
  Reach,
  Refusal,
  Services,
} from "./bridge";
import { differsText, refusalText } from "./wording";

export type Flow =
  | { step: "closed" }
  | { step: "relays" }
  | { step: "notice"; text: string }
  | { step: "passphrase"; refusal?: string }
  | { step: "name"; hint: string; refusal?: string }
  | { step: "phrase"; notice?: string }
  | { step: "repeat" }
  | { step: "planting" }
  | { step: "failed"; message: string };

export type Event =
  | { type: "open"; notice: string | null }
  | { type: "cancel" }
  | { type: "relays_answered" }
  | { type: "continued" }
  | { type: "passphrase_accepted"; hint: string }
  | { type: "name_accepted" }
  | { type: "wrote_down" }
  | { type: "show_again" }
  | { type: "checked"; check: Check }
  | { type: "planted" }
  | { type: "refused"; refusal: Refusal };

export const CLOSED: Flow = { step: "closed" };

export function next(flow: Flow, event: Event): Flow {
  if (event.type === "cancel" || event.type === "planted") {
    return CLOSED;
  }
  if (event.type === "open") {
    if (flow.step !== "closed") {
      return flow;
    }
    return event.notice === null ? { step: "relays" } : { step: "notice", text: event.notice };
  }
  if (event.type === "refused") {
    const text = refusalText(event.refusal);
    switch (flow.step) {
      case "passphrase":
        return { step: "passphrase", refusal: text };
      case "name":
        return { step: "name", hint: flow.hint, refusal: text };
      case "closed":
        return flow;
      default:
        return { step: "failed", message: text };
    }
  }
  switch (flow.step) {
    case "relays":
      return event.type === "relays_answered" ? { step: "passphrase" } : flow;
    case "notice":
      return event.type === "continued" ? { step: "passphrase" } : flow;
    case "passphrase":
      return event.type === "passphrase_accepted" ? { step: "name", hint: event.hint } : flow;
    case "name":
      return event.type === "name_accepted" ? { step: "phrase" } : flow;
    case "phrase":
      return event.type === "wrote_down" ? { step: "repeat" } : flow;
    case "repeat":
      if (event.type === "show_again") {
        return { step: "phrase" };
      }
      if (event.type !== "checked") {
        return flow;
      }
      switch (event.check.kind) {
        case "matches":
          return { step: "planting" };
        case "differs":
          return { step: "phrase", notice: differsText(event.check.position) };
        default:
          return { step: "phrase", notice: event.check.message };
      }
    default:
      return flow;
  }
}

export const PLANT_STEPS = ["relays", "passphrase", "name", "phrase", "repeat"] as const;

export function plantStep(flow: Flow): number | null {
  const at = (PLANT_STEPS as readonly string[]).indexOf(flow.step === "notice" ? "relays" : flow.step);
  return at < 0 ? null : at + 1;
}

export type Pairing =
  | { step: "closed" }
  | { step: "ask"; refusal?: string }
  | { step: "shown"; invite: InviteShown }
  | { step: "request"; name: string; code: string; device: string; refusal?: string }
  | { step: "issuing" }
  | { step: "paired"; name: string }
  | { step: "ended"; text: string };

export type PairingEvent =
  | { type: "open" }
  | { type: "cancel" }
  | { type: "refused"; text: string }
  | { type: "shown"; invite: InviteShown }
  | { type: "answered" }
  | { type: "stream"; event: AppEvent };

export const NO_PAIRING: Pairing = { step: "closed" };

export function pairingNext(pairing: Pairing, event: PairingEvent): Pairing {
  if (event.type === "cancel") {
    return NO_PAIRING;
  }
  if (event.type === "open") {
    return pairing.step === "closed" ? { step: "ask" } : pairing;
  }
  if (pairing.step === "closed" || pairing.step === "paired" || pairing.step === "ended") {
    return pairing;
  }
  if (event.type === "stream") {
    const told = event.event;
    if (pairing.step === "ask") {
      return pairing;
    }
    switch (told.kind) {
      case "pair_request":
        return pairing.step === "shown"
          ? { step: "request", name: told.name, code: told.code, device: told.device }
          : pairing;
      case "paired":
        return { step: "paired", name: told.name };
      case "pair_ended":
        return { step: "ended", text: told.text };
      default:
        return pairing;
    }
  }
  switch (pairing.step) {
    case "ask":
      if (event.type === "shown") {
        return { step: "shown", invite: event.invite };
      }
      return event.type === "refused" ? { step: "ask", refusal: event.text } : pairing;
    case "request":
      if (event.type === "answered") {
        return { step: "issuing" };
      }
      return event.type === "refused" ? { ...pairing, refusal: event.text } : pairing;
    default:
      return pairing;
  }
}

export type Joining =
  | { step: "closed" }
  | { step: "invite"; hint: string; refusal?: string }
  | { step: "relays"; hint: string }
  | { step: "notice"; hint: string; text: string }
  | { step: "blocked"; hint: string }
  | { step: "name"; hint: string }
  | { step: "waiting"; name: string; code?: string }
  | { step: "failed"; name: string; text: string };

export type JoiningEvent =
  | { type: "open"; hint: string }
  | { type: "cancel" }
  | { type: "placed"; notice: string | null }
  | { type: "refused"; text: string }
  | { type: "relays_answered"; on: boolean }
  | { type: "continued" }
  | { type: "named"; name: string }
  | { type: "failed"; text: string }
  | { type: "again" }
  | { type: "stream"; event: AppEvent };

export type Dot = { key: string; own: boolean; answered: boolean };

export type Checking = { busy: boolean; probed: Probed | null };

export const NOT_CHECKED: Checking = { busy: false, probed: null };

export function reachOf(checking: Checking, node: string): Reach | undefined {
  return checking.probed?.devices.find((reach) => reach.node === node);
}

export function dotsOf(devices: Device[], checking: Checking): Dot[] {
  return devices.map((device) => ({
    key: device.node,
    own: device.own,
    answered: device.own || reachOf(checking, device.node)?.online === true,
  }));
}

export function probeKey(identity: IdentityState | null, node: NodeState): string | null {
  if (identity?.state !== "present" || !identity.root || !identity.proved) {
    return null;
  }
  if (node !== "online" && node !== "local" && node !== "ownrelay") {
    return null;
  }
  const others = identity.devices.filter((device) => !device.own);
  return others.length === 0 ? null : others.map((device) => device.node).join(" ");
}

export function keepsChecks(node: NodeState): boolean {
  return node !== "norelay";
}

export function onOwnRelays(node: NodeState): boolean {
  return node === "ownrelay" || node === "ownrelaydown";
}

export function askOnce(
  identity: IdentityState | null,
  services: Services | null,
  node: NodeState,
): boolean {
  if (onOwnRelays(node) || node === "paused" || services?.uses_shared === true) {
    return false;
  }
  return identity?.state === "present" && identity.proved && services?.choice === "unset";
}

export function withLeaving(shown: Dot[], next: Dot[]): { dots: Dot[]; leaving: string[] } {
  const kept = new Set(next.map((dot) => dot.key));
  const leaving = shown.filter((dot) => !kept.has(dot.key)).map((dot) => dot.key);
  if (leaving.length === 0) {
    return { dots: next, leaving };
  }
  const fresh = new Map(next.map((dot) => [dot.key, dot]));
  return { dots: shown.map((dot) => fresh.get(dot.key) ?? dot), leaving };
}

export const NO_JOINING: Joining = { step: "closed" };
export const JOIN_STEPS = 4;

export function joinStep(joining: Joining): number | null {
  switch (joining.step) {
    case "invite":
      return 1;
    case "relays":
    case "notice":
      return 2;
    case "name":
      return 3;
    case "waiting":
      return 4;
    default:
      return null;
  }
}

export function joiningNext(joining: Joining, event: JoiningEvent): Joining {
  if (event.type === "cancel") {
    return NO_JOINING;
  }
  if (event.type === "open") {
    return joining.step === "closed" ? { step: "invite", hint: event.hint } : joining;
  }
  switch (joining.step) {
    case "invite":
      if (event.type === "refused") {
        return { step: "invite", hint: joining.hint, refusal: event.text };
      }
      if (event.type !== "placed") {
        return joining;
      }
      return event.notice === null
        ? { step: "relays", hint: joining.hint }
        : { step: "notice", hint: joining.hint, text: event.notice };
    case "notice":
      return event.type === "continued" ? { step: "name", hint: joining.hint } : joining;
    case "relays":
    case "blocked":
      if (event.type !== "relays_answered") {
        return joining;
      }
      return { step: event.on ? "name" : "blocked", hint: joining.hint };
    case "name":
      return event.type === "named" ? { step: "waiting", name: event.name } : joining;
    case "waiting":
      if (event.type === "stream" && event.event.kind === "join_code") {
        return { ...joining, code: event.event.code };
      }
      return event.type === "failed"
        ? { step: "failed", name: joining.name, text: event.text }
        : joining;
    case "failed":
      return event.type === "again" ? { step: "invite", hint: joining.name } : joining;
    default:
      return joining;
  }
}

export type Befriending =
  | { step: "closed" }
  | { step: "list"; refusal?: string }
  | { step: "invite"; invite: FriendInvite }
  | { step: "paste"; refusal?: string }
  | { step: "digits"; code: string; refusal?: string }
  | { step: "remove"; friend: FriendRow; refusal?: string }
  | { step: "ended"; text: string };

export type BefriendingEvent =
  | { type: "open" }
  | { type: "close" }
  | { type: "list" }
  | { type: "invited"; invite: FriendInvite }
  | { type: "paste" }
  | { type: "digits"; code: string }
  | { type: "remove"; friend: FriendRow }
  | { type: "refused"; text: string }
  | { type: "ended"; text: string }
  | { type: "stream"; event: AppEvent };

export const NO_FRIENDS: Befriending = { step: "closed" };

export function befriendingNext(befriending: Befriending, event: BefriendingEvent): Befriending {
  switch (event.type) {
    case "close":
      return NO_FRIENDS;
    case "open":
      return befriending.step === "closed" ? { step: "list" } : befriending;
    case "list":
      return befriending.step === "closed" ? befriending : { step: "list" };
    case "ended":
      return befriending.step === "closed" ? befriending : { step: "ended", text: event.text };
    case "stream": {
      const told = event.event;
      if (befriending.step !== "invite") {
        return befriending;
      }
      if (told.kind === "friend_request") {
        return { step: "digits", code: told.code };
      }
      return told.kind === "friend_ended" ? { step: "ended", text: told.text } : befriending;
    }
    case "refused":
      return befriending.step === "list" ||
        befriending.step === "paste" ||
        befriending.step === "digits" ||
        befriending.step === "remove"
        ? { ...befriending, refusal: event.text }
        : befriending;
    case "invited":
      return befriending.step === "list" ? { step: "invite", invite: event.invite } : befriending;
    case "paste":
      return befriending.step === "list" ? { step: "paste" } : befriending;
    case "digits":
      return befriending.step === "paste" ? { step: "digits", code: event.code } : befriending;
    case "remove":
      return befriending.step === "list" ? { step: "remove", friend: event.friend } : befriending;
  }
}
