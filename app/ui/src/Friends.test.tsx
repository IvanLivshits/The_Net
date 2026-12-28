// @vitest-environment jsdom
import { act } from "react";
import { type Root, createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type {
  AppEvent,
  CallView,
  FriendAnswered,
  FriendRow,
  IdentityState,
  Pinged,
  Services,
  Told,
} from "./bridge";

type Fake = {
  identity: IdentityState;
  friends: FriendRow[];
  onEvent: (event: AppEvent) => void;
  calls: string[];
  invite: Told<{ text: string; minutes: number; note: string | null }>;
  paste: (invite: string) => Told<{ code: string }>;
  answer: (matches: boolean, name: string) => Promise<Told<FriendAnswered>>;
  ping: (person: string) => Told<Pinged>;
  copied: string[];
};

const fake = vi.hoisted(() => ({ state: {} as Fake }));

const PERSON = "tnp_abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst";
const NODE = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";
const BOB = "tnp_bobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbob";
const CAROL = "tnp_carolcarolcarolcarolcarolcarolcarolcarolcarolcarolca";
const INVITE = "tni_ahfj-hlax-aumh-a4ow";
const NOW = 1_800_000_000;
const SERVICES: Services = {
  choice: "on",
  line: "Online through public relays.",
  notice: { operator: "", sees: [], cannot_see: [], without: "" },
  shared: null,
  uses_shared: false,
};

vi.mock("./bridge", () => {
  const told = <T,>(value: T) => Promise.resolve({ ok: true as const, value });
  const call = (name: string) => fake.state.calls.push(name);
  return {
    refusalOf: (error: unknown) => ({ kind: "core", message: String(error) }),
    loadIdentity: () => Promise.resolve(fake.state.identity),
    loadServices: () => told(SERVICES),
    setServices: () => told(SERVICES),
    nameHint: () => told("desk"),
    devicesProbe: () => told({ at: NOW, devices: [] }),
    listen: (onEvent: (event: AppEvent) => void) => {
      fake.state.onEvent = onEvent;
    },
    friendsList: () => {
      call("friends");
      return told(fake.state.friends.map((friend) => ({ ...friend })));
    },
    friendInviteStart: () => {
      call("friend_invite_start");
      return Promise.resolve(fake.state.invite);
    },
    friendInvitePaste: (invite: string) => {
      call(`friend_invite_paste ${invite}`);
      return Promise.resolve(fake.state.paste(invite));
    },
    friendAnswer: (matches: boolean, name: string) => {
      call(`friend_answer ${matches} ${name}`);
      return fake.state.answer(matches, name);
    },
    friendCancel: () => {
      call("friend_cancel");
      return told(null);
    },
    friendPing: (person: string) => {
      call(`friend_ping ${person}`);
      const pinged = fake.state.ping(person);
      const row = fake.state.friends.find((friend) => friend.person === person);
      if (pinged.ok && row !== undefined) {
        row.last = pinged.value;
      }
      return Promise.resolve(pinged);
    },
    friendRemove: (person: string) => {
      call(`friend_remove ${person}`);
      fake.state.friends = fake.state.friends.filter((friend) => friend.person !== person);
      return told(null);
    },
    callStart: (person: string) => {
      call(`call_start ${person}`);
      return told(null);
    },
    callAnswer: (accept: boolean) => {
      call(`call_answer ${accept}`);
      return told(null);
    },
    callHangUp: () => {
      call("call_hang_up");
      return told(null);
    },
    callDismiss: () => {
      call("call_dismiss");
      return told(null);
    },
    callMute: (muted: boolean) => {
      call(`call_mute ${muted}`);
      return told(null);
    },
  };
});

const { App } = await import("./App");

function identity(role: string): IdentityState {
  return {
    state: "present",
    person: PERSON,
    node: NODE,
    name: "desk",
    role,
    root: true,
    proved: true,
    devices: [{ node: NODE, name: "desk", role, own: true }],
    protection: null,
    after_removal: null,
  };
}

function talk(changed: Partial<Extract<CallView, { kind: "talking" }>>): CallView {
  return {
    kind: "talking",
    person: BOB,
    name: "Bob",
    since: NOW,
    muted: false,
    line: "Good connection, direct",
    trouble: null,
    delay: null,
    microphone: null,
    devices: null,
    ...changed,
  };
}

function friend(person: string, name: string, last: Pinged | null = null): FriendRow {
  return { person, name, devices: 1, last, note: null };
}

function added(row: FriendRow): Promise<Told<FriendAnswered>> {
  fake.state.friends = [...fake.state.friends, row];
  return Promise.resolve({ ok: true, value: { kind: "added", friend: row } });
}

let host: HTMLElement;
let root: Root;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW * 1000);
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  fake.state = {
    identity: identity("full"),
    friends: [],
    onEvent: () => undefined,
    calls: [],
    invite: { ok: true, value: { text: INVITE, minutes: 10, note: null } },
    paste: () => ({ ok: true, value: { code: "042917" } }),
    answer: () => Promise.resolve({ ok: true, value: { kind: "declined" } }),
    ping: () => ({
      ok: true,
      value: { answered: true, ms: 42, text: "Answered in 42 ms", at: NOW },
    }),
    copied: [],
  };
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: {
      writeText: (text: string) => {
        fake.state.copied.push(text);
        return Promise.resolve();
      },
    },
  });
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  vi.useRealTimers();
});

async function open(): Promise<void> {
  await act(async () => root.render(<App />));
  await click("Friends");
}

function button(name: string): HTMLButtonElement {
  const found = [...host.querySelectorAll("button")].filter(
    (candidate) => candidate.textContent === name,
  );
  expect(found.map((candidate) => candidate.textContent)).toEqual([name]);
  return found[0] as HTMLButtonElement;
}

function buttons(): string[] {
  return [...host.querySelectorAll("button:not([role=tab])")].map(
    (found) => found.textContent ?? "",
  );
}

async function click(name: string, within?: Element): Promise<void> {
  const target =
    within === undefined
      ? button(name)
      : [...within.querySelectorAll("button")].find((found) => found.textContent === name);
  expect(target).toBeDefined();
  await act(async () => (target as HTMLButtonElement).click());
}

async function type(label: string, text: string): Promise<void> {
  const field = [...host.querySelectorAll("label")].find(
    (found) => found.querySelector("span")?.textContent === label,
  );
  const input = field?.querySelector("input, textarea");
  expect(input).not.toBeNull();
  const proto =
    input instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
  await act(async () => {
    Object.getOwnPropertyDescriptor(proto, "value")?.set?.call(input, text);
    input?.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

async function told(event: AppEvent): Promise<void> {
  await act(async () => fake.state.onEvent(event));
}

function title(): string {
  return host.querySelector(".step-title")?.textContent ?? "";
}

function rows(): string[][] {
  return [...host.querySelectorAll(".device-row")].map((row) => [
    row.querySelector(".device-name")?.textContent ?? "",
    row.querySelector(".reach")?.textContent ?? "",
  ]);
}

function row(name: string): Element {
  const found = [...host.querySelectorAll(".device-row")].find(
    (candidate) => candidate.querySelector(".device-name")?.textContent === name,
  );
  expect(found).toBeDefined();
  return found as Element;
}

function texts(selector: string): string[] {
  return [...host.querySelectorAll(selector)].map((found) => found.textContent ?? "");
}

function onTheList(): void {
  expect(title()).toBe("Friends");
  expect(buttons()).toContain("Add a friend");
  expect(buttons()).toContain("I have an invite");
}

describe("the screens of the friends, by clicks and typing", () => {
  it("show the empty list with one sentence in place of the rows", async () => {
    await open();

    onTheList();
    expect(rows()).toEqual([]);
    expect(texts(".quiet")).toEqual(["You have no friends yet."]);
    expect(texts(".step-why")).toEqual([
      "This list is the same on all your devices.",
      "A friend can ping your devices and call you. A friend gets nothing else.",
    ]);
    expect(buttons()).toEqual(["I have an invite", "Add a friend", "Close"]);

    await click("Close");
    expect(host.querySelector('[role="tab"][aria-selected="true"]')?.textContent).toBe("Devices");
    expect(title()).toBe("");
  });

  it("add a friend from the side that invites, up to the row in the list", async () => {
    fake.state.answer = (matches, name) => {
      expect([matches, name]).toEqual([true, "Bob"]);
      return added(friend(BOB, "Bob"));
    };
    await open();
    onTheList();

    await click("Add a friend");
    expect(title()).toBe("Give this invite to your friend");
    expect(texts(".invite-text")).toEqual([INVITE]);
    expect(texts(".step-why")).toEqual([
      'Send it in a message. Your friend opens The Net, chooses "I have an invite" and pastes it.',
      "The invite works one time, for 10 minutes. It makes nobody a friend by itself: you both check 6 digits in the next step.",
    ]);
    expect(texts(".quiet")).toEqual(["Waiting for your friend."]);
    expect(buttons()).toEqual(["Copy the invite", "Cancel"]);
    expect(host.querySelector("svg")).toBeNull();

    await click("Copy the invite");
    expect(fake.state.copied).toEqual([INVITE]);
    expect(buttons()).toEqual(["Copied", "Cancel"]);

    await told({ kind: "friend_request", code: "042917" });
    expect(title()).toBe("Do the 6 digits match?");
    expect(texts(".code")).toEqual(["042 917"]);
    expect(texts(".step-why")).toEqual([
      'Your friend sees 6 digits too. Call or message your friend and compare them. Choose "They match" only if they are the same.',
      "You both see this screen and you both confirm.",
    ]);
    expect(buttons()).toEqual(["They match", "They do not match"]);

    await type("Your name for this friend", "Bob");
    await click("They match");
    onTheList();
    expect(rows()).toEqual([["Bob", "Not pinged yet"]]);
    expect(texts(".refusal")).toEqual([]);
    expect(fake.state.calls).toContain("friend_answer true Bob");
  });

  it("add a friend from the side that pastes, up to the row in the list", async () => {
    fake.state.answer = () => added(friend(CAROL, "Carol"));
    await open();

    await click("I have an invite");
    expect(title()).toBe("Paste the invite of your friend");
    expect(texts(".step-why")).toEqual([
      "Nothing is added yet. In the next step you both check 6 digits.",
    ]);
    expect(buttons()).toEqual(["Continue", "Cancel"]);

    await type("Invite", INVITE);
    await click("Continue");
    expect(fake.state.calls).toContain(`friend_invite_paste ${INVITE}`);
    expect(title()).toBe("Do the 6 digits match?");
    expect(texts(".code")).toEqual(["042 917"]);

    await type("Your name for this friend", "Carol");
    await click("They match");
    onTheList();
    expect(rows()).toEqual([["Carol", "Not pinged yet"]]);
  });

  it("show the wait for the friend after 'They match', and the sentence of a name that is refused", async () => {
    let confirm: (answered: Told<FriendAnswered>) => void = () => undefined;
    const answers: Promise<Told<FriendAnswered>>[] = [
      Promise.resolve({
        ok: false,
        text: "The name of a friend is not valid: the name is empty.",
      }),
      new Promise((resolve) => {
        confirm = resolve;
      }),
    ];
    fake.state.answer = () => answers.shift() as Promise<Told<FriendAnswered>>;
    await open();
    await click("I have an invite");
    await type("Invite", INVITE);
    await click("Continue");

    await click("They match");
    expect(title()).toBe("Do the 6 digits match?");
    expect(texts(".refusal")).toEqual(["The name of a friend is not valid: the name is empty."]);

    await type("Your name for this friend", "Bob");
    await click("They match");
    expect(title()).toBe("Do the 6 digits match?");
    expect(texts(".quiet")).toEqual(["Waiting for your friend."]);
    expect(button("They match").disabled).toBe(true);

    fake.state.friends = [friend(BOB, "Bob")];
    await act(async () =>
      confirm({
        ok: true,
        value: { kind: "added", friend: friend(BOB, "Bob") },
      }),
    );
    onTheList();
    expect(rows()).toEqual([["Bob", "Not pinged yet"]]);
  });

  it("return to the list with no new row after 'They do not match'", async () => {
    fake.state.friends = [friend(BOB, "Bob")];
    await open();
    expect(rows()).toEqual([["Bob", "Not pinged yet"]]);

    await click("I have an invite");
    await type("Invite", INVITE);
    await click("Continue");
    expect(title()).toBe("Do the 6 digits match?");

    await click("They do not match");
    onTheList();
    expect(rows()).toEqual([["Bob", "Not pinged yet"]]);
    expect(texts(".refusal")).toEqual([]);
    expect(fake.state.calls).toContain("friend_answer false ");
  });

  it("say that nobody was added when the friend says that the digits do not match", async () => {
    fake.state.answer = () =>
      Promise.resolve({
        ok: true,
        value: {
          kind: "ended",
          text: "Your friend did not confirm the 6 digits. Nobody was added.",
        },
      });
    await open();
    await click("Add a friend");
    await told({ kind: "friend_request", code: "042917" });
    await type("Your name for this friend", "Bob");

    await click("They match");
    expect(title()).toBe("Nobody was added");
    expect(texts(".refusal")).toEqual([
      "Your friend did not confirm the 6 digits. Nobody was added.",
    ]);
    expect(buttons()).toEqual(["Close"]);

    await click("Close");
    onTheList();
    expect(rows()).toEqual([]);
  });

  it("show the sentence of an invite that ran out, and then the list", async () => {
    await open();
    await click("Add a friend");
    expect(title()).toBe("Give this invite to your friend");

    await told({
      kind: "friend_ended",
      text: "Nobody used the invite in 10 minutes. Nobody was added.",
    });
    expect(title()).toBe("Nobody was added");
    expect(texts(".refusal")).toEqual(["Nobody used the invite in 10 minutes. Nobody was added."]);
    expect(buttons()).toEqual(["Close"]);

    await click("Close");
    onTheList();
    expect(rows()).toEqual([]);
  });

  it("show the sentence of an invite that the other device does not take", async () => {
    const gone =
      "The device of your friend does not wait for an invite. Somebody used the invite, or its time ended. Nobody was added.";
    fake.state.paste = () => ({ ok: false, text: gone });
    await open();
    await click("I have an invite");
    await type("Invite", INVITE);

    await click("Continue");
    expect(title()).toBe("Paste the invite of your friend");
    expect(texts(".refusal")).toEqual([gone]);

    await click("Cancel");
    onTheList();
    expect(texts(".refusal")).toEqual([]);
    expect(fake.state.calls).toContain("friend_cancel");
  });

  it("cancel an invite and return to the list", async () => {
    await open();
    await click("Add a friend");
    expect(title()).toBe("Give this invite to your friend");

    await click("Cancel");
    onTheList();
    expect(fake.state.calls).toContain("friend_cancel");

    await told({ kind: "friend_request", code: "042917" });
    onTheList();
  });

  it("show 'Answered' and 'No answer' after a ping, with the time of the ping", async () => {
    fake.state.friends = [friend(BOB, "Bob"), friend(CAROL, "Carol")];
    fake.state.ping = (person) =>
      person === BOB
        ? {
            ok: true,
            value: {
              answered: true,
              ms: 42,
              text: "Answered in 42 ms",
              at: NOW,
            },
          }
        : {
            ok: true,
            value: { answered: false, ms: null, text: "No answer", at: NOW },
          };
    await open();
    expect(rows()).toEqual([
      ["Bob", "Not pinged yet"],
      ["Carol", "Not pinged yet"],
    ]);
    expect(fake.state.calls.filter((call) => call.startsWith("friend_ping"))).toEqual([]);

    await click("Ping", row("Bob"));
    expect(rows()).toEqual([
      ["Bob", "Answered in 42 ms, just now"],
      ["Carol", "Not pinged yet"],
    ]);

    await click("Ping", row("Carol"));
    expect(rows()).toEqual([
      ["Bob", "Answered in 42 ms, just now"],
      ["Carol", "No answer, just now"],
    ]);

    vi.setSystemTime((NOW + 130) * 1000);
    await click("Close");
    await click("Friends");
    expect(rows()).toEqual([
      ["Bob", "Answered in 42 ms, 2 minutes ago"],
      ["Carol", "No answer, 2 minutes ago"],
    ]);
    expect(fake.state.calls.filter((call) => call.startsWith("friend_ping"))).toEqual([
      `friend_ping ${BOB}`,
      `friend_ping ${CAROL}`,
    ]);
  });

  it("take the row away after a removal through the confirmation, and keep it after 'Keep'", async () => {
    fake.state.friends = [friend(BOB, "Bob"), friend(CAROL, "Carol")];
    await open();

    await click("Remove", row("Bob"));
    expect(title()).toBe("Remove Bob?");
    expect(texts(".step-why")).toEqual([
      "From now on your devices refuse the devices of Bob.",
      "All your devices remove Bob.",
      "You stay in the list of Bob until Bob removes you. A ping from Bob gets no answer.",
    ]);
    expect(buttons()).toEqual(["Remove Bob", "Keep"]);

    await click("Keep");
    onTheList();
    expect(rows().map(([name]) => name)).toEqual(["Bob", "Carol"]);
    expect(fake.state.calls.filter((call) => call.startsWith("friend_remove"))).toEqual([]);

    await click("Remove", row("Bob"));
    await click("Remove Bob");
    onTheList();
    expect(rows().map(([name]) => name)).toEqual(["Carol"]);
    expect(fake.state.calls).toContain(`friend_remove ${BOB}`);
  });

  it("show a friend that another device of the person added", async () => {
    await open();
    expect(rows()).toEqual([]);

    fake.state.friends = [friend(BOB, "Bob")];
    await told({ kind: "friends" });

    expect(rows()).toEqual([["Bob", "Not pinged yet"]]);
  });

  it("show the sentence of a friend that this device has not checked, until a ping checks it", async () => {
    const sentence = "This device has not checked this friend yet. A ping checks it.";
    fake.state.friends = [{ ...friend(BOB, "Bob"), note: sentence }, friend(CAROL, "Carol")];
    fake.state.ping = (person) => {
      fake.state.friends = fake.state.friends.map((row) =>
        row.person === person ? { ...row, note: null } : row,
      );
      return {
        ok: true,
        value: { answered: true, ms: 42, text: "Answered in 42 ms", at: NOW },
      };
    };
    await open();
    const note = (name: string) => row(name).querySelector('[role="note"]');
    expect(note("Bob")?.textContent).toBe(sentence);
    expect(note("Carol")).toBeNull();

    await click("Ping", row("Bob"));

    expect(note("Bob")).toBeNull();
    expect(rows()).toEqual([
      ["Bob", "Answered in 42 ms, just now"],
      ["Carol", "Not pinged yet"],
    ]);
  });

  it("let a device with the limited role ping, and not add or remove", async () => {
    fake.state.identity = identity("limited");
    fake.state.friends = [friend(BOB, "Bob")];
    await open();

    expect(buttons()).toEqual(["Ping", "Call", "Close"]);
    expect(texts(".step-why")).toContain(
      "A device with the limited role cannot add or remove a friend.",
    );

    await click("Ping", row("Bob"));
    expect(rows()).toEqual([["Bob", "Answered in 42 ms, just now"]]);
  });
});

describe("the call bar", () => {
  const bar = () => host.querySelector(".call-bar") as Element;
  const line = () => bar().querySelector(".call-line")?.textContent ?? "";
  const barButtons = () => [...bar().querySelectorAll("button")].map((found) => found.textContent);
  const callsOf = (prefix: string) => fake.state.calls.filter((call) => call.startsWith(prefix));

  beforeEach(() => {
    fake.state.friends = [friend(BOB, "Bob")];
  });

  it("is not on the screen while there is no call", async () => {
    await open();

    expect(host.querySelector(".call-bar")).toBeNull();
    expect((row("Bob").querySelectorAll("button")[1] as HTMLButtonElement).disabled).toBe(false);
  });

  it("starts a call from the row of a friend and stops it while it rings", async () => {
    await open();
    await click("Call", row("Bob"));
    expect(callsOf("call_start")).toEqual([`call_start ${BOB}`]);

    await told({ kind: "call", call: { kind: "calling", person: BOB } });
    expect(line()).toBe("Calling Bob");
    expect(barButtons()).toEqual(["Stop calling"]);
    expect((row("Bob").querySelectorAll("button")[1] as HTMLButtonElement).disabled).toBe(true);

    await click("Stop calling", bar());
    expect(callsOf("call_hang_up")).toEqual(["call_hang_up"]);
  });

  it("shows who calls, and accepts or declines with one click", async () => {
    await open();
    await told({
      kind: "call",
      call: { kind: "incoming", person: BOB, name: "Bob" },
    });
    expect(line()).toBe("Bob calls you");
    expect(barButtons()).toEqual(["Accept", "Decline"]);

    await click("Accept", bar());
    await click("Decline", bar());

    expect(callsOf("call_answer")).toEqual(["call_answer true", "call_answer false"]);
  });

  it("shows the words of a call and no number, mutes, and hangs up", async () => {
    await open();
    await told({
      kind: "call",
      call: talk({}),
    });
    expect(line()).toBe("In a call with Bob. Good connection, direct");
    expect(line()).not.toMatch(/[0-9]/);
    expect(barButtons()).toEqual(["Mute", "Hang up"]);

    await click("Mute", bar());
    await told({ kind: "call", call: talk({ muted: true }) });
    expect(barButtons()).toEqual(["Unmute", "Hang up"]);
    expect(button("Unmute")?.getAttribute("aria-pressed")).toBe("true");
    await click("Unmute", bar());
    expect(callsOf("call_mute")).toEqual(["call_mute true", "call_mute false"]);

    await told({
      kind: "call",
      call: talk({
        line: "Good connection, through a relay",
        delay: "12 ms there and back",
      }),
    });
    expect(line()).toBe(
      "In a call with Bob. Good connection, through a relay, 12 ms there and back",
    );

    await told({
      kind: "call",
      call: talk({
        line: "Through a relay",
        trouble: "The network loses sound now.",
        delay: "12 ms there and back",
      }),
    });
    expect(line()).toBe(
      "In a call with Bob. Through a relay, 12 ms there and back. The network loses sound now.",
    );
    await told({
      kind: "call",
      call: talk({
        line: "",
        trouble: "The network is slow now: the sound comes late.",
      }),
    });
    expect(line()).toBe("In a call with Bob. The network is slow now: the sound comes late.");

    await click("Hang up", bar());
    expect(callsOf("call_hang_up")).toEqual(["call_hang_up"]);
  });

  it("shows the mute that the bridge says, not the click", async () => {
    await open();
    await told({ kind: "call", call: talk({}) });

    await click("Mute", bar());

    expect(callsOf("call_mute")).toEqual(["call_mute true"]);
    expect(barButtons()).toEqual(["Mute", "Hang up"]);
  });

  it("shows each sentence of the own microphone, and the one of no sound goes away", async () => {
    await open();
    const note = () => bar().querySelector(".call-note")?.textContent ?? null;
    const talking = (microphone: string | null) =>
      told({
        kind: "call",
        call: talk({ microphone }),
      });

    await talking(null);
    expect(note()).toBeNull();

    await talking("The microphone does not work.");
    expect(note()).toBe("The microphone does not work.");
    expect(line()).toBe("In a call with Bob. Good connection, direct");
    expect(barButtons()).toEqual(["Mute", "Hang up"]);

    await talking("The microphone gives no sound.");
    expect(note()).toBe("The microphone gives no sound.");
    await talking(null);
    expect(note()).toBeNull();
  });

  it("shows the sentence of the end of a call until the person closes it", async () => {
    await open();
    await told({
      kind: "call",
      call: { kind: "ended", person: BOB, text: "The friend did not answer." },
    });
    expect(line()).toBe("The friend did not answer.");
    expect(barButtons()).toEqual(["Close"]);
    expect((row("Bob").querySelectorAll("button")[1] as HTMLButtonElement).disabled).toBe(false);

    await click("Close", bar());
    expect(callsOf("call_dismiss")).toEqual(["call_dismiss"]);

    await told({ kind: "call", call: { kind: "none" } });
    expect(host.querySelector(".call-bar")).toBeNull();
  });
});
