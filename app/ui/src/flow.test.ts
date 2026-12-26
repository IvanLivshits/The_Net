import { describe, expect, it } from "vitest";

import type { IdentityState, Services } from "./bridge";
import {
  CLOSED,
  type Checking,
  type Event,
  type Flow,
  type Befriending,
  type BefriendingEvent,
  NOT_CHECKED,
  NO_FRIENDS,
  NO_JOINING,
  NO_PAIRING,
  type Pairing,
  askOnce,
  befriendingNext,
  type PairingEvent,
  dotsOf,
  joinStep,
  joiningNext,
  keepsChecks,
  next,
  pairingNext,
  plantStep,
  probeKey,
  reachOf,
  withLeaving,
} from "./flow";

function run(events: Event[], from: Flow = CLOSED): Flow {
  return events.reduce(next, from);
}

const OPEN: Event = { type: "open", notice: null };
const OPENED: Event[] = [OPEN, { type: "relays_answered" }];

const TO_REPEAT: Event[] = [
  ...OPENED,
  { type: "passphrase_accepted", hint: "desk" },
  { type: "name_accepted" },
  { type: "wrote_down" },
];

describe("the steps of planting", () => {
  it("start with the question about the public relays, and go on after either answer", () => {
    const asked = run([OPEN]);

    expect(asked).toEqual({ step: "relays" });
    expect(next(asked, { type: "passphrase_accepted", hint: "desk" })).toBe(asked);
    expect(next(asked, { type: "relays_answered" })).toEqual({ step: "passphrase" });
    expect(next(asked, { type: "cancel" })).toEqual(CLOSED);
  });

  it("start with the notice of the shared relay and no question on a build that has that relay", () => {
    const told = run([{ type: "open", notice: "The relay of the project." }]);

    expect(told).toEqual({ step: "notice", text: "The relay of the project." });
    expect(plantStep(told)).toBe(1);
    expect(next(told, { type: "relays_answered" })).toBe(told);
    expect(next(told, { type: "continued" })).toEqual({ step: "passphrase" });
    expect(next(told, { type: "cancel" })).toEqual(CLOSED);
  });

  it("go from the passphrase to the name, the phrase, the repeat and the planting", () => {
    expect(run(OPENED)).toEqual({ step: "passphrase" });
    expect(run(TO_REPEAT.slice(0, 3))).toEqual({ step: "name", hint: "desk" });
    expect(run(TO_REPEAT.slice(0, 4))).toEqual({ step: "phrase" });
    expect(run(TO_REPEAT)).toEqual({ step: "repeat" });
    expect(run([...TO_REPEAT, { type: "checked", check: { kind: "matches" } }])).toEqual({
      step: "planting",
    });
    expect(
      run([...TO_REPEAT, { type: "checked", check: { kind: "matches" } }, { type: "planted" }]),
    ).toEqual(CLOSED);
  });

  it("go back to the phrase with the position of the first wrong word", () => {
    const flow = run([...TO_REPEAT, { type: "checked", check: { kind: "differs", position: 3 } }]);

    expect(flow.step).toBe("phrase");
    expect(flow).toMatchObject({ notice: expect.stringContaining("Word 3") });
    expect(next(flow, { type: "wrote_down" })).toEqual({ step: "repeat" });
  });

  it("go back to the phrase with the text of the core for a word that is not in the list", () => {
    const message = "word 2 of the recovery phrase is not in the word list";

    expect(run([...TO_REPEAT, { type: "checked", check: { kind: "refused", message } }])).toEqual({
      step: "phrase",
      notice: message,
    });
  });

  it("show the phrase again on request, without a notice", () => {
    expect(run([...TO_REPEAT, { type: "show_again" }])).toEqual({ step: "phrase" });
  });

  it("stay on the passphrase and on the name with the text of a refusal", () => {
    const refused: Event = { type: "refused", refusal: { kind: "core", message: "too short" } };

    expect(run([...OPENED, refused])).toEqual({ step: "passphrase", refusal: "too short" });
    expect(
      run([...OPENED, { type: "refused", refusal: { kind: "mismatch" } }]),
    ).toMatchObject({ step: "passphrase", refusal: expect.stringContaining("not the same") });
    expect(run([...TO_REPEAT.slice(0, 3), refused])).toEqual({
      step: "name",
      hint: "desk",
      refusal: "too short",
    });
  });

  it("end with the text of a refusal that comes after the name", () => {
    const refused: Event = { type: "refused", refusal: { kind: "core", message: "disk full" } };
    const planting = run([...TO_REPEAT, { type: "checked", check: { kind: "matches" } }]);

    expect(next(planting, refused)).toEqual({ step: "failed", message: "disk full" });
    expect(run([...TO_REPEAT, { type: "refused", refusal: { kind: "no_draft" } }]).step).toBe(
      "failed",
    );
  });

  it("close on cancel from every step", () => {
    const steps = [1, 2, 3, 4, 5].map((count) => run(TO_REPEAT.slice(0, count)));
    steps.push(run([...TO_REPEAT, { type: "checked", check: { kind: "matches" } }]));
    steps.push({ step: "failed", message: "no" });

    for (const flow of steps) {
      expect(next(flow, { type: "cancel" })).toEqual(CLOSED);
    }
  });

  it("ignore an event that does not belong to the step", () => {
    const passphrase = run(OPENED);

    expect(next(passphrase, { type: "wrote_down" })).toBe(passphrase);
    expect(next(passphrase, { type: "checked", check: { kind: "matches" } })).toBe(passphrase);
    expect(next(passphrase, OPEN)).toBe(passphrase);
    expect(next(CLOSED, { type: "name_accepted" })).toBe(CLOSED);
    expect(next(CLOSED, { type: "refused", refusal: { kind: "mismatch" } })).toBe(CLOSED);
  });

  it("keep no secret in their state", () => {
    const states = [1, 2, 3, 4, 5].map((count) => run(TO_REPEAT.slice(0, count)));

    for (const flow of states) {
      expect(Object.keys(flow).filter((key) => !["step", "hint", "refusal", "notice"].includes(key))).toEqual(
        [],
      );
    }
  });
});

const INVITE = { text: "tni_abcd", qr: { size: 49, path: "" }, minutes: 10, note: null };
const REQUEST: PairingEvent = {
  type: "stream",
  event: { kind: "pair_request", device: "ab", name: "tablet", code: "042917" },
};

function pair(events: PairingEvent[], from: Pairing = NO_PAIRING): Pairing {
  return events.reduce(pairingNext, from);
}

describe("the numbers of the planting steps", () => {
  it("count the five steps that the person works through", () => {
    const steps: Flow[] = [
      { step: "relays" },
      { step: "passphrase" },
      { step: "name", hint: "" },
      { step: "phrase" },
      { step: "repeat" },
    ];

    expect(steps.map(plantStep)).toEqual([1, 2, 3, 4, 5]);
    expect(plantStep({ step: "planting" })).toBeNull();
    expect(plantStep({ step: "failed", message: "no" })).toBeNull();
  });
});

describe("the question for an identity from before the choice", () => {
  const services = (choice: Services["choice"]): Services => ({
    choice,
    line: "",
    notice: { operator: "", sees: [], cannot_see: [], without: "" },
    shared: null,
    uses_shared: false,
  });
  const device: IdentityState = {
    state: "present",
    person: "tnp_a",
    node: "aa",
    name: "desk",
    role: "full",
    root: true,
    proved: true,
    devices: [],
    protection: null,
    after_removal: null,
  };

  it("is asked one time: only while a device of an identity has no answer", () => {
    expect(askOnce(device, services("unset"), "online")).toBe(true);
    expect(askOnce(device, services("on"), "online")).toBe(false);
    expect(askOnce(device, services("off"), "online")).toBe(false);
    expect(askOnce(device, null, "online")).toBe(false);
    expect(askOnce({ ...device, proved: false }, services("unset"), "online")).toBe(false);
    expect(askOnce({ state: "none" }, services("unset"), "online")).toBe(false);
    expect(askOnce(null, services("unset"), "online")).toBe(false);
    expect(askOnce(device, services("unset"), "norelay")).toBe(true);
    expect(askOnce(device, services("unset"), "ownrelay")).toBe(false);
    expect(askOnce(device, services("unset"), "ownrelaydown")).toBe(false);
    expect(askOnce(device, services("unset"), "paused")).toBe(false);
  });

  it("is not asked on a device that uses the shared relay, before its node is online too", () => {
    const shared = { ...services("unset"), shared: "The relay of the project.", uses_shared: true };

    expect(askOnce(device, shared, "starting")).toBe(false);
    expect(askOnce(device, shared, "online")).toBe(false);
    expect(askOnce(device, { ...shared, uses_shared: false }, "starting")).toBe(true);
  });
});

describe("the steps of adding a device", () => {
  const TO_SHOWN: PairingEvent[] = [{ type: "open" }, { type: "shown", invite: INVITE }];

  it("go from the passphrase to the invite, the digits, the issuing and the end", () => {
    expect(pair([{ type: "open" }])).toEqual({ step: "ask" });
    expect(pair(TO_SHOWN)).toEqual({ step: "shown", invite: INVITE });
    expect(pair([...TO_SHOWN, REQUEST])).toEqual({
      step: "request",
      name: "tablet",
      code: "042917",
      device: "ab",
    });
    expect(pair([...TO_SHOWN, REQUEST, { type: "answered" }])).toEqual({ step: "issuing" });
    expect(
      pair([
        ...TO_SHOWN,
        REQUEST,
        { type: "answered" },
        { type: "stream", event: { kind: "paired", name: "kitchen tablet" } },
      ]),
    ).toEqual({ step: "paired", name: "kitchen tablet" });
  });

  it("stay on the passphrase with a refusal, and on the digits with a refused name", () => {
    expect(pair([{ type: "open" }, { type: "refused", text: "Wrong passphrase." }])).toEqual({
      step: "ask",
      refusal: "Wrong passphrase.",
    });
    expect(pair([...TO_SHOWN, REQUEST, { type: "refused", text: "Too long." }])).toMatchObject({
      step: "request",
      code: "042917",
      refusal: "Too long.",
    });
  });

  it("end with the text of the core from the invite, the digits and the issuing", () => {
    const ended: PairingEvent = {
      type: "stream",
      event: { kind: "pair_ended", text: "No device used the invite in 10 minutes." },
    };

    for (const before of [TO_SHOWN, [...TO_SHOWN, REQUEST], [...TO_SHOWN, REQUEST, { type: "answered" } as const]]) {
      expect(pair([...before, ended])).toEqual({
        step: "ended",
        text: "No device used the invite in 10 minutes.",
      });
    }
  });

  it("ignore the stream when no invite is open, and keep the last screen until it is closed", () => {
    const paired = pair([...TO_SHOWN, { type: "stream", event: { kind: "paired", name: "a" } }]);

    expect(pair([REQUEST])).toBe(NO_PAIRING);
    expect(pair([{ type: "open" }, REQUEST])).toEqual({ step: "ask" });
    expect(pairingNext(paired, REQUEST)).toBe(paired);
    expect(pairingNext(paired, { type: "cancel" })).toBe(NO_PAIRING);
  });

  it("keep no passphrase in their state", () => {
    const states = [pair([{ type: "open" }]), pair(TO_SHOWN), pair([...TO_SHOWN, REQUEST])];

    for (const state of states) {
      expect(JSON.stringify(state)).not.toContain("passphrase");
    }
  });
});

describe("the dots and the check of the devices", () => {
  const own = { node: "aa", name: "desk", role: "full", own: true };
  const tablet = { node: "bb", name: "tablet", role: "full", own: false };
  const phone = { node: "cc", name: "phone", role: "full", own: false };
  const reach = (node: string, online: boolean) => ({
    node,
    online,
    route: null,
    ms: null,
    text: online ? "Online." : "Did not answer.",
  });
  const checked: Checking = {
    busy: false,
    probed: { at: 5, devices: [reach("bb", true), reach("cc", false)] },
  };
  const root: IdentityState = {
    state: "present",
    person: "tnp_a",
    node: "aa",
    name: "desk",
    role: "full",
    root: true,
    proved: true,
    devices: [own, tablet, phone],
    protection: null,
    after_removal: null,
  };

  it("fill the dot of this device and of each device that answered", () => {
    expect(dotsOf([own, tablet, phone], checked)).toEqual([
      { key: "aa", own: true, answered: true },
      { key: "bb", own: false, answered: true },
      { key: "cc", own: false, answered: false },
    ]);
    expect(dotsOf([own, tablet], NOT_CHECKED).map((dot) => dot.answered)).toEqual([true, false]);
    expect(reachOf(checked, "cc")?.text).toBe("Did not answer.");
    expect(reachOf(NOT_CHECKED, "cc")).toBeUndefined();
  });

  it("check only on the root machine, with a node that runs and another device to ask", () => {
    expect(probeKey(root, "online")).toBe("bb cc");
    expect(probeKey(root, "local")).toBe("bb cc");
    expect(probeKey(root, "starting")).toBeNull();
    expect(probeKey(root, "offline")).toBeNull();
    expect(probeKey(root, "norelay")).toBeNull();
    expect(probeKey(root, "ownrelay")).toBe("bb cc");
    expect(probeKey(root, "ownrelaydown")).toBeNull();
    expect(keepsChecks("ownrelay")).toBe(true);
    expect(keepsChecks("ownrelaydown")).toBe(true);
    expect(probeKey(root, "paused")).toBeNull();
    expect(keepsChecks("paused")).toBe(true);
    expect(keepsChecks("norelay")).toBe(false);
    expect((["online", "local", "offline", "starting", "stopped"] as const).map(keepsChecks)).toEqual([
      true,
      true,
      true,
      true,
      true,
    ]);
    expect(probeKey({ ...root, devices: [own] }, "online")).toBeNull();
    expect(probeKey({ ...root, root: false }, "online")).toBeNull();
    expect(probeKey({ ...root, proved: false }, "online")).toBeNull();
    expect(probeKey({ state: "none" }, "online")).toBeNull();
    expect(probeKey(null, "online")).toBeNull();
    expect(probeKey({ ...root, devices: [own, phone] }, "online")).toBe("cc");
  });

  it("keep the dot of a removed device in its place while it fades", () => {
    const before = dotsOf([own, tablet, phone], checked);
    const after = dotsOf([own, phone], { busy: false, probed: { at: 6, devices: [reach("cc", true)] } });

    expect(withLeaving(before, after)).toEqual({
      dots: [
        { key: "aa", own: true, answered: true },
        { key: "bb", own: false, answered: true },
        { key: "cc", own: false, answered: true },
      ],
      leaving: ["bb"],
    });
    expect(withLeaving(after, after)).toEqual({ dots: after, leaving: [] });
    expect(withLeaving(after, before)).toEqual({ dots: before, leaving: [] });
  });
});

describe("the steps of joining", () => {
  const NOTICE = "This device connects through the relay of The Net project.";
  const pasting = joiningNext(NO_JOINING, { type: "open", hint: "tablet" });
  const asked = joiningNext(pasting, { type: "placed", notice: null });
  const told = joiningNext(pasting, { type: "placed", notice: NOTICE });
  const agreed = joiningNext(asked, { type: "relays_answered", on: true });
  const waiting = joiningNext(agreed, { type: "named", name: "tablet" });

  it("start with the invite, and keep a refusal of it next to the field", () => {
    expect(pasting).toEqual({ step: "invite", hint: "tablet" });
    expect(joinStep(pasting)).toBe(1);
    expect(joiningNext(pasting, { type: "named", name: "tablet" })).toBe(pasting);
    expect(joiningNext(pasting, { type: "relays_answered", on: true })).toBe(pasting);
    expect(joiningNext(pasting, { type: "refused", text: "This is not an invite." })).toEqual({
      step: "invite",
      hint: "tablet",
      refusal: "This is not an invite.",
    });
  });

  it("show the notice and no question for an invite of the shared relay", () => {
    expect(told).toEqual({ step: "notice", hint: "tablet", text: NOTICE });
    expect(joinStep(told)).toBe(2);
    expect(joiningNext(told, { type: "relays_answered", on: false })).toBe(told);
    expect(joiningNext(told, { type: "continued" })).toEqual({ step: "name", hint: "tablet" });
  });

  it("ask about the public relays for an invite that does not name the shared relay", () => {
    expect(asked).toEqual({ step: "relays", hint: "tablet" });
    expect(joinStep(asked)).toBe(2);
    expect(joiningNext(asked, { type: "continued" })).toBe(asked);
    expect(joiningNext(asked, { type: "named", name: "tablet" })).toBe(asked);
  });

  it("stop with the reason when the person answers not now, and go on when they agree", () => {
    const blocked = joiningNext(asked, { type: "relays_answered", on: false });

    expect(blocked).toEqual({ step: "blocked", hint: "tablet" });
    expect(joinStep(blocked)).toBeNull();
    expect(joiningNext(blocked, { type: "named", name: "tablet" })).toBe(blocked);
    expect(joiningNext(blocked, { type: "continued" })).toBe(blocked);
    expect(joiningNext(blocked, { type: "relays_answered", on: true })).toEqual({
      step: "name",
      hint: "tablet",
    });
    expect(joiningNext(blocked, { type: "cancel" })).toBe(NO_JOINING);
  });

  it("go from the name to the digits", () => {
    expect(agreed).toEqual({ step: "name", hint: "tablet" });
    expect(waiting).toEqual({ step: "waiting", name: "tablet" });
    expect(
      joiningNext(waiting, { type: "stream", event: { kind: "join_code", code: "042917" } }),
    ).toEqual({ step: "waiting", name: "tablet", code: "042917" });
    expect([NO_JOINING, pasting, asked, agreed, waiting].map(joinStep)).toEqual([null, 1, 2, 3, 4]);
  });

  it("show a failure and go back to the invite with the same name as the hint", () => {
    const failed = joiningNext(waiting, { type: "failed", text: "The device is revoked." });

    expect(failed).toEqual({ step: "failed", name: "tablet", text: "The device is revoked." });
    expect(joiningNext(failed, { type: "again" })).toEqual({ step: "invite", hint: "tablet" });
    expect(joinStep(failed)).toBeNull();
  });

  it("keep the invite out of their state and close on cancel", () => {
    for (const state of [pasting, asked, told, agreed, waiting]) {
      expect(Object.keys(state)).not.toContain("invite");
    }
    expect(Object.keys(waiting).sort()).toEqual(["name", "step"]);
    expect(joiningNext(waiting, { type: "cancel" })).toBe(NO_JOINING);
    expect(joiningNext(NO_JOINING, { type: "failed", text: "late" })).toBe(NO_JOINING);
    expect(
      joiningNext(agreed, { type: "stream", event: { kind: "join_code", code: "1" } }),
    ).toBe(agreed);
  });
});

describe("the flow of the friends", () => {
  const INVITE = { text: "tni_ahfj", minutes: 10, note: null };
  const BOB = { person: "tnp_bob", name: "Bob", devices: 1, last: null, note: null };
  const go = (events: BefriendingEvent[], from: Befriending = NO_FRIENDS) =>
    events.reduce(befriendingNext, from);
  const request: BefriendingEvent = {
    type: "stream",
    event: { kind: "friend_request", code: "042917" },
  };
  const ended: BefriendingEvent = {
    type: "stream",
    event: { kind: "friend_ended", text: "Nobody was added." },
  };

  it("opens on the list and closes from each step", () => {
    expect(go([{ type: "open" }])).toEqual({ step: "list" });
    expect(go([{ type: "open" }, { type: "paste" }, { type: "close" }])).toEqual(NO_FRIENDS);
    expect(go([{ type: "list" }])).toEqual(NO_FRIENDS);
  });

  it("goes from the invite to the digits only when the friend used the invite", () => {
    const invited = go([{ type: "open" }, { type: "invited", invite: INVITE }]);

    expect(invited).toEqual({ step: "invite", invite: INVITE });
    expect(go([request], invited)).toEqual({ step: "digits", code: "042917" });
    expect(go([ended], invited)).toEqual({ step: "ended", text: "Nobody was added." });
    expect(go([{ type: "open" }, request])).toEqual({ step: "list" });
    expect(go([{ type: "open" }, { type: "paste" }, ended])).toEqual({ step: "paste" });
    expect(go([request])).toEqual(NO_FRIENDS);
  });

  it("goes from the pasted invite to the digits and back to the list", () => {
    const digits = go([{ type: "open" }, { type: "paste" }, { type: "digits", code: "111222" }]);

    expect(digits).toEqual({ step: "digits", code: "111222" });
    expect(go([{ type: "refused", text: "no" }], digits)).toEqual({ ...digits, refusal: "no" });
    expect(go([{ type: "ended", text: "Nobody was added." }], digits)).toEqual({
      step: "ended",
      text: "Nobody was added.",
    });
    expect(go([{ type: "list" }], digits)).toEqual({ step: "list" });
    expect(go([{ type: "open" }, { type: "digits", code: "111222" }])).toEqual({ step: "list" });
  });

  it("asks before a removal and shows a refusal on the step that got it", () => {
    const removing = go([{ type: "open" }, { type: "remove", friend: BOB }]);

    expect(removing).toEqual({ step: "remove", friend: BOB });
    expect(go([{ type: "refused", text: "no" }], removing)).toEqual({ ...removing, refusal: "no" });
    expect(go([{ type: "open" }, { type: "refused", text: "no" }])).toEqual({
      step: "list",
      refusal: "no",
    });
    expect(go([{ type: "invited", invite: INVITE }], removing)).toEqual(removing);
  });
});
