import { describe, expect, it } from "vitest";

import {
  CLOSED,
  type Event,
  type Flow,
  NO_JOINING,
  NO_PAIRING,
  type Pairing,
  type PairingEvent,
  joinStep,
  joiningNext,
  next,
  pairingNext,
  plantStep,
} from "./flow";

function run(events: Event[], from: Flow = CLOSED): Flow {
  return events.reduce(next, from);
}

const TO_REPEAT: Event[] = [
  { type: "open" },
  { type: "passphrase_accepted", hint: "desk" },
  { type: "name_accepted" },
  { type: "wrote_down" },
];

describe("the steps of planting", () => {
  it("go from the passphrase to the name, the phrase, the repeat and the planting", () => {
    expect(run([{ type: "open" }])).toEqual({ step: "passphrase" });
    expect(run(TO_REPEAT.slice(0, 2))).toEqual({ step: "name", hint: "desk" });
    expect(run(TO_REPEAT.slice(0, 3))).toEqual({ step: "phrase" });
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

    expect(run([{ type: "open" }, refused])).toEqual({ step: "passphrase", refusal: "too short" });
    expect(
      run([{ type: "open" }, { type: "refused", refusal: { kind: "mismatch" } }]),
    ).toMatchObject({ step: "passphrase", refusal: expect.stringContaining("not the same") });
    expect(run([...TO_REPEAT.slice(0, 2), refused])).toEqual({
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
    const steps = [1, 2, 3, 4].map((count) => run(TO_REPEAT.slice(0, count)));
    steps.push(run([...TO_REPEAT, { type: "checked", check: { kind: "matches" } }]));
    steps.push({ step: "failed", message: "no" });

    for (const flow of steps) {
      expect(next(flow, { type: "cancel" })).toEqual(CLOSED);
    }
  });

  it("ignore an event that does not belong to the step", () => {
    const passphrase = run([{ type: "open" }]);

    expect(next(passphrase, { type: "wrote_down" })).toBe(passphrase);
    expect(next(passphrase, { type: "checked", check: { kind: "matches" } })).toBe(passphrase);
    expect(next(passphrase, { type: "open" })).toBe(passphrase);
    expect(next(CLOSED, { type: "name_accepted" })).toBe(CLOSED);
    expect(next(CLOSED, { type: "refused", refusal: { kind: "mismatch" } })).toBe(CLOSED);
  });

  it("keep no secret in their state", () => {
    const states = [1, 2, 3, 4].map((count) => run(TO_REPEAT.slice(0, count)));

    for (const flow of states) {
      expect(Object.keys(flow).filter((key) => !["step", "hint", "refusal", "notice"].includes(key))).toEqual(
        [],
      );
    }
  });
});

const INVITE = { text: "tni_abcd", qr: { size: 49, path: "" }, minutes: 10 };
const REQUEST: PairingEvent = {
  type: "stream",
  event: { kind: "pair_request", device: "ab", name: "tablet", code: "042917" },
};

function pair(events: PairingEvent[], from: Pairing = NO_PAIRING): Pairing {
  return events.reduce(pairingNext, from);
}

describe("the numbers of the planting steps", () => {
  it("count the four steps that the person works through", () => {
    const steps: Flow[] = [
      { step: "passphrase" },
      { step: "name", hint: "" },
      { step: "phrase" },
      { step: "repeat" },
    ];

    expect(steps.map(plantStep)).toEqual([1, 2, 3, 4]);
    expect(plantStep({ step: "planting" })).toBeNull();
    expect(plantStep({ step: "failed", message: "no" })).toBeNull();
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

describe("the steps of joining", () => {
  const named = joiningNext(joiningNext(NO_JOINING, { type: "open", hint: "tablet" }), {
    type: "named",
    name: "tablet",
  });
  const waiting = joiningNext(named, { type: "sent" });

  it("go from the name to the invite and to the digits", () => {
    expect(joiningNext(NO_JOINING, { type: "open", hint: "tablet" })).toEqual({
      step: "name",
      hint: "tablet",
    });
    expect(named).toEqual({ step: "invite", name: "tablet" });
    expect(waiting).toEqual({ step: "waiting", name: "tablet" });
    expect(
      joiningNext(waiting, { type: "stream", event: { kind: "join_code", code: "042917" } }),
    ).toEqual({ step: "waiting", name: "tablet", code: "042917" });
    expect([NO_JOINING, named, waiting].map(joinStep)).toEqual([null, 2, 3]);
  });

  it("show a failure and go back to the invite with the same name", () => {
    const failed = joiningNext(waiting, { type: "failed", text: "The device is revoked." });

    expect(failed).toEqual({ step: "failed", name: "tablet", text: "The device is revoked." });
    expect(joiningNext(failed, { type: "again" })).toEqual({ step: "invite", name: "tablet" });
    expect(joinStep(failed)).toBeNull();
  });

  it("keep the invite out of their state and close on cancel", () => {
    expect(Object.keys(waiting).sort()).toEqual(["name", "step"]);
    expect(joiningNext(waiting, { type: "cancel" })).toBe(NO_JOINING);
    expect(joiningNext(NO_JOINING, { type: "failed", text: "late" })).toBe(NO_JOINING);
    expect(
      joiningNext(named, { type: "stream", event: { kind: "join_code", code: "1" } }),
    ).toBe(named);
  });
});
