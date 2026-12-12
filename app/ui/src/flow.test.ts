import { describe, expect, it } from "vitest";

import { CLOSED, type Event, type Flow, next } from "./flow";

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
