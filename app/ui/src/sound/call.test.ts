import { describe, expect, it } from "vitest";
import type { CallView } from "../bridge";
import { CallSound } from "./call";
import type { Sound, SoundSetup } from "./engine";

const SETUP: SoundSetup = { frameMs: 20, bufferFrames: 2 };
const NONE: CallView = { kind: "none" };
const CALLING: CallView = { kind: "calling", person: "p" };
const INCOMING: CallView = { kind: "incoming", person: "p" };
const TALKING: CallView = { kind: "talking", person: "p", route: "direct", ms: 3 };
const ended = (text: string): CallView => ({ kind: "ended", person: "p", text });

const ENDS = [
  "The friend declined the call.",
  "The friend is in another call.",
  "The friend did not answer.",
  "No device of the friend could be reached.",
  "The friend stopped calling.",
  "The call was answered on another device.",
  "You ended the call.",
  "The friend ended the call.",
  "The connection to the friend was lost.",
  "This person is no longer a friend, so the call ended.",
  "The friend revoked the device on the other side, so the call ended.",
];

function world(fails = false) {
  const log: string[] = [];
  const pending: Array<() => void> = [];
  const sound: Sound = {
    push: (seq) => log.push(`frame ${seq}`),
    mute: (muted) => log.push(muted ? "muted" : "unmuted"),
    stop: () => log.push("microphone closed"),
  };
  const calls = new CallSound(
    () =>
      new Promise<Sound>((resolve, reject) => {
        pending.push(() => {
          if (fails) {
            reject(new Error("no microphone"));
          } else {
            log.push("microphone open");
            resolve(sound);
          }
        });
      }),
    () => Promise.resolve(SETUP),
    () => undefined,
    () => log.push("failed"),
  );
  const settle = async () => {
    await Promise.resolve();
    await Promise.resolve();
    for (const open of pending.splice(0)) {
      open();
    }
    await Promise.resolve();
    await Promise.resolve();
  };
  return { calls, log, settle };
}

describe("the microphone of a call", () => {
  it("stays closed while this device calls and while it rings", async () => {
    for (const before of [CALLING, INCOMING]) {
      const { calls, log, settle } = world();
      calls.show(before);
      await settle();
      expect(log).toEqual([]);
      expect(calls.open).toBe(false);
    }
  });

  it.each(ENDS)("never opens when the call ends before the accept: %s", async (text) => {
    for (const before of [CALLING, INCOMING]) {
      const { calls, log, settle } = world();
      calls.show(before);
      calls.show(ended(text));
      calls.show(NONE);
      await settle();
      expect(log).toEqual([]);
    }
  });

  it("opens one time after the accept, on the caller and on the called side", async () => {
    for (const before of [CALLING, INCOMING]) {
      const { calls, log, settle } = world();
      calls.show(before);
      calls.show(TALKING);
      calls.show({ ...TALKING, ms: 9 });
      await settle();
      calls.show({ ...TALKING, route: "relay" });
      await settle();
      expect(log).toEqual(["microphone open", "unmuted"]);
    }
  });

  it.each(ENDS)("closes when the call ends: %s", async (text) => {
    const { calls, log, settle } = world();
    calls.show(TALKING);
    await settle();
    calls.show(ended(text));
    expect(log).toEqual(["microphone open", "unmuted", "microphone closed"]);
    expect(calls.open).toBe(false);
    calls.frame(7, new Uint8Array(1));
    calls.show(NONE);
    expect(log).toHaveLength(3);
  });

  it("closes at once when the call ends while the microphone still opens", async () => {
    const { calls, log, settle } = world();
    calls.show(TALKING);
    calls.show(ended("The friend ended the call."));
    await settle();
    expect(log).toEqual(["microphone open", "microphone closed"]);
    expect(calls.open).toBe(false);
  });

  it("gives the frames of the friend to the sound only during the call", async () => {
    const { calls, log, settle } = world();
    calls.frame(1, new Uint8Array(1));
    calls.show(TALKING);
    await settle();
    calls.frame(2, new Uint8Array(1));
    expect(log).toEqual(["microphone open", "unmuted", "frame 2"]);
  });

  it("reports a microphone that does not open, one time", async () => {
    const { calls, log, settle } = world(true);
    calls.show(TALKING);
    await settle();
    expect(log).toEqual(["failed"]);
    expect(calls.open).toBe(false);
  });

  it("keeps a mute that was set while the microphone opened", async () => {
    const { calls, log, settle } = world();
    calls.show(TALKING);
    calls.mute(true);
    await settle();
    expect(log).toEqual(["microphone open", "muted"]);
  });
});
