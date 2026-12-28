// @vitest-environment jsdom
import { act } from "react";
import { type Root, createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { CallView } from "./bridge";

type Fake = {
  onCall: (call: CallView) => void;
  calls: string[];
  watched: number;
};

const fake = vi.hoisted(() => ({ state: {} as Fake }));

const BOB = "tnp_bobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbob";
const NOW = 1_800_000_000;
const SILENT = "The microphone gives no sound.";
const NOT_CONNECTED =
  "The chosen speaker is not connected, so the speaker of the system is used.";

vi.mock("./bridge", () => {
  const call = (name: string) => {
    fake.state.calls.push(name);
    return Promise.resolve({ ok: true as const, value: null });
  };
  return {
    callWatch: (onCall: (call: CallView) => void) => {
      fake.state.watched += 1;
      fake.state.onCall = onCall;
    },
    callAnswer: (accept: boolean) => call(`call_answer ${accept}`),
    callMute: (muted: boolean) => call(`call_mute ${muted}`),
    callHangUp: () => call("call_hang_up"),
    mainShow: () => call("main_show"),
  };
});

import { CallWindow, callTime } from "./CallWindow";

let host: HTMLElement;
let root: Root;

beforeEach(async () => {
  vi.useFakeTimers();
  vi.setSystemTime(NOW * 1000);
  (
    globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }
  ).IS_REACT_ACT_ENVIRONMENT = true;
  fake.state = { onCall: () => undefined, calls: [], watched: 0 };
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
  await act(async () => root.render(<CallWindow />));
});

afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  vi.useRealTimers();
});

function talk(
  changed: Partial<Extract<CallView, { kind: "talking" }>>,
): CallView {
  return {
    kind: "talking",
    person: BOB,
    name: "Bob",
    since: NOW,
    muted: false,
    route: "direct",
    ms: 12,
    microphone: null,
    devices: null,
    ...changed,
  };
}

async function told(call: CallView): Promise<void> {
  await act(async () => fake.state.onCall(call));
}

const buttons = () =>
  [...host.querySelectorAll(".small-buttons button")] as [
    HTMLButtonElement,
    HTMLButtonElement,
  ];
const names = () => buttons().map((found) => found.textContent);
const text = (selector: string) =>
  host.querySelector(selector)?.textContent ?? null;
const notes = () =>
  [...host.querySelectorAll(".small-note")].map((found) => found.textContent);
const press = (found: HTMLButtonElement | null) =>
  act(async () => found?.click());

describe("the small window of a call", () => {
  it("watches the call one time and shows nothing with no call", async () => {
    expect(fake.state.watched).toBe(1);
    expect(host.innerHTML).toBe("");

    await told({ kind: "calling", person: BOB });
    expect(host.innerHTML).toBe("");
    await told({ kind: "ended", person: BOB, text: "You ended the call." });
    expect(host.innerHTML).toBe("");
  });

  it("shows who calls, with the mark, and declines or accepts", async () => {
    await told({ kind: "incoming", person: BOB, name: "Bob" });

    expect(text(".small-mark")).toBe("The Net");
    expect(text(".small-name")).toBe("Bob");
    expect(text(".small-line")).toBe("calls you");
    expect(names()).toEqual(["Decline", "Accept"]);
    expect(text(".small-time")).toBeNull();

    await press(buttons()[0]);
    await press(buttons()[1]);
    expect(fake.state.calls).toEqual(["call_answer false", "call_answer true"]);
  });

  it("names a friend whose name it did not get as the call bar does", async () => {
    await told({ kind: "incoming", person: BOB, name: null });

    expect(text(".small-name")).toBe("your friend");
  });

  it("shows the name, the time and the path of a call, and mutes and hangs up", async () => {
    await told(talk({ since: NOW - 192 }));

    expect(text(".small-mark")).toBeNull();
    expect(text(".small-name")).toBe("Bob");
    expect(text(".small-time")).toBe("03:12");
    expect(text(".small-line")).toBe("Direct connection, 12 ms there and back");
    expect(notes()).toEqual([]);
    expect(names()).toEqual(["Mute", "Hang up"]);
    expect(buttons()[0].getAttribute("aria-pressed")).toBe("false");

    await press(buttons()[0]);
    await press(buttons()[1]);
    expect(fake.state.calls).toEqual(["call_mute true", "call_hang_up"]);
  });

  it("counts the time of the call each second", async () => {
    await told(talk({}));
    expect(text(".small-time")).toBe("00:00");

    await act(async () => vi.advanceTimersByTime(61_000));

    expect(text(".small-time")).toBe("01:01");
  });

  it("shows a muted call with the first button pressed, as the bridge says", async () => {
    await told(talk({}));
    await press(buttons()[0]);
    expect(names()).toEqual(["Mute", "Hang up"]);

    await told(talk({ muted: true }));

    expect(names()).toEqual(["Unmute", "Hang up"]);
    expect(buttons()[0].getAttribute("aria-pressed")).toBe("true");
    await press(buttons()[0]);
    expect(fake.state.calls).toEqual(["call_mute true", "call_mute false"]);
  });

  it("adds a line above the buttons for each sentence that it gets", async () => {
    await told(talk({ microphone: SILENT }));
    expect(notes()).toEqual([SILENT]);
    const line = host.querySelector(".small-note");
    expect(line?.compareDocumentPosition(buttons()[0]) ?? 0).toBe(
      Node.DOCUMENT_POSITION_FOLLOWING,
    );

    await told(talk({ microphone: SILENT, devices: NOT_CONNECTED }));
    expect(notes()).toEqual([SILENT, NOT_CONNECTED]);

    await told(talk({}));
    expect(notes()).toEqual([]);
  });

  it("brings the main window forward at a click on the name", async () => {
    await told({ kind: "incoming", person: BOB, name: "Bob" });
    await press(host.querySelector(".small-name"));
    await told(talk({}));
    await press(host.querySelector(".small-name"));

    expect(fake.state.calls).toEqual(["main_show", "main_show"]);
  });

  it("can be dragged by each part that is not a button", async () => {
    await told(talk({}));

    expect(
      host.querySelector(".small")?.getAttribute("data-tauri-drag-region"),
    ).toBe("deep");
  });
});

describe("the time of a call", () => {
  it("is minutes and seconds with two digits each", () => {
    expect(callTime(0)).toBe("00:00");
    expect(callTime(59.9)).toBe("00:59");
    expect(callTime(600)).toBe("10:00");
    expect(callTime(3725)).toBe("62:05");
    expect(callTime(-3)).toBe("00:00");
  });
});
