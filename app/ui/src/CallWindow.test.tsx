// @vitest-environment jsdom
import { act } from "react";
import { type Root, createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { CallView, NumbersView } from "./bridge";

type Fake = {
  onCall: (call: CallView) => void;
  onNumbers: (numbers: NumbersView | null) => void;
  calls: string[];
  watched: number;
};

const fake = vi.hoisted(() => ({ state: {} as Fake }));

const BOB = "tnp_bobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbob";
const NOW = 1_800_000_000;
const SILENT = "The microphone gives no sound.";
const NOT_CONNECTED = "The chosen speaker is not connected, so the speaker of the system is used.";

vi.mock("./bridge", () => {
  const call = (name: string) => {
    fake.state.calls.push(name);
    return Promise.resolve({ ok: true as const, value: null });
  };
  return {
    callWatch: (
      onCall: (call: CallView) => void,
      onNumbers: (numbers: NumbersView | null) => void,
    ) => {
      fake.state.watched += 1;
      fake.state.onCall = onCall;
      fake.state.onNumbers = onNumbers;
    },
    callAnswer: (accept: boolean) => call(`call_answer ${accept}`),
    callMute: (muted: boolean) => call(`call_mute ${muted}`),
    callHangUp: () => call("call_hang_up"),
    mainShow: () => call("main_show"),
  };
});

import { CallWindow, callTime } from "./CallWindow";
import { linesOf } from "./Graph";

let host: HTMLElement;
let root: Root;

beforeEach(async () => {
  vi.useFakeTimers();
  vi.setSystemTime(NOW * 1000);
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  fake.state = {
    onCall: () => undefined,
    onNumbers: () => undefined,
    calls: [],
    watched: 0,
  };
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

async function told(call: CallView): Promise<void> {
  await act(async () => fake.state.onCall(call));
}

const buttons = () =>
  [...host.querySelectorAll(".small-buttons button")] as [HTMLButtonElement, HTMLButtonElement];
const names = () => buttons().map((found) => found.textContent);
const text = (selector: string) => host.querySelector(selector)?.textContent ?? null;
const notes = () => [...host.querySelectorAll(".small-note")].map((found) => found.textContent);
const press = (found: HTMLButtonElement | null) => act(async () => found?.click());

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
    expect(text(".small-line")).toBe("Good connection, direct");
    expect(host.textContent?.replace("03:12", "")).not.toMatch(/[0-9]/);
    expect(host.querySelector(".numbers")).toBeNull();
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
    expect(line?.compareDocumentPosition(buttons()[0]) ?? 0).toBe(Node.DOCUMENT_POSITION_FOLLOWING);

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

    expect(host.querySelector(".small")?.getAttribute("data-tauri-drag-region")).toBe("deep");
  });
});

const NUMBERS: NumbersView = {
  label: "There and back, now",
  now: "12 ms",
  minute: "last minute: 3 to 40 ms",
  graph: [3, 40, null, 12],
  graph_text: "There and back in the last minute: from 3 to 40 ms.",
  values: [
    { label: "Sound lost", value: "1.2 %" },
    { label: "Sound waits", value: "15 ms" },
    { label: "Mouth to ear", value: "about 45 ms" },
  ],
};

describe("the numbers in the small window", () => {
  const texts = (selector: string) =>
    [...host.querySelectorAll(selector)].map((found) => found.textContent);

  it("shows the numbers between the words and the buttons when it gets them", async () => {
    await told(talk({}));
    await act(async () => fake.state.onNumbers(NUMBERS));

    const block = host.querySelector(".numbers") as Element;
    expect(text(".numbers-now")).toBe("12 ms");
    expect(text(".numbers-top .numbers-label")).toBe("There and back, now");
    expect(text(".numbers-minute")).toBe("last minute: 3 to 40 ms");
    expect(texts(".numbers-row .numbers-label")).toEqual([
      "Sound lost",
      "Sound waits",
      "Mouth to ear",
    ]);
    expect(texts(".numbers-row .numbers-value")).toEqual(["1.2 %", "15 ms", "about 45 ms"]);
    const line = host.querySelector(".small-line") as Element;
    expect(line.compareDocumentPosition(block)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    expect(block.compareDocumentPosition(buttons()[0])).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
  });

  it("draws the graph as a line with a hole, and gives it a text for a screen reader", async () => {
    await told(talk({}));
    await act(async () => fake.state.onNumbers(NUMBERS));

    const graph = host.querySelector("svg.graph") as Element;
    expect(graph.getAttribute("role")).toBe("img");
    expect(graph.getAttribute("aria-label")).toBe(
      "There and back in the last minute: from 3 to 40 ms.",
    );
    expect(graph.querySelector("title")?.textContent).toBe(
      "There and back in the last minute: from 3 to 40 ms.",
    );
    expect(graph.querySelectorAll("polyline")).toHaveLength(2);
  });

  it("takes the numbers away when the bridge says so, and shows none with no call", async () => {
    await told(talk({}));
    await act(async () => fake.state.onNumbers(NUMBERS));
    await act(async () => fake.state.onNumbers(null));
    expect(host.querySelector(".numbers")).toBeNull();

    await act(async () => fake.state.onNumbers(NUMBERS));
    await told({ kind: "incoming", person: BOB, name: "Bob" });
    expect(host.querySelector(".numbers")).toBeNull();
  });

  it("shows the sentence of the network as a line of its own above the other sentences", async () => {
    await told(
      talk({
        line: "Direct connection",
        trouble: "The network loses sound now.",
        microphone: SILENT,
      }),
    );

    expect(text(".small-line")).toBe("Direct connection");
    expect(notes()).toEqual(["The network loses sound now.", SILENT]);
  });
});

describe("the line of the graph", () => {
  it("puts the newest value at the right edge and the highest value at the top", () => {
    expect(linesOf([10, 20])).toEqual(["294.9,24.0 300.0,2.0"]);
    expect(linesOf([])).toEqual([]);
    expect(linesOf([null, 5, null])).toEqual(["294.9,2.0 294.9,2.0"]);
    expect(linesOf(Array.from({ length: 60 }, () => 0))[0]?.startsWith("0.0,46.0 ")).toBe(true);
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
