// @vitest-environment jsdom
import { act } from "react";
import { type Root, createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { AppEvent, IdentityState, Services, SoundLevel, SoundView, Told } from "./bridge";

type Fake = {
  view: SoundView;
  onEvent: (event: AppEvent) => void;
  calls: string[];
  test: Told<string | null>;
  text: Told<string>;
  listened: Told<string | null>;
  copied: string[];
};

const fake = vi.hoisted(() => ({ state: {} as Fake }));

const PERSON = "tnp_abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst";
const NODE = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";
const BOB = "tnp_bobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbob";
const FAILED = "The friend does not hear you, because the microphone does not work.";
const SERVICES: Services = {
  choice: "on",
  line: "Online through public relays.",
  notice: { operator: "", sees: [], cannot_see: [], without: "" },
  shared: null,
  uses_shared: false,
};
const IDENTITY: IdentityState = {
  state: "present",
  person: PERSON,
  node: NODE,
  name: "desk",
  role: "full",
  root: true,
  proved: true,
  devices: [{ node: NODE, name: "desk", role: "full", own: true }],
  protection: null,
  after_removal: null,
};

vi.mock("./bridge", () => {
  const told = <T,>(value: T) => Promise.resolve({ ok: true as const, value });
  const call = (name: string) => fake.state.calls.push(name);
  return {
    refusalOf: (error: unknown) => ({ kind: "core", message: String(error) }),
    loadIdentity: () => Promise.resolve(IDENTITY),
    loadServices: () => told(SERVICES),
    setServices: () => told(SERVICES),
    nameHint: () => told("desk"),
    devicesProbe: () => told({ at: 0, devices: [] }),
    friendsList: () => told([{ person: BOB, name: "Bob", devices: 1, last: null, note: null }]),
    listen: (onEvent: (event: AppEvent) => void) => {
      fake.state.onEvent = onEvent;
    },
    assistantView: () => new Promise(() => undefined),
    modelView: () => new Promise(() => undefined),
    modelClose: () => told(null),
    soundView: () => {
      call("sound_view");
      return told(fake.state.view);
    },
    soundChoose: (microphone: boolean, id: string | null) => {
      call(`sound_choose ${microphone} ${id}`);
      fake.state.view = {
        ...fake.state.view,
        ...(microphone ? { microphone: id } : { speaker: id }),
      };
      return told(fake.state.view);
    },
    soundOpen: () => {
      call("sound_open");
      return told(null);
    },
    soundClose: () => {
      call("sound_close");
      return told(null);
    },
    soundsSet: (sound: string, on: boolean) => {
      call(`sounds_set ${sound} ${on}`);
      fake.state.view = {
        ...fake.state.view,
        sounds: fake.state.view.sounds.map((found) =>
          found.id === sound ? { ...found, on } : found,
        ),
      };
      return told(fake.state.view);
    },
    soundsListen: (sound: string) => {
      call(`sounds_listen ${sound}`);
      return Promise.resolve(fake.state.listened);
    },
    noiseSet: (on: boolean) => {
      call(`noise_set ${on}`);
      fake.state.view = {
        ...fake.state.view,
        noise: on,
        noise_cost: on ? "Takes steady noise out. Adds about 10 ms." : "No delay is added.",
      };
      return told(fake.state.view);
    },
    numbersSet: (on: boolean) => {
      call(`numbers_set ${on}`);
      fake.state.view = { ...fake.state.view, numbers: on };
      return told(fake.state.view);
    },
    numbersText: () => {
      call("numbers_text");
      return Promise.resolve(fake.state.text);
    },
    soundTest: () => {
      call("sound_test");
      return Promise.resolve(fake.state.test);
    },
  };
});

import { App } from "./App";

let host: HTMLElement;
let root: Root;

beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  fake.state = {
    view: {
      microphones: [
        { id: "m-1", name: "Headset", there: true },
        { id: "m-2", name: "Camera", there: true },
      ],
      speakers: [{ id: "s-1", name: "Screen", there: true }],
      microphone: null,
      speaker: null,
      not_there: "not connected now",
      numbers: false,
      numbers_label: "Show the numbers of a call",
      copy_label: "Copy the numbers of the last call",
      copied: "The numbers are on the clipboard.",
      sounds: [
        { id: "ring", on: true },
        { id: "waiting", on: true },
        { id: "ended", on: false },
      ],
      noise: true,
      noise_label: "Noise suppression",
      noise_cost: "Takes steady noise out. Adds about 10 ms.",
    },
    listened: { ok: true, value: null },
    text: { ok: true, value: "The Net 0.1.0, linux x86_64\nCall: 12 s" },
    copied: [],
    onEvent: () => undefined,
    calls: [],
    test: { ok: true, value: null },
  };
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
});

const tabs = () => [...host.querySelectorAll('[role="tab"]')] as HTMLButtonElement[];
const tab = (name: string) => tabs().find((found) => found.textContent === name);
const selected = () =>
  tabs()
    .filter((found) => found.getAttribute("aria-selected") === "true")
    .map((found) => found.textContent);
const title = () => host.querySelector(".step-title")?.textContent ?? null;
const meter = () => host.querySelector("meter");
const playButton = () =>
  [...host.querySelectorAll("button")].find((found) => found.textContent === "Play a test sound");
const callsOf = (prefix: string) => fake.state.calls.filter((call) => call.startsWith(prefix));

async function told(event: AppEvent): Promise<void> {
  await act(async () => fake.state.onEvent(event));
}

async function level(event: Partial<SoundLevel>): Promise<void> {
  await told({
    kind: "sound_level",
    level: 0,
    failed: null,
    fallback: null,
    noise: null,
    in_call: false,
    ...event,
  });
}

async function open(): Promise<void> {
  await act(async () => root.render(<App />));
  await act(async () => tab("Sound")?.click());
}

describe("the Sound tab, by clicks and keys", () => {
  it("is the third tab, and the open tab is marked for a screen reader", async () => {
    await act(async () => root.render(<App />));

    expect(host.querySelector('[role="tablist"]')).not.toBeNull();
    expect(tabs().map((found) => found.textContent)).toEqual([
      "Devices",
      "Friends",
      "Sound",
      "Assistant",
    ]);
    expect(selected()).toEqual(["Devices"]);
    expect(tabs().map((found) => found.tabIndex)).toEqual([0, -1, -1, -1]);

    await act(async () => tab("Sound")?.click());

    expect(selected()).toEqual(["Sound"]);
    expect(title()).toBe("Sound and connection");
    expect(tabs().map((found) => found.tabIndex)).toEqual([-1, -1, 0, -1]);
  });

  it("moves between the tabs with the arrow keys, Home and End", async () => {
    await act(async () => root.render(<App />));
    const press = async (key: string) => {
      const from = tabs().find((found) => found.getAttribute("aria-selected") === "true");
      from?.focus();
      await act(async () =>
        from?.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true })),
      );
    };

    await press("ArrowRight");
    expect(selected()).toEqual(["Friends"]);
    expect(document.activeElement?.textContent).toBe("Friends");
    await press("ArrowRight");
    expect(selected()).toEqual(["Sound"]);
    await press("ArrowRight");
    expect(selected()).toEqual(["Assistant"]);
    await press("ArrowRight");
    expect(selected()).toEqual(["Devices"]);
    await press("ArrowLeft");
    expect(selected()).toEqual(["Assistant"]);
    await press("Home");
    expect(selected()).toEqual(["Devices"]);
    await press("End");
    expect(selected()).toEqual(["Assistant"]);
  });

  it("has no list of microphones and no list of speakers, and says that the settings stay here", async () => {
    await open();

    expect(host.querySelector("select")).toBeNull();
    expect(host.textContent).not.toContain("Microphone");
    expect(host.textContent).not.toContain("Speaker");
    expect(callsOf("sound_choose")).toEqual([]);
    expect(host.textContent).toContain(
      "These settings stay on this device. Nothing here is sent to anyone.",
    );
  });

  it("opens the microphone for the bar with the tab and closes it when the person leaves", async () => {
    await open();
    expect(callsOf("sound_open")).toEqual(["sound_open"]);
    expect(callsOf("sound_close")).toEqual([]);
    expect(meter()?.value).toBe(0);

    await level({ level: 0.4 });
    expect(meter()?.value).toBeCloseTo(0.4);
    expect(meter()?.getAttribute("aria-label")).toBe("Level of the microphone");

    await act(async () => tab("Devices")?.click());
    expect(callsOf("sound_close")).toEqual(["sound_close"]);
    expect(meter()).toBeNull();
  });

  it("shows the sentence of the microphone in place of the bar", async () => {
    await open();

    await level({ failed: FAILED });

    expect(meter()).toBeNull();
    expect(host.querySelector(".sound-failed")?.textContent).toBe(FAILED);
  });

  it("says under the bar that the default runs for a chosen microphone that is not there", async () => {
    await open();

    await level({
      level: 0.2,
      fallback: "The chosen microphone is not connected.",
    });

    expect(meter()?.value).toBeCloseTo(0.2);
    expect(host.querySelector(".sound-fallback")?.textContent).toBe(
      "The chosen microphone is not connected.",
    );
  });

  it("has a switch of the noise suppression under the bar that is on, with the line of its cost, and no name of a mode", async () => {
    await open();
    const column = host.querySelectorAll(".sound-column")[0];
    const noise = () => host.querySelector('.sound-noise input[role="switch"]') as HTMLInputElement;
    const cost = () => host.querySelector(".sound-noise-cost")?.textContent;

    expect(column?.contains(noise())).toBe(true);
    expect(noise().closest("label")?.textContent).toBe("Noise suppression");
    expect(noise().checked).toBe(true);
    expect(cost()).toBe("Takes steady noise out. Adds about 10 ms.");
    expect(host.textContent).not.toMatch(/Light|Strong/);

    await act(async () => noise().click());

    expect(noise().checked).toBe(false);
    expect(cost()).toBe("No delay is added.");
    expect(callsOf("noise_set")).toEqual(["noise_set false"]);
  });

  it("says under the switch that a lighter noise suppression runs when the core says so", async () => {
    await open();
    expect(host.querySelector(".sound-noise-note")).toBeNull();

    await level({ noise: "The strong noise suppression did not start, so the light one runs." });

    expect(host.querySelector(".sound-noise-note")?.textContent).toBe(
      "The strong noise suppression did not start, so the light one runs.",
    );
  });

  it("plays the test sound and shows what the core says about it", async () => {
    fake.state.test = {
      ok: true,
      value: "The chosen speaker is not connected.",
    };
    await open();

    await act(async () => playButton()?.click());

    expect(callsOf("sound_test")).toEqual(["sound_test"]);
    expect(host.querySelector(".sound-played")?.textContent).toBe(
      "The chosen speaker is not connected.",
    );
  });

  it("shows only the level while a call goes on, with no button of the test sound", async () => {
    await open();
    expect(playButton()).toBeDefined();

    await told({
      kind: "call",
      call: {
        kind: "talking",
        person: BOB,
        name: "Bob",
        since: 0,
        muted: false,
        line: "Good connection, direct",
        trouble: null,
        delay: null,
        microphone: null,
        devices: null,
      },
    });
    await level({ level: 0.7, in_call: true });

    expect(playButton()).toBeUndefined();
    expect(meter()?.value).toBeCloseTo(0.7);
    expect(callsOf("sound_test")).toEqual([]);
  });

  it("shows the state of the connection in the right column", async () => {
    await open();
    await told({ kind: "node", state: "online", message: null });

    const columns = host.querySelectorAll(".sound-column");
    expect(columns).toHaveLength(2);
    const heads = [...(columns[1]?.querySelectorAll(".sound-head") ?? [])];
    expect(heads.map((head) => head.textContent)).toEqual(["Sounds of the app", "Connection"]);
    expect(columns[1]?.querySelector(".node-state")).not.toBeNull();
    expect(columns[0]?.querySelectorAll(".sound-head")).toHaveLength(1);
  });
});

describe("the sounds of the app on the Sound tab", () => {
  const rows = () => [...host.querySelectorAll(".sounds-row")];
  const switchOf = (row: Element) => row.querySelector('input[role="switch"]') as HTMLInputElement;
  const listenOf = (row: Element) => row.querySelector("button");
  const talking: AppEvent = {
    kind: "call",
    call: {
      kind: "talking",
      person: BOB,
      name: "Bob",
      since: 0,
      muted: false,
      line: "Good connection, direct",
      trouble: null,
      delay: null,
      microphone: null,
      devices: null,
    },
  };

  it("has three rows above the connection, each a switch and a button, with the ring and the tone of waiting on", async () => {
    await open();
    const part = host.querySelectorAll(".sound-column")[1]?.querySelector("section");

    expect(part?.getAttribute("aria-label")).toBe("Sounds of the app");
    expect(rows().map((row) => row.querySelector("label")?.textContent)).toEqual([
      "A friend calls you",
      "You call and wait for the answer",
      "A call ends",
    ]);
    expect(rows().map((row) => switchOf(row).checked)).toEqual([true, true, false]);
    expect(rows().map((row) => listenOf(row)?.textContent)).toEqual(["Listen", "Listen", "Listen"]);
    expect(rows().map((row) => listenOf(row)?.getAttribute("aria-label"))).toEqual([
      "Listen: A friend calls you",
      "Listen: You call and wait for the answer",
      "Listen: A call ends",
    ]);
  });

  it("turns one sound off and another on, and shows what the bridge stored", async () => {
    await open();

    await act(async () => switchOf(rows()[0] as Element).click());
    await act(async () => switchOf(rows()[2] as Element).click());

    expect(callsOf("sounds_set")).toEqual(["sounds_set ring false", "sounds_set ended true"]);
    expect(rows().map((row) => switchOf(row).checked)).toEqual([false, true, true]);
  });

  it("plays the sound of a row one time with Listen, and shows what the core says about it", async () => {
    fake.state.listened = { ok: true, value: "The chosen speaker is not connected." };
    await open();

    await act(async () => listenOf(rows()[1] as Element)?.click());

    expect(callsOf("sounds_listen")).toEqual(["sounds_listen waiting"]);
    expect(host.querySelector(".sounds-listened")?.textContent).toBe(
      "The chosen speaker is not connected.",
    );
    expect(rows().map((row) => switchOf(row).checked)).toEqual([true, true, false]);
  });

  it("has no Listen while a call goes on, and keeps the switches", async () => {
    await open();

    await told(talking);

    expect(rows()).toHaveLength(3);
    expect(rows().map((row) => listenOf(row))).toEqual([null, null, null]);
    expect(rows().map((row) => switchOf(row).disabled)).toEqual([false, false, false]);
    expect(callsOf("sounds_listen")).toEqual([]);
  });
});

describe("the numbers of a call on the Sound tab", () => {
  const numbersSwitch = () =>
    host.querySelector('.sound-switch input[role="switch"]') as HTMLInputElement;
  const copyButton = () =>
    [...host.querySelectorAll("button")].find(
      (found) => found.textContent === "Copy the numbers of the last call",
    );

  beforeEach(() => {
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: (text: string) => {
          fake.state.copied.push(text);
          return Promise.resolve();
        },
      },
    });
  });

  it("has a switch in the connection column that is off, and turns the numbers on and off", async () => {
    await open();
    const column = host.querySelectorAll(".sound-column")[1];

    expect(column?.contains(numbersSwitch())).toBe(true);
    expect(numbersSwitch().closest("label")?.textContent).toBe("Show the numbers of a call");
    expect(numbersSwitch().checked).toBe(false);

    await act(async () => numbersSwitch().click());
    expect(numbersSwitch().checked).toBe(true);
    await act(async () => numbersSwitch().click());

    expect(numbersSwitch().checked).toBe(false);
    expect(callsOf("numbers_set")).toEqual(["numbers_set true", "numbers_set false"]);
  });

  it("copies the text of the last call under the switch and says so", async () => {
    await open();
    const after = numbersSwitch().compareDocumentPosition(copyButton() as Node);
    expect(after & Node.DOCUMENT_POSITION_FOLLOWING).not.toBe(0);

    await act(async () => copyButton()?.click());

    expect(fake.state.copied).toEqual(["The Net 0.1.0, linux x86_64\nCall: 12 s"]);
    expect(host.querySelector(".sound-copied")?.textContent).toBe(
      "The numbers are on the clipboard.",
    );
  });

  it("copies nothing and shows the sentence of the core when no call was made", async () => {
    fake.state.text = {
      ok: false,
      text: "No call was made since the app started.",
    };
    await open();

    await act(async () => copyButton()?.click());

    expect(fake.state.copied).toEqual([]);
    expect(host.querySelector(".sound-copied")?.textContent).toBe(
      "No call was made since the app started.",
    );
  });
});

describe("the line of a call", () => {
  it("says in one sentence that a chosen device is not there", async () => {
    await act(async () => root.render(<App />));

    await told({
      kind: "call",
      call: {
        kind: "talking",
        person: BOB,
        name: "Bob",
        since: 0,
        muted: false,
        line: "Good connection, direct",
        trouble: null,
        delay: null,
        microphone: null,
        devices: "The chosen microphone is not connected.",
      },
    });

    expect(host.querySelector(".call-bar .call-note")?.textContent).toBe(
      "The chosen microphone is not connected.",
    );
  });
});
