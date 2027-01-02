// @vitest-environment jsdom
import { act } from "react";
import { type Root, createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type {
  AppEvent,
  AssistantView,
  IdentityState,
  ModelRow,
  ModelRowState,
  Services,
  TalkView,
  Told,
  TrialView,
} from "./bridge";

type Fake = {
  view: AssistantView;
  onEvent: (event: AppEvent) => void;
  calls: string[];
  asked: ((done: Told<TrialView>) => void) | null;
  copied: string[];
  talk: TalkView;
  answers: Record<string, string>;
  said: (() => void) | null;
  hold: boolean;
};

const fake = vi.hoisted(() => ({ state: {} as Fake }));

const PERSON = "tnp_abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst";
const NODE = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";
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
const CONSENT = {
  source: "The file of a model comes from Hugging Face, another party.",
  hosts: ["huggingface.co", "cdn.hf.co"],
  sees: [
    "The internet address of this machine.",
    "Which file this machine fetches, and when.",
  ],
  cannot_see: ["Who you are."],
  after: "After the download the model works without any network.",
  asked_once: "The answer is stored on this device. The app asks one time.",
};

const row = (
  id: string,
  name: string,
  state: ModelRowState,
  more: Partial<ModelRow>,
): ModelRow => ({
  id,
  name,
  size: "File: 639 MB. Memory: about 800 MB.",
  good_for: `${name} is good for a test.`,
  licence: "Apache-2.0",
  fit: null,
  recommended: false,
  state,
  path: `/home/a/.thenet-models/${id}.gguf`,
  ...more,
});

const viewOf = (
  states: ModelRowState[],
  more: Partial<AssistantView> = {},
): AssistantView => ({
  machine: "This machine has 16 GB of memory and 8 processor cores.",
  consent: null,
  models: [
    row("small", "Small", states[0] ?? { kind: "absent" }, {}),
    row("middle", "Middle", states[1] ?? { kind: "absent" }, {
      fit: "Recommended for this machine.",
      recommended: true,
    }),
    row("large", "Large", states[2] ?? { kind: "absent" }, {
      fit: "Too large for this machine. It can be very slow.",
    }),
  ],
  note: null,
  request: "Say in two sentences why the sky is blue.",
  running: null,
  ...more,
});

vi.mock("./bridge", () => {
  const told = <T,>(value: T) => Promise.resolve({ ok: true as const, value });
  const call = (name: string) => fake.state.calls.push(name);
  const set = (id: string, state: ModelRowState) => {
    fake.state.view = {
      ...fake.state.view,
      models: fake.state.view.models.map((model) =>
        model.id === id ? { ...model, state } : model,
      ),
    };
    return told(fake.state.view);
  };
  return {
    refusalOf: (error: unknown) => ({ kind: "core", message: String(error) }),
    loadIdentity: () => Promise.resolve(IDENTITY),
    loadServices: () => told(SERVICES),
    setServices: () => told(SERVICES),
    nameHint: () => told("desk"),
    devicesProbe: () => told({ at: 0, devices: [] }),
    friendsList: () => told([]),
    listen: (onEvent: (event: AppEvent) => void) => {
      fake.state.onEvent = onEvent;
    },
    assistantView: () => told(fake.state.talk),
    assistantSay: (words: string) => {
      call(`assistant_say ${words}`);
      const answer = fake.state.answers[words];
      if (answer === undefined) {
        return Promise.resolve({
          ok: false as const,
          text: "The assistant did not run.",
        });
      }
      fake.state.talk = {
        ...fake.state.talk,
        turns: [...fake.state.talk.turns, { said: words, answer }],
      };
      if (!fake.state.hold) {
        return told(fake.state.talk);
      }
      return new Promise<Told<TalkView>>((done) => {
        fake.state.said = () => done({ ok: true, value: fake.state.talk });
      });
    },
    modelView: () => {
      call("model_view");
      return told(fake.state.view);
    },
    modelAllow: () => {
      call("model_allow");
      fake.state.view = { ...fake.state.view, consent: null };
      return told(fake.state.view);
    },
    modelDownload: (id: string) => {
      call(`model_download ${id}`);
      return set(id, {
        kind: "downloading",
        line: "0 kB of 639 MB, 0 %, 0 kB per second",
        percent: 0,
      });
    },
    modelPause: () => {
      call("model_pause");
      return set("small", {
        kind: "part",
        line: "160 MB of 639 MB, 25 %",
        percent: 25,
      });
    },
    modelCancel: (id: string) => {
      call(`model_cancel ${id}`);
      return set(id, { kind: "absent" });
    },
    modelDelete: (id: string) => {
      call(`model_delete ${id}`);
      fake.state.view = {
        ...fake.state.view,
        note: "The model was deleted from this machine.",
      };
      return set(id, { kind: "absent" });
    },
    modelAsk: (id: string, request: string) => {
      call(`model_ask ${id} ${request}`);
      return new Promise<Told<TrialView>>((done) => {
        fake.state.asked = done;
      });
    },
    modelClose: () => {
      call("model_close");
      return told(null);
    },
  };
});

import { App } from "./App";

let host: HTMLElement;
let root: Root;

beforeEach(() => {
  (
    globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }
  ).IS_REACT_ACT_ENVIRONMENT = true;
  fake.state = {
    view: viewOf([]),
    onEvent: () => undefined,
    calls: [],
    asked: null,
    copied: [],
    talk: { label: "Ask the assistant", example: "call Igor", turns: [] },
    answers: {
      "call Igor": "Igor answered the ping. The call starts.",
      "call an": "Which one: Anna, Andrey? Write the name in full.",
      "ping Anna": "Anna: No answer.",
    },
    said: null,
    hold: false,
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
});

const tabs = () =>
  [...host.querySelectorAll('[role="tab"]')] as HTMLButtonElement[];
const tab = (name: string) =>
  tabs().find((found) => found.textContent === name);
const rows = () => [...host.querySelectorAll(".model")] as HTMLElement[];
const rowAt = (place: number) => rows()[place] as HTMLElement;
const button = (name: string, within: ParentNode = host) =>
  [...within.querySelectorAll("button")].find(
    (found) =>
      found.textContent === name || found.getAttribute("aria-label") === name,
  );
const text = (selector: string) =>
  host.querySelector(selector)?.textContent ?? null;
const callsOf = (prefix: string) =>
  fake.state.calls.filter((call) => call.startsWith(prefix));

async function told(event: AppEvent): Promise<void> {
  await act(async () => fake.state.onEvent(event));
}

async function open(): Promise<void> {
  await act(async () => root.render(<App />));
  await act(async () => tab("Assistant")?.click());
}

async function click(found: HTMLElement | undefined): Promise<void> {
  expect(found).toBeDefined();
  await act(async () => found?.click());
}

describe("the Assistant tab", () => {
  it("is the fourth tab and shows the machine and the three models", async () => {
    await act(async () => root.render(<App />));

    expect(tabs().map((found) => found.textContent)).toEqual([
      "Devices",
      "Friends",
      "Sound",
      "Assistant",
    ]);

    await act(async () => tab("Assistant")?.click());

    expect(text(".step-title")).toBe("A model on this machine");
    expect(text(".assistant-machine")).toBe(
      "This machine has 16 GB of memory and 8 processor cores.",
    );
    expect(
      rows().map((found) => found.querySelector("strong")?.textContent),
    ).toEqual(["Small", "Middle", "Large"]);
    expect(rowAt(0).textContent).toContain("Small is good for a test.");
    expect(rowAt(0).textContent).toContain(
      "File: 639 MB. Memory: about 800 MB.",
    );
    expect(rowAt(0).textContent).toContain("Licence: Apache-2.0");
  });

  it("marks the recommended model and the one that is too large, and both can be chosen", async () => {
    await open();

    expect(rowAt(0).querySelector(".model-fit")).toBeNull();
    expect(rowAt(1).querySelector(".model-fit.recommended")?.textContent).toBe(
      "Recommended for this machine.",
    );
    expect(rowAt(2).querySelector(".model-fit")?.textContent).toBe(
      "Too large for this machine. It can be very slow.",
    );
    expect(button("Download Middle")?.disabled).toBe(false);
    expect(button("Download Large")?.disabled).toBe(false);
  });

  it("asks before the first download, names both hosts, and lets no download start before", async () => {
    fake.state.view = viewOf([], { consent: CONSENT });
    await open();

    const consent = host.querySelector(".assistant-consent");
    expect(consent?.textContent).toContain("Hosts: huggingface.co, cdn.hf.co");
    expect(consent?.textContent).toContain(
      "Which file this machine fetches, and when.",
    );
    expect(consent?.textContent).toContain("works without any network");
    expect(consent?.textContent).toContain("The app asks one time.");
    expect(button("Download Small")?.disabled).toBe(true);

    await click(button("Allow the download"));

    expect(callsOf("model_allow")).toHaveLength(1);
    expect(host.querySelector(".assistant-consent")).toBeNull();
    expect(button("Download Small")?.disabled).toBe(false);
  });

  it("shows a download with its bar, its line, a pause and a cancel", async () => {
    await open();
    await click(button("Download Small"));

    expect(callsOf("model_download")).toEqual(["model_download small"]);
    const bar = () => rowAt(0).querySelector("progress");
    expect(bar()?.getAttribute("aria-label")).toBe("Download of Small");
    expect(bar()?.value).toBe(0);

    await told({
      kind: "model_progress",
      id: "small",
      line: "160 MB of 639 MB, 25 %, 3 MB per second",
      percent: 25,
    });

    expect(bar()?.value).toBe(25);
    expect(rowAt(0).textContent).toContain(
      "160 MB of 639 MB, 25 %, 3 MB per second",
    );
    expect(button("Pause", rowAt(0))).toBeDefined();
    expect(button("Cancel the download of Small")).toBeDefined();
    expect(rowAt(1).querySelector("progress")).toBeNull();
  });

  it("keeps the part of a paused download and continues it", async () => {
    await open();
    await click(button("Download Small"));
    await click(button("Pause", rowAt(0)));

    expect(callsOf("model_pause")).toHaveLength(1);
    expect(rowAt(0).textContent).toContain("160 MB of 639 MB, 25 %");
    expect(rowAt(0).querySelector("progress")?.value).toBe(25);

    await click(button("Continue", rowAt(0)));

    expect(callsOf("model_download")).toHaveLength(2);
    expect(button("Pause", rowAt(0))).toBeDefined();
  });

  it("shows a part that an earlier run of the app left, and cancels it", async () => {
    fake.state.view = viewOf([
      { kind: "part", line: "500 MB of 639 MB, 78 %", percent: 78 },
    ]);
    await open();

    expect(button("Continue", rowAt(0))).toBeDefined();

    await click(button("Cancel the download of Small"));

    expect(callsOf("model_cancel")).toEqual(["model_cancel small"]);
    expect(button("Download Small")).toBeDefined();
  });

  it("says that the file is checked, then shows the model with its path", async () => {
    fake.state.view = viewOf([
      {
        kind: "checking",
        line: "The app checks that the file is the file of its list.",
      },
    ]);
    await open();

    expect(rowAt(0).textContent).toContain(
      "The app checks that the file is the file of its list.",
    );
    expect(button("Download Small")).toBeUndefined();

    fake.state.view = viewOf([{ kind: "there" }]);
    await told({ kind: "model" });

    expect(rowAt(0).querySelector(".model-path")?.textContent).toBe(
      "/home/a/.thenet-models/small.gguf",
    );
    expect(button("Delete the model Small")).toBeDefined();
  });

  it("copies the path of the model file", async () => {
    fake.state.view = viewOf([{ kind: "there" }]);
    await open();

    await click(button("Copy the path", rowAt(0)));

    expect(fake.state.copied).toEqual(["/home/a/.thenet-models/small.gguf"]);
    expect(text(".model-copied")).toBe("The path is copied.");
  });

  it("says what the core says after a change, for example a file with a wrong hash", async () => {
    await open();
    await click(button("Download Small"));

    fake.state.view = viewOf([], {
      note: "The file is not the file of the list: its SHA-256 is different. It was deleted.",
    });
    await told({ kind: "model" });

    expect(text(".assistant-note")).toBe(
      "The file is not the file of the list: its SHA-256 is different. It was deleted.",
    );
    expect(rowAt(0).querySelector("progress")).toBeNull();
    expect(button("Download Small")).toBeDefined();
  });

  it("has no trial without a model, and a trial with the request already in the field", async () => {
    await open();

    expect(host.querySelector(".assistant-trial")).toBeNull();

    fake.state.view = viewOf([{ kind: "there" }]);
    await told({ kind: "model" });

    expect(host.querySelector("textarea")?.value).toBe(
      "Say in two sentences why the sky is blue.",
    );
    expect(host.querySelector("select")).toBeNull();
    expect(button("Ask the model")?.disabled).toBe(false);
  });

  it("streams the answer and then shows the three numbers", async () => {
    fake.state.view = viewOf([{ kind: "there" }]);
    await open();
    await click(button("Ask the model"));

    expect(callsOf("model_ask")).toEqual([
      "model_ask small Say in two sentences why the sky is blue.",
    ]);
    expect(button("Ask the model")?.disabled).toBe(true);

    await told({ kind: "model_piece", text: "The sky" });
    await told({ kind: "model_piece", text: " is blue" });

    expect(text(".trial-answer")).toBe("The sky is blue");
    expect(host.querySelector(".trial-numbers")).toBeNull();

    await act(async () =>
      fake.state.asked?.({
        ok: true,
        value: {
          answer: "The sky is blue.",
          numbers: [
            { label: "Load time", value: "0.1 s" },
            { label: "Memory of the engine", value: "678 MB" },
            { label: "Speed", value: "81.3 tokens per second" },
          ],
        },
      }),
    );

    expect(text(".trial-answer")).toBe("The sky is blue.");
    expect(
      [...host.querySelectorAll(".trial-numbers div")].map(
        (found) => found.textContent,
      ),
    ).toEqual([
      "Load time0.1 s",
      "Memory of the engine678 MB",
      "Speed81.3 tokens per second",
    ]);
    expect(button("Ask the model")?.disabled).toBe(false);
  });

  it("lets the person choose the model of the trial when two are there", async () => {
    fake.state.view = viewOf([{ kind: "there" }, { kind: "there" }]);
    await open();
    const select = host.querySelector("select") as HTMLSelectElement;

    expect([...select.options].map((option) => option.textContent)).toEqual([
      "Small",
      "Middle",
    ]);

    await act(async () => {
      select.value = "middle";
      select.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await click(button("Ask the model"));

    expect(callsOf("model_ask")[0]).toContain("model_ask middle ");
  });

  it("says that the model stopped when the engine dies, and the tab stays", async () => {
    fake.state.view = viewOf([{ kind: "there" }], { running: "small" });
    await open();
    await click(button("Ask the model"));
    await told({ kind: "model_piece", text: "The sky" });

    fake.state.view = viewOf([{ kind: "there" }], {
      note: "The model stopped. The rest of the app goes on.",
    });
    await act(async () =>
      fake.state.asked?.({
        ok: false,
        text: "The model stopped. The rest of the app goes on.",
      }),
    );
    await told({ kind: "model" });

    expect(text(".assistant-note")).toBe(
      "The model stopped. The rest of the app goes on.",
    );
    expect(text('[role="alert"]')).toBe(
      "The model stopped. The rest of the app goes on.",
    );
    expect(text(".step-title")).toBe("A model on this machine");
    expect(button("Ask the model")?.disabled).toBe(false);
  });

  it("deletes the model and says so", async () => {
    fake.state.view = viewOf([{ kind: "there" }]);
    await open();

    await click(button("Delete the model Small"));

    expect(callsOf("model_delete")).toEqual(["model_delete small"]);
    expect(text(".assistant-note")).toBe(
      "The model was deleted from this machine.",
    );
    expect(host.querySelector(".assistant-trial")).toBeNull();
    expect(button("Download Small")).toBeDefined();
  });

  it("stops the engine when the person leaves the tab, and not before", async () => {
    await open();
    await told({ kind: "node", state: "online", message: null });

    expect(callsOf("model_close")).toHaveLength(0);

    await act(async () => tab("Devices")?.click());

    expect(callsOf("model_close")).toHaveLength(1);
    expect(host.querySelector(".assistant")).toBeNull();
  });

  const field = () => host.querySelector(".talk-words") as HTMLInputElement;
  const turns = () =>
    [...host.querySelectorAll(".talk-turn")].map((turn) => [
      turn.querySelector(".talk-said")?.textContent,
      turn.querySelector(".talk-answer")?.textContent,
    ]);

  async function say(words: string): Promise<void> {
    const setter = Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      "value",
    )?.set;
    await act(async () => {
      setter?.call(field(), words);
      field().dispatchEvent(new Event("input", { bubbles: true }));
    });
    await click(button("Send"));
  }

  it("has a field and a button above the part of the model, and no exchange at first", async () => {
    await open();

    expect(field().getAttribute("aria-label")).toBe("Ask the assistant");
    expect(field().placeholder).toBe("call Igor");
    expect(button("Send")?.disabled).toBe(true);
    expect(host.querySelector(".talk-turns")).toBeNull();
    const talk = host.querySelector(".assistant-talk") as HTMLElement;
    const model = host.querySelector(".assistant") as HTMLElement;
    expect(
      talk.compareDocumentPosition(model) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).not.toBe(0);
  });

  it("shows the words of the person and the answer of the assistant, in their order", async () => {
    await open();

    await say("call Igor");
    await say("ping Anna");

    expect(callsOf("assistant_say")).toEqual([
      "assistant_say call Igor",
      "assistant_say ping Anna",
    ]);
    expect(turns()).toEqual([
      ["call Igor", "Igor answered the ping. The call starts."],
      ["ping Anna", "Anna: No answer."],
    ]);
    expect(field().value).toBe("");
  });

  it("shows the question which one with the names, and the next request is a new one", async () => {
    await open();

    await say("call an");
    await say("ping Anna");

    expect(turns()).toEqual([
      ["call an", "Which one: Anna, Andrey? Write the name in full."],
      ["ping Anna", "Anna: No answer."],
    ]);
  });

  it("shows the words at once and takes no second request while the first one runs", async () => {
    fake.state.hold = true;
    await open();

    await say("call Igor");

    expect(turns()).toEqual([["call Igor", "…"]]);
    expect(button("Send")?.disabled).toBe(true);
    await act(async () => fake.state.said?.());
    expect(turns()).toEqual([
      ["call Igor", "Igor answered the ping. The call starts."],
    ]);
  });

  it("works with no model on the machine and before the consent of the download", async () => {
    fake.state.view = viewOf([], { consent: CONSENT });
    await open();

    expect(rows().every((found) => button("Download", found)?.disabled)).toBe(
      true,
    );
    await say("call Igor");

    expect(turns()).toEqual([
      ["call Igor", "Igor answered the ping. The call starts."],
    ]);
    expect(callsOf("model_download")).toEqual([]);
    expect(callsOf("model_ask")).toEqual([]);
  });

  it("keeps the exchange of the bridge when the person leaves the tab and comes back", async () => {
    await open();
    await say("call Igor");

    await click(tab("Devices"));
    await click(tab("Assistant"));

    expect(turns()).toEqual([
      ["call Igor", "Igor answered the ping. The call starts."],
    ]);
  });

  it("says so when the request did not reach the assistant", async () => {
    await open();

    await say("something else");

    expect(text(".assistant-talk .problem")).toBe("The assistant did not run.");
    expect(turns()).toEqual([]);
  });
});
