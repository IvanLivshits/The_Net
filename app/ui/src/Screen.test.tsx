import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import type { Device, IdentityState, Probed, Protection } from "./bridge";
import { Key, StateLine } from "./Identity";
import { CodeStep, FinishStep, InviteFieldStep, Join } from "./Join";
import { AskStep, InviteStep, Pair, PairedStep, QrCode, RequestStep } from "./Pair";
import { Plant } from "./Plant";
import { Remove, RemoveStep, Reset, ResetStep } from "./Remove";
import { DRAWINGS, drawingFor } from "./roots/drawings";
import { Screen } from "./Screen";
import {
  FailedStep,
  NameStep,
  PassphraseStep,
  PhraseStep,
  PlantingStep,
  RepeatStep,
  spread,
} from "./Steps";
import { TEXT } from "./wording";

const PERSON = "tnp_abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst";
const NODE = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";
const WORDS = ["abacus", "abdomen", "abide", "ablaze", "able", "abnormal", "abrasive"];
const PROTECTION: Protection = {
  mode: "phrase",
  restores: "phrase",
  threshold: null,
  rotations_left: 16,
  checked_days: 0,
  warnings: [],
};
const nothing = () => undefined;

const OTHER = "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9";
const OWN: Device = { node: NODE, name: "desk", role: "full", own: true };
const TABLET: Device = { node: OTHER, name: "kitchen tablet", role: "limited", own: false };
const INVITE = {
  text: "tni_ahfj-hlax-aumh-a4ow",
  qr: { size: 49, path: "M4 4h7v1h-7z" },
  minutes: 10,
};

function present(change: Partial<Extract<IdentityState, { state: "present" }>> = {}): IdentityState {
  return {
    state: "present",
    person: PERSON,
    node: NODE,
    name: "desk",
    role: "full",
    root: true,
    proved: true,
    devices: [OWN],
    protection: PROTECTION,
    after_removal: null,
    ...change,
  };
}

function shown(html: string): string | undefined {
  return DRAWINGS.find((drawing) => html.includes(drawing.path.slice(0, 200)))?.name;
}

function below(html: string): string {
  return html.slice(html.indexOf('<section class="below'));
}

describe("the first window", () => {
  it("shows the mark, the line under it and the roots in every state", () => {
    const states: (IdentityState | null)[] = [
      null,
      { state: "none" },
      present(),
      { state: "unreadable", message: "broken" },
    ];

    for (const identity of states) {
      const html = renderToStaticMarkup(<Screen identity={identity} />);

      expect(html).toContain(">THE NET</h1>");
      expect(html).toContain("Private device-to-device network");
      expect(html).toContain('class="ground"');
      expect(html.match(/<circle /g)).toHaveLength(1);
    }
  });

  it("offers the three actions when there is no identity, and says when restoring comes", () => {
    const html = renderToStaticMarkup(<Screen identity={{ state: "none" }} />);

    expect(html.match(/<button /g)).toHaveLength(3);
    expect(html.match(/class="button filled"/g)).toHaveLength(1);
    expect(html.indexOf(TEXT.plant)).toBeLessThan(html.indexOf(TEXT.grow));
    expect(html.indexOf(TEXT.grow)).toBeLessThan(html.indexOf(TEXT.join));
    expect(html).toContain(TEXT.growLater);
    expect(shown(html)).toBe("roots-03");
  });

  it("offers nothing before the bridge answers", () => {
    const html = renderToStaticMarkup(<Screen identity={null} />);

    expect(html).not.toContain("<button");
    expect(html).not.toContain("<dl");
  });

  it("shows the message of the core when the identity is unreadable", () => {
    const html = renderToStaticMarkup(
      <Screen identity={{ state: "unreadable", message: "a rotation is in progress" }} />,
    );

    expect(html).toContain("a rotation is in progress");
    expect(html).not.toContain("<button");
  });

  it("keeps the roots in one box of the same size for every drawing", () => {
    const people = ["tnp_a", "tnp_b", "tnp_c", "tnp_d", "tnp_e", "tnp_f", "tnp_g", "tnp_h"];
    const names = new Set<string | undefined>();

    for (const person of people) {
      const html = renderToStaticMarkup(<Screen identity={present({ person })} />);

      names.add(shown(html));
      expect(html).toContain('width="500" height="306"');
    }
    expect(names.size).toBeGreaterThan(1);
  });

  it("lets the roots grow in only after planting", () => {
    expect(renderToStaticMarkup(<Screen identity={present()} />)).not.toContain("growing");
    expect(renderToStaticMarkup(<Screen identity={present()} grown />)).toContain('class="roots growing"');
  });
});

describe("the screen of an identity", () => {
  it("shows the person, the name of this device and its key, all short", () => {
    const html = renderToStaticMarkup(<Screen identity={present()} />);
    const drawing = drawingFor(PERSON);

    expect(html).toContain("tnp_abcd…qrst");
    expect(html).toContain("bf58…b48a");
    expect(html).toContain(">desk<");
    expect(html).not.toContain(NODE);
    expect(html).not.toContain(PERSON);
    expect(shown(html)).toBe(drawing.name);
    expect(html).toContain(`cx="${drawing.tips[0]?.x}" cy="${drawing.tips[0]?.y}"`);
  });

  it("shows the whole key as text that can be selected once it is open", () => {
    const short = renderToStaticMarkup(<Key value={NODE} />);
    const whole = renderToStaticMarkup(<Key value={NODE} open />);

    expect(short).toMatch(/^<button [^>]*class="key short"/);
    expect(whole).toBe(`<span class="key whole">${NODE}</span>`);
  });

  it("says that a machine with the root keys and no proof is not yet a device, and offers to finish", () => {
    const html = renderToStaticMarkup(
      <Screen
        identity={present({ node: null, name: null, role: null, proved: false, devices: [] })}
        node={{ state: "stopped", message: null }}
      />,
    );

    expect(html).toContain(TEXT.finishNotice);
    expect(html).toContain(`>${TEXT.finishTitle}</button>`);
    expect(html).not.toContain(TEXT.addDevice);
    expect(html).not.toContain('class="node-state');
    expect(html.match(/<circle /g)).toHaveLength(1);
  });

  it("lists the devices of the root machine, this device first, and gives each a dot", () => {
    const html = renderToStaticMarkup(
      <Screen identity={present({ devices: [OWN, TABLET] })} node={{ state: "online", message: null }} />,
    );
    const drawing = drawingFor(PERSON);

    expect(html.indexOf(">desk<")).toBeLessThan(html.indexOf(">kitchen tablet<"));
    expect(html).toContain("full, this device");
    expect(html).toContain(">limited<");
    expect(html).toContain("0a1b…e8f9");
    expect(html).toContain(`>${TEXT.addDevice}</button>`);
    expect(html.match(/<circle /g)).toHaveLength(2);
    expect(html).toContain(`cx="${drawing.tips[1]?.x}" cy="${drawing.tips[1]?.y}"`);
    expect(html).toContain("Online");
  });

  it("shows for each other device what the last check found, when it ran, and a way to remove it", () => {
    const phone: Device = { node: `${OTHER}1`, name: "phone", role: "full", own: false };
    const probed: Probed = {
      at: 1_780_000_000,
      devices: [
        { node: OTHER, online: true, route: "direct", ms: 12, text: "Online, direct, 12 ms." },
        { node: phone.node, online: false, route: null, ms: null, text: "Did not answer." },
      ],
    };
    const html = renderToStaticMarkup(
      <Screen
        identity={present({ devices: [OWN, TABLET, phone] })}
        node={{ state: "online", message: null }}
        checking={{ busy: false, probed }}
      />,
    );

    expect(html).toContain('<span class="reach online">Online, direct, 12 ms.</span>');
    expect(html).toContain('<span class="reach">Did not answer.</span>');
    expect(html).toMatch(/Checked at \d\d:\d\d</);
    expect(html).toContain(`>${TEXT.checkAgain}</button>`);
    expect(html.match(/>Remove…<\/button>/g)).toHaveLength(2);
    expect(html.match(/<circle [^>]*class="device"/g)).toHaveLength(1);
    expect(html.match(/<circle [^>]*class="device other"/g)).toHaveLength(1);
    expect(html.match(/<circle [^>]*class="device other silent"/g)).toHaveLength(1);
  });

  it("says that a check runs or did not run yet, and draws those devices as empty dots", () => {
    const at = (checking: { busy: boolean; probed: Probed | null }) =>
      renderToStaticMarkup(
        <Screen identity={present({ devices: [OWN, TABLET] })} checking={checking} />,
      );

    const before = at({ busy: false, probed: null });
    const during = at({ busy: true, probed: null });

    expect(before.match(new RegExp(TEXT.notChecked, "g"))).toHaveLength(2);
    expect(before).toContain('class="device other silent"');
    expect(during.match(new RegExp(`>${TEXT.checking}<`, "g"))).toHaveLength(2);
    expect(during).toMatch(/<button [^>]*disabled=""[^>]*>Check again</);
    expect(renderToStaticMarkup(<Screen identity={present()} />)).not.toContain(TEXT.checkAgain);
  });

  it("tells a removed device what happened and offers only the reset", () => {
    const html = below(
      renderToStaticMarkup(
        <Screen
          identity={present({ root: false, devices: [], protection: null })}
          node={{ state: "removed", message: null }}
        />,
      ),
    );

    expect(html).toContain("This device was removed from your identity");
    expect(html).toContain(`>${TEXT.reset}</button>`);
    expect(html).not.toContain(TEXT.notRoot);
    expect(html).not.toContain(TEXT.person);
  });

  it("offers the reset on a healthy device without the root keys, and never on the root machine", () => {
    const device = renderToStaticMarkup(
      <Screen
        identity={present({ root: false, devices: [], protection: null })}
        node={{ state: "online", message: null }}
      />,
    );
    const root = renderToStaticMarkup(
      <Screen
        identity={present({ devices: [OWN, TABLET] })}
        node={{ state: "removed", message: null }}
      />,
    );

    expect(device).toContain(`>${TEXT.reset}…</button>`);
    expect(root).not.toContain(TEXT.reset);
    expect(root).not.toContain(TEXT.removedTitle);
  });

  it("gives a dot to the first seven devices only", () => {
    const many = Array.from({ length: 9 }, (_, i) => ({ ...TABLET, node: `${OTHER}${i}`, name: `d${i}` }));
    const html = renderToStaticMarkup(<Screen identity={present({ devices: [OWN, ...many] })} />);

    expect(html.match(/<circle /g)).toHaveLength(7);
    expect(html.match(/class="device-row"/g)).toHaveLength(10);
  });

  it("shows a device without the root keys with its name, role and key, and says where the rest is", () => {
    const html = renderToStaticMarkup(
      <Screen
        identity={present({ root: false, devices: [], protection: null, name: "kitchen tablet" })}
        node={{ state: "local", message: null }}
      />,
    );

    expect(html).toContain(">kitchen tablet<");
    expect(html).toContain(">full<");
    expect(html).toContain("bf58…b48a");
    expect(html).toContain(TEXT.notRoot);
    expect(html).toContain("Local mode");
    expect(html).not.toContain(TEXT.addDevice);
    expect(html).not.toContain(TEXT.restoredBy);
    expect(html.match(/<circle /g)).toHaveLength(1);
  });

  it("shows the state of the node as one quiet line", () => {
    const line = (state: Parameters<typeof StateLine>[0]["node"]["state"], message: string | null = null) =>
      renderToStaticMarkup(<StateLine node={{ state, message }} />);

    expect(line("online")).toContain('class="node-state online"');
    expect(line("offline")).toContain("Offline: no relay answered");
    expect(line("starting")).toContain("Starting");
    expect(line("failed", "This device is revoked.")).toContain(
      "The node did not start. This device is revoked.",
    );
  });

  it("shows what restores the identity, the rotations and the last check of the phrase", () => {
    const html = below(renderToStaticMarkup(<Screen identity={present()} />));

    expect(html).toContain("The recovery phrase");
    expect(html).toContain(">16<");
    expect(html).toContain("Today");
    expect(html).toContain(TEXT.noWarnings);
  });

  it("shows the warnings in the order of the core, each with its sentence and severity", () => {
    const warnings = [
      { severity: "critical", kind: "no_rotations_left", text: "The key log is full." },
      { severity: "warning", kind: "next_key_stored", text: "The next root key lies next to it." },
      { severity: "info", kind: "phrase_not_checked", text: "You last typed it 120 days ago." },
    ] as const;
    const html = below(
      renderToStaticMarkup(
        <Screen identity={present({ protection: { ...PROTECTION, mode: "stored", warnings: [...warnings] } })} />,
      ),
    );
    const places = warnings.map((warning) => html.indexOf(warning.text));

    expect(places.every((place) => place > 0)).toBe(true);
    expect(places).toEqual([...places].sort((a, b) => a - b));
    expect(html).toContain('class="warning critical"');
    expect(html).toContain("Check the recovery phrase.");
    expect(html).not.toContain(TEXT.noWarnings);
    expect(html).not.toContain(TEXT.phraseChecked);
  });

  it("shows no protection when the status could not be read", () => {
    const html = renderToStaticMarkup(<Screen identity={present({ protection: null })} />);

    expect(html).not.toContain(TEXT.restoredBy);
  });
});

describe("the steps of planting", () => {
  it("ask for the passphrase two times, in fields that hide it", () => {
    const html = renderToStaticMarkup(<PassphraseStep onDone={nothing} onCancel={nothing} />);

    expect(html.match(/type="password"/g)).toHaveLength(2);
    expect(html).toContain(TEXT.passphraseTitle);
    expect(html).not.toContain('role="alert"');
  });

  it("show the refusal of a passphrase", () => {
    const html = renderToStaticMarkup(
      <PassphraseStep
        refusal="the passphrase must have at least 10 characters"
        onDone={nothing}
        onCancel={nothing}
      />,
    );

    expect(html).toContain('role="alert"');
    expect(html).toContain("at least 10 characters");
  });

  it("ask for the name of the device with the hint filled in", () => {
    const html = renderToStaticMarkup(<NameStep hint="desk" onDone={nothing} onCancel={nothing} />);
    const empty = renderToStaticMarkup(<NameStep hint="" onDone={nothing} onCancel={nothing} />);

    expect(html).toContain(TEXT.nameTitle);
    expect(html).toContain('value="desk"');
    expect(empty).toContain('value=""');
  });

  it("show the 7 words with their numbers and what the phrase is, and no way to copy it", () => {
    const html = renderToStaticMarkup(<PhraseStep words={WORDS} onDone={nothing} onCancel={nothing} />);

    WORDS.forEach((word, i) => {
      expect(html).toContain(`<span class="place">${i + 1}</span><span class="word">${word}</span>`);
    });
    for (const fact of [TEXT.phraseOnly, TEXT.phraseThief, TEXT.phraseKeep, TEXT.phraseOnce]) {
      expect(html).toContain(fact);
    }
    expect(html.toLowerCase()).not.toContain("copy");
    expect(html.match(/<button /g)).toHaveLength(2);
  });

  it("show the notice of a wrong repeat above the phrase", () => {
    const html = renderToStaticMarkup(
      <PhraseStep words={WORDS} notice="Word 3 is not the word." onDone={nothing} onCancel={nothing} />,
    );

    expect(html.indexOf("Word 3 is not the word.")).toBeLessThan(html.indexOf("abacus"));
  });

  it("wait for the words before the person can go on", () => {
    const html = renderToStaticMarkup(<PhraseStep words={null} onDone={nothing} onCancel={nothing} />);

    expect(html).toContain("disabled");
    expect(html).not.toContain('class="word"');
  });

  it("ask for all 7 words again and show none of them", () => {
    const html = renderToStaticMarkup(
      <RepeatStep onDone={nothing} onBack={nothing} onCancel={nothing} />,
    );

    expect(html.match(/<input /g)).toHaveLength(7);
    expect(html.match(/spellCheck="false"/gi)).toHaveLength(7);
    for (const word of WORDS) {
      expect(html).not.toContain(word);
    }
    expect(html).toContain(TEXT.back);
  });

  it("put a pasted phrase into the fields word by word", () => {
    const empty = Array.from({ length: 7 }, () => "");

    expect(spread(empty, 0, WORDS.join(" "))).toEqual(WORDS);
    expect(spread(empty, 5, "one two three")).toEqual(["", "", "", "", "", "one", "two"]);
    expect(spread(empty, 2, " abide ")).toEqual(["", "", "abide", "", "", "", ""]);
  });

  it("say that planting takes time, with no button", () => {
    const html = renderToStaticMarkup(<PlantingStep />);

    expect(html).toContain(TEXT.plantingTitle);
    expect(html).not.toContain("<button");
  });

  it("show why planting failed", () => {
    const html = renderToStaticMarkup(<FailedStep message="disk full" onClose={nothing} />);

    expect(html).toContain("disk full");
    expect(html).toContain(TEXT.failedTitle);
  });
});

describe("the steps of adding a device", () => {
  it("ask for the passphrase and the role, with the full role chosen", () => {
    const html = renderToStaticMarkup(<AskStep onDone={nothing} onCancel={nothing} />);

    expect(html.match(/type="password"/g)).toHaveLength(1);
    expect(html.match(/type="radio"/g)).toHaveLength(2);
    expect(html).toMatch(/<input type="radio" name="role" checked="" value="full"\/>/);
    expect(html).toContain(TEXT.roleLimitedWhy);
  });

  it("show the invite as text and as a code, and say that it works once and for how long", () => {
    const html = renderToStaticMarkup(
      <InviteStep invite={INVITE} onCopy={nothing} onCancel={nothing} />,
    );

    expect(html).toContain(`<p class="invite-text">${INVITE.text}</p>`);
    expect(html).toContain("one time, for 10 minutes");
    expect(html).toContain(`>${TEXT.copy}</button>`);
    expect(html).toContain('viewBox="0 0 49 49"');
    expect(html).toContain(TEXT.inviteWaiting);
  });

  it("draw the code black on white in both themes, with the quiet zone inside", () => {
    const html = renderToStaticMarkup(<QrCode qr={INVITE.qr} />);

    expect(html).toContain('<rect width="49" height="49" fill="#ffffff"></rect>');
    expect(html).toContain('<path d="M4 4h7v1h-7z" fill="#000000"></path>');
    expect(html).toContain('shape-rendering="crispEdges"');
  });

  it("say when the copy worked and when it failed", () => {
    const step = (copied: boolean) =>
      renderToStaticMarkup(<InviteStep invite={INVITE} copied={copied} onCopy={nothing} onCancel={nothing} />);

    expect(step(true)).toContain(`>${TEXT.copied}</button>`);
    expect(step(false)).toContain(TEXT.notCopied);
  });

  it("show the 6 digits large with the two answers and the name that the device asked for", () => {
    const html = renderToStaticMarkup(
      <RequestStep name="tablet" code="042917" onMatch={nothing} onNoMatch={nothing} />,
    );

    expect(html).toContain('<p class="code" aria-label="0 4 2 9 1 7">042 917</p>');
    expect(html).toContain('value="tablet"');
    expect(html.indexOf(TEXT.match)).toBeLessThan(html.indexOf("They don&#x27;t"));
    expect(html.indexOf(TEXT.match)).toBeGreaterThan(0);
    expect(html.match(/<button /g)).toHaveLength(2);
  });

  it("name the device that was added", () => {
    expect(renderToStaticMarkup(<PairedStep name="kitchen tablet" onDone={nothing} />)).toContain(
      "kitchen tablet is now your device.",
    );
  });

  it("render each step in the frame, and the ending with the text of the core", () => {
    const frame = (pairing: Parameters<typeof Pair>[0]["pairing"]) =>
      renderToStaticMarkup(<Pair pairing={pairing} send={nothing} onDone={nothing} />);

    expect(frame({ step: "closed" })).toBe("");
    expect(frame({ step: "ask" })).toContain(TEXT.askTitle);
    expect(frame({ step: "shown", invite: INVITE })).toContain(TEXT.inviteTitle);
    expect(frame({ step: "request", name: "tablet", code: "042917", device: OTHER })).toContain(
      TEXT.requestTitle,
    );
    expect(frame({ step: "issuing" })).toContain(TEXT.issuing);
    expect(frame({ step: "paired", name: "tablet" })).toContain(TEXT.pairedTitle);
    const ended = frame({ step: "ended", text: "The device was not added." });
    expect(ended).toContain(TEXT.endedTitle);
    expect(ended).toContain("The device was not added.");
    for (const html of [frame({ step: "ask" }), ended]) {
      expect(html).toContain(">THE NET</h1>");
      expect(html).not.toContain("<svg");
    }
  });
});

describe("the steps of joining", () => {
  it("ask for the invite in a field that does not check the spelling", () => {
    const html = renderToStaticMarkup(
      <InviteFieldStep count="2 of 3" onDone={nothing} onCancel={nothing} />,
    );

    expect(html).toContain("<textarea");
    expect(html).toContain('spellCheck="false"');
    expect(html).toContain("2 of 3");
  });

  it("wait for the other device, and then show the same 6 digits", () => {
    const before = renderToStaticMarkup(<CodeStep onCancel={nothing} />);
    const after = renderToStaticMarkup(<CodeStep code="042917" onCancel={nothing} />);

    expect(before).toContain(TEXT.joinConnecting);
    expect(before).not.toContain('class="code"');
    expect(after).toContain("042 917");
    expect(after).toContain("This device waits.");
    expect(after.match(/<button /g)).toHaveLength(1);
  });

  it("render each step in the frame with its number, and a failure with a way to try again", () => {
    const frame = (joining: Parameters<typeof Join>[0]["joining"]) =>
      renderToStaticMarkup(<Join joining={joining} send={nothing} onJoined={nothing} />);

    expect(frame({ step: "closed" })).toBe("");
    expect(frame({ step: "name", hint: "tablet" })).toContain("1 of 3");
    expect(frame({ step: "name", hint: "tablet" })).toContain(TEXT.joinNameWhy);
    expect(frame({ step: "invite", name: "tablet" })).toContain("2 of 3");
    expect(frame({ step: "waiting", name: "tablet", code: "042917" })).toContain("3 of 3");
    const failed = frame({
      step: "failed",
      name: "tablet",
      text: "The person on the root machine did not approve this device.",
    });
    expect(failed).toContain(TEXT.joinFailedTitle);
    expect(failed).toContain("did not approve this device");
    expect(failed).toContain(`>${TEXT.again}</button>`);
  });

  it("ask for the passphrase and the name to finish a machine without a proof", () => {
    const html = renderToStaticMarkup(
      <FinishStep hint="desk" refusal="Wrong passphrase." onDone={nothing} onCancel={nothing} />,
    );

    expect(html.match(/type="password"/g)).toHaveLength(1);
    expect(html).toContain('value="desk"');
    expect(html).toContain("Wrong passphrase.");
  });
});

describe("the removal and the reset of a device", () => {
  it("name the device, say what happens, and ask for its name and the passphrase", () => {
    const html = renderToStaticMarkup(
      <RemoveStep device={TABLET} advice={null} onDone={nothing} onCancel={nothing} />,
    );

    expect(html).toContain(">Remove kitchen tablet</h2>");
    expect(html).toContain("loses access at once");
    expect(html).toContain("cannot be undone");
    expect(html).toContain("pair it again");
    expect(html).toMatch(/<input [^>]*type="text"[^>]*name="device"[^>]*value=""/);
    expect(html).toMatch(/<input [^>]*type="password"[^>]*name="passphrase"/);
    expect(html).toContain(`>${TEXT.removeDone}</button>`);
    expect(html).not.toContain('class="step-why advice"');
  });

  it("show the sentence of the core for quorum mode, with no action for it", () => {
    const advice = "This identity is in quorum mode. A rotation of the root key makes that share useless.";
    const html = renderToStaticMarkup(
      <RemoveStep device={TABLET} advice={advice} onDone={nothing} onCancel={nothing} />,
    );

    expect(html).toContain(`<p class="step-why advice">${advice}</p>`);
    expect(html.match(/<button /g)).toHaveLength(2);
  });

  it("show the refusal of a wrong name or passphrase", () => {
    const html = renderToStaticMarkup(
      <RemoveStep
        device={TABLET}
        advice={null}
        refusal="The name does not match the name of the device."
        onDone={nothing}
        onCancel={nothing}
      />,
    );

    expect(html).toContain('role="alert"');
    expect(html).toContain("The name does not match the name of the device.");
  });

  it("name what a reset deletes, and say that a healthy device stays in the list", () => {
    const healthy = renderToStaticMarkup(
      <ResetStep removed={false} onDone={nothing} onCancel={nothing} />,
    );
    const removed = renderToStaticMarkup(
      <ResetStep removed onDone={nothing} onCancel={nothing} />,
    );

    for (const html of [healthy, removed]) {
      expect(html).toContain("its key, its certificate of your identity");
      expect(html).toContain("gets a new key");
      expect(html).toContain(`>${TEXT.resetDone}</button>`);
      expect(html).not.toContain("<input");
    }
    expect(healthy).toContain(TEXT.resetStillListed);
    expect(removed).not.toContain(TEXT.resetStillListed);
  });

  it("render in the frame, with the mark and the ground line", () => {
    const screens = [
      renderToStaticMarkup(
        <Remove device={TABLET} advice={null} onDone={nothing} onCancel={nothing} />,
      ),
      renderToStaticMarkup(<Reset removed onDone={nothing} onCancel={nothing} />),
    ];

    for (const html of screens) {
      expect(html).toContain("THE NET");
      expect(html).toContain('class="ground"');
      expect(html).toContain('<section class="below steps">');
    }
  });
});

describe("the frame of a step", () => {
  const frame = (flow: Parameters<typeof Plant>[0]["flow"]) =>
    renderToStaticMarkup(<Plant flow={flow} send={nothing} onPlanted={nothing} />);

  it("keeps the mark and the ground line in each step", () => {
    const flows = [
      { step: "passphrase" },
      { step: "name", hint: "desk" },
      { step: "phrase" },
      { step: "repeat" },
      { step: "planting" },
      { step: "failed", message: "no" },
    ] as const;

    for (const flow of flows) {
      const html = frame(flow);

      expect(html).toContain(">THE NET</h1>");
      expect(html).toContain('class="ground"');
    }
    expect(frame({ step: "closed" })).toBe("");
    expect(flows.slice(0, 4).map((flow) => /class="step-count">(\d) of 4</.exec(frame(flow))?.[1])).toEqual([
      "1",
      "2",
      "3",
      "4",
    ]);
    expect(frame({ step: "planting" })).not.toContain("step-count");
  });

  it("shows the roots only while the identity is planted, and they grow in", () => {
    expect(frame({ step: "passphrase" })).not.toContain("<svg");
    expect(frame({ step: "repeat" })).not.toContain("<svg");
    expect(frame({ step: "planting" })).toContain('class="roots growing"');
  });
});
