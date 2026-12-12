import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import type { IdentityState, Protection } from "./bridge";
import { Key } from "./Identity";
import { Plant } from "./Plant";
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

function present(change: Partial<Extract<IdentityState, { state: "present" }>> = {}): IdentityState {
  return { state: "present", person: PERSON, node: NODE, name: "desk", protection: PROTECTION, ...change };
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

  it("offers the two actions when there is no identity, and says when restoring comes", () => {
    const html = renderToStaticMarkup(<Screen identity={{ state: "none" }} />);

    expect(html.match(/<button /g)).toHaveLength(2);
    expect(html.indexOf(TEXT.plant)).toBeLessThan(html.indexOf(TEXT.grow));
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

  it("says that the node key is absent and shows no name then", () => {
    const html = renderToStaticMarkup(<Screen identity={present({ node: null, name: null })} />);

    expect(html).toContain(TEXT.noNode);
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
  });

  it("shows the roots only while the identity is planted, and they grow in", () => {
    expect(frame({ step: "passphrase" })).not.toContain("<svg");
    expect(frame({ step: "repeat" })).not.toContain("<svg");
    expect(frame({ step: "planting" })).toContain('class="roots growing"');
  });
});
