import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { DRAWINGS, drawingFor } from "./roots/drawings";
import { Screen } from "./Screen";

const PERSON = "tnp_abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst";
const NODE = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";

function shown(html: string): string | undefined {
  return DRAWINGS.find((drawing) => html.includes(drawing.path.slice(0, 200)))?.name;
}

function below(html: string): string {
  return html.slice(html.indexOf('<section class="below">'));
}

describe("the first window", () => {
  it("shows the mark, the line under it and the roots in every state", () => {
    for (const identity of [
      null,
      { state: "none" } as const,
      { state: "present", person: PERSON, node: NODE } as const,
      { state: "unreadable", message: "broken" } as const,
    ]) {
      const html = renderToStaticMarkup(<Screen identity={identity} />);

      expect(html).toContain(">THE NET</h1>");
      expect(html).toContain("Private device-to-device network");
      expect(html).toContain('class="ground"');
      expect(html.match(/<circle /g)).toHaveLength(1);
    }
  });

  it("offers the two actions when there is no identity", () => {
    const html = renderToStaticMarkup(<Screen identity={{ state: "none" }} />);

    expect(html.match(/<button /g)).toHaveLength(2);
    expect(html.indexOf("Plant a new identity")).toBeLessThan(html.indexOf("Grow from seed"));
    expect(shown(html)).toBe("roots-03");
  });

  it("offers nothing before the bridge answers", () => {
    const html = renderToStaticMarkup(<Screen identity={null} />);

    expect(html).not.toContain("<button");
    expect(html).not.toContain("<dl");
  });

  it("shows the short person id and the node key of an identity", () => {
    const html = renderToStaticMarkup(
      <Screen identity={{ state: "present", person: PERSON, node: NODE }} />,
    );

    expect(html).toContain("tnp_abcd…qrst");
    expect(html).toContain(NODE);
    expect(html).not.toContain("<button");
  });

  it("shows the drawing of the person, with one dot on its first tip", () => {
    const html = renderToStaticMarkup(
      <Screen identity={{ state: "present", person: PERSON, node: NODE }} />,
    );
    const drawing = drawingFor(PERSON);

    expect(shown(html)).toBe(drawing.name);
    expect(html).toContain(`cx="${drawing.tips[0]?.x}" cy="${drawing.tips[0]?.y}"`);
  });

  it("keeps the roots in one box of the same size for every drawing", () => {
    const people = ["tnp_a", "tnp_b", "tnp_c", "tnp_d", "tnp_e", "tnp_f", "tnp_g", "tnp_h"];
    const names = new Set<string | undefined>();

    for (const person of people) {
      const html = renderToStaticMarkup(
        <Screen identity={{ state: "present", person, node: NODE }} />,
      );

      names.add(shown(html));
      expect(html).toContain('width="500" height="274"');
      expect(below(html)).toBe(
        below(renderToStaticMarkup(<Screen identity={{ state: "present", person, node: NODE }} />)),
      );
    }
    expect(names.size).toBeGreaterThan(1);
  });

  it("says that the node key is absent and makes none", () => {
    const html = renderToStaticMarkup(
      <Screen identity={{ state: "present", person: PERSON, node: null }} />,
    );

    expect(html).toContain("No node key yet");
  });

  it("shows the message of the core when the identity is unreadable", () => {
    const html = renderToStaticMarkup(
      <Screen identity={{ state: "unreadable", message: "a rotation is in progress" }} />,
    );

    expect(html).toContain("a rotation is in progress");
    expect(html).not.toContain("<button");
  });
});
