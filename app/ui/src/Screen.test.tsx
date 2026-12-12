import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { generate } from "./roots/generate";
import { outline } from "./roots/outline";
import { Screen } from "./Screen";

const PERSON = "tnp_abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst";
const NODE = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";

function mainRoot(seed?: string): string {
  const root = generate(seed).roots[0];
  return root === undefined ? "" : outline(root);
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
    expect(html).toContain(mainRoot());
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

  it("seeds the roots with the person id", () => {
    const html = renderToStaticMarkup(
      <Screen identity={{ state: "present", person: PERSON, node: NODE }} />,
    );

    expect(html).toContain(mainRoot(PERSON));
    expect(html).not.toContain(mainRoot());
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
