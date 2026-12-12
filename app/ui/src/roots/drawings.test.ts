import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { DOT, DRAWINGS, GAP, SHOWN_HEIGHT, SHOWN_WIDTH, drawingFor, hash, parse } from "./drawings";

const DIR = join(import.meta.dirname, "..", "..", "assets-src", "roots");
const FILES = readdirSync(DIR)
  .filter((name) => name.endsWith(".svg"))
  .sort();
const PEOPLE = Array.from({ length: 64 }, (_, i) => `tnp_person${i}`);
const BANNED = [
  /<image/i,
  /<metadata/i,
  /<style/i,
  /<script/i,
  /<use/i,
  /data:/i,
  /base64/i,
  /href/i,
  /url\(/i,
  /:\/\//,
  /style=/i,
  /stroke/i,
  /#[0-9a-f]{3,8}\b/i,
  /rgba?\(/i,
  /hsla?\(/i,
];

type Ring = [number, number][];

function rings(path: string): Ring[] {
  return path
    .split("M")
    .filter((part) => part !== "")
    .map((part) =>
      part
        .replace("Z", "")
        .trim()
        .split(" ")
        .map((pair) => {
          const [x, y] = pair.split(",").map(Number);
          return [x ?? NaN, y ?? NaN] as [number, number];
        }),
    );
}

function crossings(ring: Ring, x: number, y: number): number {
  let count = 0;
  ring.forEach(([ax, ay], i) => {
    const [bx, by] = ring[(i + 1) % ring.length] ?? [ax, ay];
    if (ay > y !== by > y && x < ax + ((y - ay) / (by - ay)) * (bx - ax)) {
      count += 1;
    }
  });
  return count;
}

function filled(path: string, x: number, y: number): boolean {
  const total = rings(path).reduce((sum, ring) => sum + crossings(ring, x, y), 0);
  return total % 2 === 1;
}

describe("the check that a point is on a drawing", () => {
  const square = "M0.0,0.0 10.0,0.0 10.0,10.0 0.0,10.0ZM4.0,4.0 6.0,4.0 6.0,6.0 4.0,6.0Z";

  it("finds a point inside the shape and none outside it or in its hole", () => {
    expect(filled(square, 2, 2)).toBe(true);
    expect(filled(square, 12, 2)).toBe(false);
    expect(filled(square, 5, 5)).toBe(false);
  });
});

describe("the check for what a drawing must not hold", () => {
  const found = (text: string) => BANNED.filter((banned) => banned.test(text)).length;

  it("finds a raster, a reference and a fixed colour", () => {
    expect(found('<image href="data:image/png;base64,AAAA"/>')).toBeGreaterThan(0);
    expect(found('<path fill="url(#a)"/>')).toBeGreaterThan(0);
    expect(found('<use xlink:href="other.svg#a"/>')).toBeGreaterThan(0);
    expect(found('<path fill="#476468"/>')).toBeGreaterThan(0);
    expect(found('<path fill="rgb(1,2,3)"/>')).toBeGreaterThan(0);
    expect(found('<svg xmlns:other="http://example.org/ns">')).toBeGreaterThan(0);
  });

  it("passes a path in the colour of the page", () => {
    expect(found('<path fill="currentColor" fill-rule="evenodd" d="M1.0,2.0 3.0,4.0Z"/>')).toBe(0);
  });
});

describe("the files of the root drawings", () => {
  it("are the four drawings that the app shows", () => {
    expect(FILES).toEqual(["roots-01.svg", "roots-02.svg", "roots-03.svg", "roots-04.svg"]);
    expect(DRAWINGS.map((drawing) => `${drawing.name}.svg`)).toEqual(FILES);
  });

  it("are one path each in the colour of the page, and nothing else", () => {
    for (const file of FILES) {
      const svg = readFileSync(join(DIR, file), "utf8");
      const tags = svg.match(/<[a-zA-Z][^\s>/]*/g);
      const names = [...svg.replace(/ d="[^"]*"/, "").matchAll(/\s([a-zA-Z:-]+)="/g)].map(
        ([, name]) => name,
      );

      expect({ file, tags }).toEqual({ file, tags: ["<svg", "<path"] });
      expect({ file, names }).toEqual({ file, names: ["xmlns", "viewBox", "fill", "fill-rule"] });
      expect(svg.match(/fill="[^"]*"/g)).toEqual(['fill="currentColor"']);
    }
  });

  it("hold no raster, no reference to another file and no fixed colour", () => {
    for (const file of FILES) {
      const svg = readFileSync(join(DIR, file), "utf8");
      const rest = svg.replace('xmlns="http://www.w3.org/2000/svg"', "");

      expect({ file, banned: BANNED.filter((banned) => banned.test(rest)).map(String) }).toEqual({
        file,
        banned: [],
      });
    }
  });

  it("hold a path of plain points inside the drawing", () => {
    for (const drawing of DRAWINGS) {
      expect(drawing.path).toMatch(/^[MZ\d., ]+$/);
      for (const ring of rings(drawing.path)) {
        expect(ring.length).toBeGreaterThanOrEqual(3);
        for (const [x, y] of ring) {
          expect(x).toBeGreaterThanOrEqual(0);
          expect(x).toBeLessThanOrEqual(drawing.width);
          expect(y).toBeGreaterThanOrEqual(0);
          expect(y).toBeLessThanOrEqual(drawing.height);
        }
      }
    }
  });
});

describe("a drawing of the roots", () => {
  it("is refused when the file is not a traced drawing", () => {
    expect(() => parse("empty", "<svg></svg>", 0, [])).toThrow("empty");
  });

  it("fits the box of the roots at the shown width", () => {
    const shown = DRAWINGS.map((drawing) => (drawing.height * SHOWN_WIDTH) / drawing.width);

    for (const height of shown) {
      expect(height).toBeLessThanOrEqual(SHOWN_HEIGHT);
    }
    expect(SHOWN_HEIGHT - Math.max(...shown)).toBeLessThan(1);
  });

  it("has its trunk on the drawing, at the ground line", () => {
    for (const drawing of DRAWINGS) {
      const top = rings(drawing.path)
        .flat()
        .filter(([, y]) => y < 6)
        .map(([x]) => x);

      expect(drawing.trunk).toBeGreaterThan(Math.min(...top));
      expect(drawing.trunk).toBeLessThan(Math.max(...top));
      expect(Math.abs(drawing.trunk - drawing.width / 2)).toBeLessThan(drawing.width * 0.1);
    }
  });

  it("stores 6 to 8 tip points, each the very end of a root", () => {
    for (const drawing of DRAWINGS) {
      const points = rings(drawing.path).flat();

      expect(drawing.tips.length).toBeGreaterThanOrEqual(6);
      expect(drawing.tips.length).toBeLessThanOrEqual(8);
      for (const tip of drawing.tips) {
        const on = points.some(([x, y]) => x === tip.x && y === tip.y);
        const beyond = points.filter(
          ([x, y]) =>
            Math.hypot(x - tip.x, y - tip.y) < 12 &&
            Math.hypot(x - drawing.trunk, y) > Math.hypot(tip.x - drawing.trunk, tip.y) + 0.5,
        );

        expect({ name: drawing.name, tip, on, beyond }).toEqual({
          name: drawing.name,
          tip,
          on: true,
          beyond: [],
        });
      }
    }
  });

  it("leaves 24 px or more under the lowest point of each drawing and its dot", () => {
    for (const drawing of DRAWINGS) {
      const scale = SHOWN_WIDTH / drawing.width;
      const lowest = Math.max(
        drawing.height * scale,
        ...drawing.tips.map((tip) => tip.y * scale + DOT),
      );

      expect(SHOWN_HEIGHT + GAP - lowest).toBeGreaterThanOrEqual(24);
    }
  });

  it("keeps its tip points apart, on both sides of the trunk and far from it", () => {
    for (const drawing of DRAWINGS) {
      const sides = drawing.tips.map((tip) => Math.sign(tip.x - drawing.trunk));

      expect(sides.filter((side) => side < 0).length).toBeGreaterThanOrEqual(3);
      expect(sides.filter((side) => side > 0).length).toBeGreaterThanOrEqual(3);
      drawing.tips.forEach((tip, i) => {
        expect(Math.hypot(tip.x - drawing.trunk, tip.y)).toBeGreaterThan(drawing.width * 0.3);
        for (const other of drawing.tips.slice(i + 1)) {
          expect(Math.hypot(tip.x - other.x, tip.y - other.y)).toBeGreaterThan(60);
        }
      });
    }
  });

  it("gives this device the lowest tip point under the trunk", () => {
    for (const drawing of DRAWINGS) {
      const near = (x: number) => Math.abs(x - drawing.trunk) < drawing.width * 0.15;
      const [first, ...others] = drawing.tips;

      expect(first).toBeDefined();
      expect(near(first?.x ?? 0)).toBe(true);
      expect(first?.y ?? 0).toBeGreaterThan(drawing.height * 0.75);
      for (const other of others.filter((tip) => near(tip.x))) {
        expect(first?.y ?? 0).toBeGreaterThan(other.y);
      }
    }
  });
});

describe("the choice of a drawing", () => {
  it("is roots-03 when there is no identity", () => {
    expect(drawingFor().name).toBe("roots-03");
  });

  it("is the same for one person every time", () => {
    for (const person of PEOPLE) {
      expect(drawingFor(person)).toBe(drawingFor(person));
    }
  });

  it("depends only on the text of the person id", () => {
    expect(hash("")).toBe(0x811c9dc5);
    expect(hash("a")).toBe(0xe40c292c);
    expect(drawingFor("a").name).toBe(DRAWINGS[0xe40c292c % 4]?.name);
  });

  it("differs across people and reaches every drawing", () => {
    const names = new Set(PEOPLE.map((person) => drawingFor(person).name));

    expect(names.size).toBe(DRAWINGS.length);
  });
});
