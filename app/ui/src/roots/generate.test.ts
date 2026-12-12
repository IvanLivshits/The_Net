import { describe, expect, it } from "vitest";

import { FIXED_SEED, HEIGHT, WIDTH, generate, hashSeed, random } from "./generate";
import { outline } from "./outline";

const SEEDS = Array.from({ length: 300 }, (_, i) => `tnp_seed${i}`);

describe("the random source", () => {
  it("gives the same numbers for the same seed", () => {
    const [first, second] = [random(7), random(7)];

    expect([first(), first(), first()]).toEqual([second(), second(), second()]);
  });

  it("gives numbers from 0 up to 1", () => {
    const next = random(hashSeed("range"));

    for (let i = 0; i < 1000; i += 1) {
      const value = next();
      expect(value).toBeGreaterThanOrEqual(0);
      expect(value).toBeLessThan(1);
    }
  });

  it("hashes different texts to different seeds", () => {
    expect(hashSeed("tnp_a")).not.toBe(hashSeed("tnp_b"));
  });
});

describe("the root drawing", () => {
  it("is the same on every start for one seed", () => {
    expect(generate("tnp_abc")).toEqual(generate("tnp_abc"));
    expect(generate()).toEqual(generate(FIXED_SEED));
  });

  it("differs between seeds", () => {
    const drawings = new Set(SEEDS.map((seed) => JSON.stringify(generate(seed).roots)));

    expect(drawings.size).toBe(SEEDS.length);
    expect(generate("tnp_abc")).not.toEqual(generate());
  });

  it("starts the main root and the first roots at one point on the ground line", () => {
    for (const seed of SEEDS) {
      const { roots, origin } = generate(seed);
      const fromOrigin = roots.filter(
        (root) => root.nodes[0]?.x === origin.x && root.nodes[0]?.y === origin.y,
      );

      expect(origin).toEqual({ x: WIDTH / 2, y: 0 });
      expect(roots[0]?.depth).toBe(0);
      expect(fromOrigin.length).toBeGreaterThanOrEqual(5);
    }
  });

  it("grows down and stays inside the drawing", () => {
    for (const seed of SEEDS) {
      for (const root of generate(seed).roots) {
        root.nodes.forEach((node, i) => {
          const before = root.nodes[i - 1];
          expect(node.x).toBeGreaterThan(0);
          expect(node.x).toBeLessThan(WIDTH);
          expect(node.y).toBeLessThan(HEIGHT);
          if (before !== undefined) {
            expect(node.y).toBeGreaterThan(before.y);
          }
        });
      }
    }
  });

  it("grows every side root outward, to one side at every step", () => {
    for (const seed of SEEDS) {
      const { roots, origin } = generate(seed);
      for (const root of roots.filter((root) => root.depth > 0)) {
        const first = root.nodes[0];
        const last = root.nodes[root.nodes.length - 1];
        const side = Math.sign((last?.x ?? 0) - (first?.x ?? 0));

        expect(side).not.toBe(0);
        root.nodes.forEach((node, i) => {
          const before = root.nodes[i - 1];
          if (before !== undefined) {
            expect(Math.sign(node.x - before.x)).toBe(side);
          }
        });
        if (first?.x === origin.x) {
          expect(Math.sign((last?.x ?? 0) - origin.x)).toBe(side);
        }
      }
    }
  });

  it("grows roots to both sides of the main root", () => {
    for (const seed of SEEDS) {
      const { roots, origin } = generate(seed);
      const tips = roots
        .filter((root) => root.depth === 1 && root.nodes[0]?.x === origin.x)
        .map((root) => Math.sign((root.nodes[root.nodes.length - 1]?.x ?? 0) - origin.x));

      expect(tips).toContain(-1);
      expect(tips).toContain(1);
    }
  });

  it("thins every root toward its tip", () => {
    for (const seed of SEEDS) {
      for (const root of generate(seed).roots) {
        const widths = root.nodes.map((node) => node.width);
        const sorted = [...widths].sort((a, b) => b - a);

        expect(widths).toEqual(sorted);
        expect(widths[widths.length - 1]).toBeLessThan(widths[0] ?? 0);
        expect(widths[widths.length - 1]).toBeLessThan(1);
      }
    }
  });

  it("makes the main root the thickest and the deepest", () => {
    for (const seed of SEEDS) {
      const { roots } = generate(seed);
      const [main, ...others] = roots;
      const depth = (root: (typeof roots)[number]) => root.nodes[root.nodes.length - 1]?.y ?? 0;

      expect(main).toBeDefined();
      for (const other of others) {
        expect(other.nodes[0]?.width).toBeLessThan(main?.nodes[0]?.width ?? 0);
      }
      expect(depth(main ?? roots[0]!)).toBeGreaterThan(HEIGHT * 0.6);
    }
  });

  it("puts the one device on the tip of the main root", () => {
    for (const seed of SEEDS) {
      const { roots, device } = generate(seed);
      const main = roots[0];
      const tip = main?.nodes[main.nodes.length - 1];

      expect(device).toEqual({ x: tip?.x, y: tip?.y });
    }
  });
});

describe("the outline of a root", () => {
  it("is one closed path of plain numbers", () => {
    for (const root of generate("tnp_abc").roots) {
      const path = outline(root);

      expect(path).toMatch(/^M[-\d. L]+Z$/);
      expect(path.split("L")).toHaveLength(root.nodes.length * 2);
    }
  });

  it("is as wide as the root at its start", () => {
    const path = outline({
      depth: 0,
      nodes: [
        { x: 10, y: 0, width: 4 },
        { x: 10, y: 5, width: 2 },
      ],
    });

    expect(path).toBe("M8.0 0.0L9.0 5.0L11.0 5.0L12.0 0.0Z");
  });
});
