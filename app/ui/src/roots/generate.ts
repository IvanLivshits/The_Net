export type Point = { x: number; y: number };
export type RootNode = Point & { width: number };
export type Root = { nodes: RootNode[]; depth: number };
export type Drawing = {
  width: number;
  height: number;
  origin: Point;
  roots: Root[];
  device: Point;
};

export const FIXED_SEED = "the net";
export const WIDTH = 640;
export const HEIGHT = 232;

const MARGIN = 10;
const STEP = 5;
const TIP_WIDTH = 0.5;
const THINNEST_START = 1;
const FLATTEST = 0.1;
const MAX_DEPTH = 3;
const STEEPEST = 1.36;

type Random = () => number;

type Plan = {
  start: Point;
  heading: number;
  target: number;
  length: number;
  width: number;
  depth: number;
};

export function hashSeed(seed: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < seed.length; i += 1) {
    hash ^= seed.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

export function random(seed: number): Random {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let mixed = state;
    mixed = Math.imul(mixed ^ (mixed >>> 15), mixed | 1);
    mixed ^= mixed + Math.imul(mixed ^ (mixed >>> 7), mixed | 61);
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4294967296;
  };
}

function between(rng: Random, low: number, high: number): number {
  return low + rng() * (high - low);
}

function clamp(value: number, low: number, high: number): number {
  return Math.min(high, Math.max(low, value));
}

function inside(point: Point): boolean {
  return (
    point.x >= MARGIN &&
    point.x <= WIDTH - MARGIN &&
    point.y <= HEIGHT - MARGIN
  );
}

function trace(rng: Random, plan: Plan): Root {
  const steps = Math.max(2, Math.round(plan.length / STEP));
  const sway = plan.depth === 0 ? 0.16 : 0.22;
  const points: Point[] = [plan.start];
  let heading = plan.heading;
  let { x, y } = plan.start;

  for (let i = 0; i < steps; i += 1) {
    heading += (rng() - 0.5) * sway;
    heading += (plan.target - heading) * 0.12;
    heading =
      plan.depth === 0
        ? clamp(heading, -STEEPEST, STEEPEST)
        : Math.sign(plan.target) * clamp(Math.abs(heading), FLATTEST, STEEPEST);
    const next = { x: x + Math.sin(heading) * STEP, y: y + Math.cos(heading) * STEP };
    if (!inside(next)) {
      break;
    }
    points.push(next);
    ({ x, y } = next);
  }

  const last = points.length - 1;
  const nodes = points.map((point, i) => {
    const left = last === 0 ? 0 : 1 - i / last;
    return { ...point, width: TIP_WIDTH + (plan.width - TIP_WIDTH) * left ** 0.85 };
  });
  return { nodes, depth: plan.depth };
}

function outward(heading: number, side: number): number {
  return side * clamp(Math.abs(heading), 0.28, STEEPEST);
}

function branch(rng: Random, parent: Root, plan: Plan, roots: Root[]): void {
  if (parent.depth >= MAX_DEPTH) {
    return;
  }
  const count = parent.nodes.length;
  const chance = [0.2, 0.13, 0.09][parent.depth] ?? 0;
  let side = rng() < 0.5 ? -1 : 1;
  let rest = 0;

  for (let i = 3; i < count - 3; i += 1) {
    rest -= 1;
    const node = parent.nodes[i];
    if (node === undefined || rest > 0 || rng() >= chance) {
      continue;
    }
    rest = 3;
    const remaining = (count - i) * STEP;
    const length = remaining * between(rng, 0.45, 0.85);
    const width = node.width * 0.72;
    if (length < 16 || width < THINNEST_START) {
      continue;
    }
    if (parent.depth === 0) {
      side = -side;
    } else {
      side = Math.sign(plan.target) || side;
    }
    const lean = between(rng, 0.35, 0.9);
    const target =
      parent.depth === 0 || rng() < 0.6
        ? outward(plan.target + side * lean, side)
        : outward(plan.target - side * lean * 0.6, side);
    const child: Plan = {
      start: { x: node.x, y: node.y },
      heading: outward((plan.target + target) / 2, side),
      target,
      length,
      width,
      depth: parent.depth + 1,
    };
    const root = trace(rng, child);
    if (root.nodes.length < 3) {
      continue;
    }
    roots.push(root);
    branch(rng, root, child, roots);
  }
}

export function generate(seed: string = FIXED_SEED): Drawing {
  const rng = random(hashSeed(seed));
  const origin = { x: WIDTH / 2, y: 0 };
  const roots: Root[] = [];

  const mainPlan: Plan = {
    start: origin,
    heading: between(rng, -0.12, 0.12),
    target: between(rng, -0.05, 0.05),
    length: HEIGHT * between(rng, 0.84, 0.94),
    width: 5.5,
    depth: 0,
  };
  const main = trace(rng, mainPlan);
  roots.push(main);
  branch(rng, main, mainPlan, roots);

  const laterals = 4 + Math.floor(rng() * 3);
  let side = rng() < 0.5 ? -1 : 1;
  for (let i = 0; i < laterals; i += 1) {
    side = -side;
    const rank = Math.floor(i / 2) / Math.max(1, Math.ceil(laterals / 2) - 1);
    const target = side * clamp(between(rng, 0.42, 0.62) + rank * between(rng, 0.5, 0.72), 0.4, 1.3);
    const plan: Plan = {
      start: origin,
      heading: target * 0.75,
      target,
      length: between(rng, 130, 250),
      width: between(rng, 3.2, 4.4),
      depth: 1,
    };
    const root = trace(rng, plan);
    roots.push(root);
    branch(rng, root, plan, roots);
  }

  const tip = main.nodes[main.nodes.length - 1] ?? origin;
  return { width: WIDTH, height: HEIGHT, origin, roots, device: { x: tip.x, y: tip.y } };
}
