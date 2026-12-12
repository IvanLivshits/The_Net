import roots01 from "../../assets-src/roots/roots-01.svg?raw";
import roots02 from "../../assets-src/roots/roots-02.svg?raw";
import roots03 from "../../assets-src/roots/roots-03.svg?raw";
import roots04 from "../../assets-src/roots/roots-04.svg?raw";

export type Point = { x: number; y: number };

export type Drawing = {
  name: string;
  width: number;
  height: number;
  path: string;
  trunk: number;
  tips: Point[];
};

export const SHOWN_WIDTH = 500;
export const SHOWN_HEIGHT = 274;
export const DOT = 4;
export const GAP = 32;

function tips(...flat: number[]): Point[] {
  const points: Point[] = [];
  for (let i = 0; i + 1 < flat.length; i += 2) {
    points.push({ x: flat[i] ?? 0, y: flat[i + 1] ?? 0 });
  }
  return points;
}

export function parse(name: string, svg: string, trunk: number, points: Point[]): Drawing {
  const box = /viewBox="0 0 ([\d.]+) ([\d.]+)"/.exec(svg);
  const path = / d="([^"]+)"/.exec(svg);
  if (box === null || path === null) {
    throw new Error(`${name} is not a traced drawing`);
  }
  return {
    name,
    width: Number(box[1]),
    height: Number(box[2]),
    path: path[1] ?? "",
    trunk,
    tips: points,
  };
}

export const DRAWINGS: Drawing[] = [
  parse(
    "roots-01",
    roots01,
    642.1,
    tips(708, 480.2, 5, 194, 1273.8, 194.2, 108.5, 275, 1194.2, 275.8, 330.2, 436.5, 952.2, 435.8),
  ),
  parse(
    "roots-02",
    roots02,
    751.6,
    tips(624, 531.5, 177.2, 149.8, 1270.5, 163.2, 5, 427.5, 1277, 316.8, 169.8, 589.5, 1039.2, 459.2),
  ),
  parse(
    "roots-03",
    roots03,
    691.1,
    tips(718.5, 474, 5, 164, 1267.2, 163.2, 7, 264, 1196.2, 387.5, 469.8, 346.8, 1057, 421.5),
  ),
  parse(
    "roots-04",
    roots04,
    752.2,
    tips(597, 697, 66, 175.2, 1271, 163.2, 5, 428, 1277.8, 316.8, 170, 589.5, 946.8, 696.5),
  ),
];

const DEFAULT = 2;

export function hash(text: string): number {
  let value = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    value ^= text.charCodeAt(i);
    value = Math.imul(value, 0x01000193);
  }
  return value >>> 0;
}

export function drawingFor(person?: string): Drawing {
  const index = person === undefined ? DEFAULT : hash(person) % DRAWINGS.length;
  const drawing = DRAWINGS[index];
  if (drawing === undefined) {
    throw new Error("no drawing of the roots");
  }
  return drawing;
}
