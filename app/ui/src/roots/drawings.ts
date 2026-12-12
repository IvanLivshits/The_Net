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
    tips(707.3, 478.2, 6.8, 192.8, 1272, 192.6, 110.1, 273, 1191.3, 275.4, 332, 434.7, 950.5, 433.7),
  ),
  parse(
    "roots-02",
    roots02,
    751.6,
    tips(624.9, 529.3, 180.1, 148, 1267.6, 164.5, 6.8, 425.9, 1274.6, 316.3, 171.2, 587.7, 1038.1, 457.4),
  ),
  parse(
    "roots-03",
    roots03,
    691.1,
    tips(718.7, 471.8, 6.7, 162.6, 1264.3, 164.6, 8.9, 262.8, 1195.1, 385.6, 472, 345.5, 1056.2, 419.2),
  ),
  parse(
    "roots-04",
    roots04,
    752.2,
    tips(598, 695.1, 68.7, 173.7, 1268.3, 164.4, 6.7, 426.4, 1275.6, 316.5, 171.5, 587.7, 945, 694.7),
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
