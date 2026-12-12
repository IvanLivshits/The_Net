const PREFIX = "tnp_";
const KEPT = 4;

export function shortKey(key: string): string {
  const body = key.startsWith(PREFIX) ? key.slice(PREFIX.length) : key;
  if (body.length <= KEPT * 2) {
    return key;
  }
  const prefix = key.slice(0, key.length - body.length);
  return `${prefix}${body.slice(0, KEPT)}…${body.slice(-KEPT)}`;
}
