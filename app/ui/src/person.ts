const PREFIX = "tnp_";
const KEPT = 4;

export function shortPerson(person: string): string {
  const body = person.startsWith(PREFIX) ? person.slice(PREFIX.length) : person;
  if (body.length <= KEPT * 2) {
    return person;
  }
  const prefix = person.slice(0, person.length - body.length);
  return `${prefix}${body.slice(0, KEPT)}…${body.slice(-KEPT)}`;
}
