const WIDE = 300;
const HIGH = 48;
const SLOTS = 60;
const EDGE = 2;

export function linesOf(values: (number | null)[]): string[] {
  const top = Math.max(1, ...values.map((value) => value ?? 0));
  const from = SLOTS - values.length;
  const lines: string[][] = [[]];
  values.forEach((value, at) => {
    if (value === null) {
      lines.push([]);
      return;
    }
    const x = ((from + at) * WIDE) / (SLOTS - 1);
    const y = HIGH - EDGE - (value / top) * (HIGH - 2 * EDGE);
    lines[lines.length - 1]?.push(`${x.toFixed(1)},${y.toFixed(1)}`);
  });
  return lines
    .filter((line) => line.length > 0)
    .map((line) => (line.length === 1 ? [line[0], line[0]] : line).join(" "));
}

export function Graph({ values, text }: { values: (number | null)[]; text: string }) {
  return (
    <svg
      className="graph"
      role="img"
      aria-label={text}
      viewBox={`0 0 ${WIDE} ${HIGH}`}
      preserveAspectRatio="none"
    >
      <title>{text}</title>
      {linesOf(values).map((points) => (
        <polyline key={points} className="graph-line" points={points} />
      ))}
    </svg>
  );
}
