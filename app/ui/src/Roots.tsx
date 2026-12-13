import { DOT, GAP, SHOWN_HEIGHT, SHOWN_WIDTH, drawingFor } from "./roots/drawings";

export function Roots({
  person,
  devices,
  growing,
}: {
  person?: string;
  devices?: number;
  growing?: boolean;
}) {
  const drawing = drawingFor(person);
  const scale = drawing.width / SHOWN_WIDTH;
  const height = SHOWN_HEIGHT + GAP;
  const dots = drawing.tips.slice(0, Math.max(1, devices ?? 1));

  return (
    <svg
      className={growing === true ? "roots growing" : "roots"}
      viewBox={`${drawing.trunk - drawing.width / 2} 0 ${drawing.width} ${height * scale}`}
      width={SHOWN_WIDTH}
      height={height}
      role="img"
      aria-label="Roots under the ground line. Each dot is a device. The first is this device."
    >
      <path className="root" fillRule="evenodd" d={drawing.path} />
      {dots.map((tip, i) => (
        <circle
          key={i}
          className={i === 0 ? "device" : "device other"}
          cx={tip.x}
          cy={tip.y}
          r={DOT * scale}
        />
      ))}
    </svg>
  );
}
