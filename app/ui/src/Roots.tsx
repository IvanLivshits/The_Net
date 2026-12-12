import { DOT, GAP, SHOWN_HEIGHT, SHOWN_WIDTH, drawingFor } from "./roots/drawings";

export function Roots({ person, growing }: { person?: string; growing?: boolean }) {
  const drawing = drawingFor(person);
  const scale = drawing.width / SHOWN_WIDTH;
  const device = drawing.tips[0];
  const height = SHOWN_HEIGHT + GAP;

  return (
    <svg
      className={growing === true ? "roots growing" : "roots"}
      viewBox={`${drawing.trunk - drawing.width / 2} 0 ${drawing.width} ${height * scale}`}
      width={SHOWN_WIDTH}
      height={height}
      role="img"
      aria-label="Roots under the ground line. The dot is this device."
    >
      <path className="root" fillRule="evenodd" d={drawing.path} />
      {device === undefined ? null : (
        <circle className="device" cx={device.x} cy={device.y} r={DOT * scale} />
      )}
    </svg>
  );
}
