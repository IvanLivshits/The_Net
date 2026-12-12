import { SHOWN_HEIGHT, SHOWN_WIDTH, drawingFor } from "./roots/drawings";

const DOT = 4;

export function Roots({ person }: { person?: string }) {
  const drawing = drawingFor(person);
  const scale = drawing.width / SHOWN_WIDTH;
  const device = drawing.tips[0];

  return (
    <svg
      className="roots"
      viewBox={`${drawing.trunk - drawing.width / 2} 0 ${drawing.width} ${SHOWN_HEIGHT * scale}`}
      width={SHOWN_WIDTH}
      height={SHOWN_HEIGHT}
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
