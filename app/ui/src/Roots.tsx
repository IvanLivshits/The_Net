import { generate } from "./roots/generate";
import { outline } from "./roots/outline";

export function Roots({ seed }: { seed?: string }) {
  const drawing = generate(seed);

  return (
    <svg
      className="roots"
      viewBox={`0 0 ${drawing.width} ${drawing.height}`}
      width={drawing.width}
      height={drawing.height}
      role="img"
      aria-label="Roots under the ground line. The dot is this device."
    >
      {drawing.roots.map((root, i) => (
        <path key={i} className="root" d={outline(root)} />
      ))}
      <circle className="device" cx={drawing.device.x} cy={drawing.device.y} r="4" />
    </svg>
  );
}
