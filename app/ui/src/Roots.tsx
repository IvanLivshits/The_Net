import { useEffect, useRef, useState } from "react";

import { type Dot, withLeaving } from "./flow";
import { DOT, GAP, SHOWN_HEIGHT, SHOWN_WIDTH, drawingFor } from "./roots/drawings";

const OWN: Dot[] = [{ key: "own", own: true, answered: true }];
const FADE = 700;

function dotClass(dot: Dot, leaving: boolean): string {
  const kind = dot.own ? "device" : dot.answered ? "device other" : "device other silent";
  return leaving ? `${kind} leaving` : kind;
}

export function Roots({
  person,
  dots,
  growing,
}: {
  person?: string;
  dots?: Dot[];
  growing?: boolean;
}) {
  const wanted = dots === undefined || dots.length === 0 ? OWN : dots;
  const [held, setHeld] = useState(wanted);
  const { dots: shown, leaving } = withLeaving(held, wanted);
  const settled = leaving.length === 0;
  const latest = useRef(wanted);
  latest.current = wanted;
  const signature = wanted.map((dot) => `${dot.key}:${dot.own}:${dot.answered}`).join(" ");

  useEffect(() => {
    if (settled) {
      setHeld(latest.current);
      return undefined;
    }
    const timer = setTimeout(() => setHeld(latest.current), FADE);
    return () => clearTimeout(timer);
  }, [settled, signature]);

  const drawing = drawingFor(person);
  const scale = drawing.width / SHOWN_WIDTH;
  const height = SHOWN_HEIGHT + GAP;

  return (
    <svg
      className={growing === true ? "roots growing" : "roots"}
      viewBox={`${drawing.trunk - drawing.width / 2} 0 ${drawing.width} ${height * scale}`}
      width={SHOWN_WIDTH}
      height={height}
      role="img"
      aria-label="Roots under the ground line. Each dot is a device. The filled dot in colour is this device. A filled dot answered the last check, and an empty dot did not."
    >
      <path className="root" fillRule="evenodd" d={drawing.path} />
      {drawing.tips.slice(0, shown.length).map((tip, i) => {
        const dot = shown[i];
        return dot === undefined ? null : (
          <circle
            key={dot.key}
            className={dotClass(dot, leaving.includes(dot.key))}
            cx={tip.x}
            cy={tip.y}
            r={DOT * scale}
          />
        );
      })}
    </svg>
  );
}
