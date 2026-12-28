import { type ReactNode, useEffect, useState } from "react";

import {
  type CallView,
  callAnswer,
  callHangUp,
  callMute,
  callWatch,
  mainShow,
} from "./bridge";
import { pathText } from "./Call";
import { TEXT } from "./wording";

export function callTime(seconds: number): string {
  const whole = Math.max(0, Math.floor(seconds));
  const two = (part: number) => String(part).padStart(2, "0");
  return `${two(Math.floor(whole / 60))}:${two(whole % 60)}`;
}

function Name({ name }: { name: string }) {
  return (
    <button
      type="button"
      className="small-name"
      aria-label={TEXT.callOpen(name)}
      onClick={() => void mainShow()}
    >
      {name}
    </button>
  );
}

function Small({ children }: { children: ReactNode }) {
  return (
    <main className="small" data-tauri-drag-region="deep">
      {children}
    </main>
  );
}

function Talking({
  call,
  now,
}: {
  call: Extract<CallView, { kind: "talking" }>;
  now: number;
}) {
  return (
    <Small>
      <div className="small-top">
        <Name name={call.name ?? TEXT.callFriend} />
        <span className="small-time" role="timer" aria-label={TEXT.callTime}>
          {callTime(now / 1000 - call.since)}
        </span>
      </div>
      <p className="small-line">{pathText(call)}</p>
      {call.microphone === null ? null : (
        <p className="small-note">{call.microphone}</p>
      )}
      {call.devices === null ? null : (
        <p className="small-note">{call.devices}</p>
      )}
      <div className="small-buttons">
        <button
          type="button"
          className="button outlined"
          aria-pressed={call.muted}
          onClick={() => void callMute(!call.muted)}
        >
          {call.muted ? TEXT.callUnmute : TEXT.callMute}
        </button>
        <button
          type="button"
          className="button filled"
          onClick={() => void callHangUp()}
        >
          {TEXT.callHangUp}
        </button>
      </div>
    </Small>
  );
}

export function CallWindow() {
  const [call, setCall] = useState<CallView>({ kind: "none" });
  const [now, setNow] = useState(() => Date.now());
  const talking = call.kind === "talking";

  useEffect(() => callWatch(setCall), []);

  useEffect(() => {
    if (!talking) {
      return undefined;
    }
    setNow(Date.now());
    const ticking = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(ticking);
  }, [talking]);

  if (call.kind === "talking") {
    return <Talking call={call} now={now} />;
  }
  if (call.kind !== "incoming") {
    return null;
  }
  return (
    <Small>
      <p className="small-mark">{TEXT.callMark}</p>
      <Name name={call.name ?? TEXT.callFriend} />
      <p className="small-line">{TEXT.callsYou}</p>
      <div className="small-buttons">
        <button
          type="button"
          className="button outlined"
          onClick={() => void callAnswer(false)}
        >
          {TEXT.callDecline}
        </button>
        <button
          type="button"
          className="button filled"
          onClick={() => void callAnswer(true)}
        >
          {TEXT.callAccept}
        </button>
      </div>
    </Small>
  );
}
