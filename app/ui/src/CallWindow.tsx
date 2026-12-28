import { type ReactNode, useEffect, useState } from "react";

import {
  type CallView,
  type NumbersView,
  callAnswer,
  callHangUp,
  callMute,
  callWatch,
  mainShow,
} from "./bridge";
import { Graph } from "./Graph";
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

function Numbers({ numbers }: { numbers: NumbersView }) {
  return (
    <section className="numbers" aria-label={numbers.label}>
      <div className="numbers-top">
        <div className="numbers-cell">
          <span className="numbers-label">{numbers.label}</span>
          <span className="numbers-now">{numbers.now}</span>
        </div>
        <span className="numbers-minute">{numbers.minute}</span>
      </div>
      <Graph values={numbers.graph} text={numbers.graph_text} />
      <div className="numbers-row">
        {numbers.values.map((value) => (
          <div className="numbers-cell" key={value.label}>
            <span className="numbers-value">{value.value}</span>
            <span className="numbers-label">{value.label}</span>
          </div>
        ))}
      </div>
    </section>
  );
}

function Talking({
  call,
  now,
  numbers,
}: {
  call: Extract<CallView, { kind: "talking" }>;
  now: number;
  numbers: NumbersView | null;
}) {
  const notes = [call.trouble, call.microphone, call.devices].filter((note) => note !== null);
  return (
    <Small>
      <div className="small-top">
        <Name name={call.name ?? TEXT.callFriend} />
        <span className="small-time" role="timer" aria-label={TEXT.callTime}>
          {callTime(now / 1000 - call.since)}
        </span>
      </div>
      <p className="small-line">{call.line}</p>
      {notes.map((note) => (
        <p className="small-note" key={note}>
          {note}
        </p>
      ))}
      {numbers === null ? null : <Numbers numbers={numbers} />}
      <div className="small-buttons">
        <button
          type="button"
          className="button outlined"
          aria-pressed={call.muted}
          onClick={() => void callMute(!call.muted)}
        >
          {call.muted ? TEXT.callUnmute : TEXT.callMute}
        </button>
        <button type="button" className="button filled" onClick={() => void callHangUp()}>
          {TEXT.callHangUp}
        </button>
      </div>
    </Small>
  );
}

export function CallWindow() {
  const [call, setCall] = useState<CallView>({ kind: "none" });
  const [numbers, setNumbers] = useState<NumbersView | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const talking = call.kind === "talking";

  useEffect(() => callWatch(setCall, setNumbers), []);

  useEffect(() => {
    if (!talking) {
      return undefined;
    }
    setNow(Date.now());
    const ticking = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(ticking);
  }, [talking]);

  if (call.kind === "talking") {
    return <Talking call={call} now={now} numbers={numbers} />;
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
        <button type="button" className="button outlined" onClick={() => void callAnswer(false)}>
          {TEXT.callDecline}
        </button>
        <button type="button" className="button filled" onClick={() => void callAnswer(true)}>
          {TEXT.callAccept}
        </button>
      </div>
    </Small>
  );
}
