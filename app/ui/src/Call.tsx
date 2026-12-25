import { useEffect, useState } from "react";

import {
  type CallView,
  callAnswer,
  callDismiss,
  callFrames,
  callHangUp,
  callSend,
  callSetup,
  friendsList,
} from "./bridge";
import { CallSound } from "./sound/call";
import { DEFAULT_SETUP, type SoundSetup, startSound } from "./sound/engine";
import { TEXT } from "./wording";

async function setup(): Promise<SoundSetup> {
  const asked = await callSetup();
  if (!asked.ok) {
    return DEFAULT_SETUP;
  }
  return {
    frameMs: asked.value.frame_ms ?? DEFAULT_SETUP.frameMs,
    bufferFrames: asked.value.buffer_frames ?? DEFAULT_SETUP.bufferFrames,
  };
}

let sound: CallSound | null = null;

function soundOfCalls(failed: () => void): CallSound {
  if (sound === null) {
    const made = new CallSound(startSound, setup, callSend, failed);
    callFrames((seq, data) => made.frame(seq, data));
    sound = made;
  }
  return sound;
}

export function pathText(view: Extract<CallView, { kind: "talking" }>): string {
  const route =
    view.route === "direct" ? TEXT.callDirect : view.route === "relay" ? TEXT.callRelay : null;
  const delay = view.ms === null ? null : TEXT.callDelay(view.ms);
  return [route, delay].filter((part) => part !== null).join(", ");
}

export function CallBarView({
  call,
  name,
  muted,
  problem,
  onAccept,
  onDecline,
  onHangUp,
  onMute,
  onClose,
}: {
  call: CallView;
  name: string;
  muted: boolean;
  problem: string | null;
  onAccept: () => void;
  onDecline: () => void;
  onHangUp: () => void;
  onMute: () => void;
  onClose: () => void;
}) {
  if (call.kind === "none") {
    return null;
  }
  return (
    <section className="call-bar" aria-label={TEXT.callTitle} role="status">
      {call.kind === "calling" ? (
        <>
          <span className="call-line">{TEXT.callCalling(name)}</span>
          <button type="button" className="button outlined" onClick={onHangUp}>
            {TEXT.callStop}
          </button>
        </>
      ) : null}
      {call.kind === "incoming" ? (
        <>
          <span className="call-line">{TEXT.callIncoming(name)}</span>
          <button type="button" className="button filled" onClick={onAccept}>
            {TEXT.callAccept}
          </button>
          <button type="button" className="button outlined" onClick={onDecline}>
            {TEXT.callDecline}
          </button>
        </>
      ) : null}
      {call.kind === "talking" ? (
        <>
          <span className="call-line">
            {TEXT.callTalking(name)}
            <span className="quiet"> {pathText(call)}</span>
          </span>
          <button type="button" className="button outlined" aria-pressed={muted} onClick={onMute}>
            {muted ? TEXT.callUnmute : TEXT.callMute}
          </button>
          <button type="button" className="button filled" onClick={onHangUp}>
            {TEXT.callHangUp}
          </button>
        </>
      ) : null}
      {call.kind === "ended" ? (
        <>
          <span className="call-line">{problem ?? call.text}</span>
          <button type="button" className="button outlined" onClick={onClose}>
            {TEXT.callClose}
          </button>
        </>
      ) : null}
    </section>
  );
}

export function CallBar({ call }: { call: CallView }) {
  const [names, setNames] = useState<Record<string, string>>({});
  const [muted, setMuted] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const person = call.kind === "none" ? null : call.person;

  useEffect(() => {
    const calls = soundOfCalls(() => {
      setProblem(TEXT.callNoMicrophone);
      void callHangUp();
    });
    calls.show(call);
    if (call.kind === "calling" || call.kind === "incoming") {
      setProblem(null);
      setMuted(false);
    }
  }, [call]);

  useEffect(() => {
    if (person !== null && names[person] === undefined) {
      void friendsList().then((listed) => {
        if (listed.ok) {
          setNames(Object.fromEntries(listed.value.map((friend) => [friend.person, friend.name])));
        }
      });
    }
  }, [person, names]);

  return (
    <CallBarView
      call={call}
      name={person === null ? "" : (names[person] ?? TEXT.callFriend)}
      muted={muted}
      problem={problem}
      onAccept={() => void callAnswer(true)}
      onDecline={() => void callAnswer(false)}
      onHangUp={() => void callHangUp()}
      onMute={() => {
        soundOfCalls(() => undefined).mute(!muted);
        setMuted(!muted);
      }}
      onClose={() => void callDismiss()}
    />
  );
}
