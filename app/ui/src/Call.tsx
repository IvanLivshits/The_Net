import { useEffect, useState } from "react";

import {
  type CallView,
  callAnswer,
  callDismiss,
  callHangUp,
  callMute,
  friendsList,
} from "./bridge";
import { TEXT } from "./wording";

function pathText(view: Extract<CallView, { kind: "talking" }>): string {
  const route =
    view.route === "direct" ? TEXT.callDirect : view.route === "relay" ? TEXT.callRelay : null;
  const delay = view.ms === null ? null : TEXT.callDelay(view.ms);
  return [route, delay].filter((part) => part !== null).join(", ");
}

function CallBarView({
  call,
  name,
  muted,
  onAccept,
  onDecline,
  onHangUp,
  onMute,
  onClose,
}: {
  call: CallView;
  name: string;
  muted: boolean;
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
          {call.microphone !== null && !muted ? (
            <span className="call-note">{call.microphone}</span>
          ) : null}
          {call.devices === null ? null : <span className="call-note">{call.devices}</span>}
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
          <span className="call-line">{call.text}</span>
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
  const person = call.kind === "none" ? null : call.person;

  useEffect(() => {
    if (call.kind !== "talking") {
      setMuted(false);
    }
  }, [call.kind]);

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
      onAccept={() => void callAnswer(true)}
      onDecline={() => void callAnswer(false)}
      onHangUp={() => void callHangUp()}
      onMute={() => {
        void callMute(!muted);
        setMuted(!muted);
      }}
      onClose={() => void callDismiss()}
    />
  );
}
