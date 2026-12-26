import { useRef, useState } from "react";

import {
  type IdentityState,
  type Services,
  deviceFinish,
  join,
  joinCancel,
  joinPlace,
} from "./bridge";
import { Blocked, type Choose, Consent } from "./Consent";
import { JOIN_STEPS, type Joining, type JoiningEvent, joinStep } from "./flow";
import { Code } from "./Pair";
import { StepScreen } from "./Screen";
import { Buttons, FailedStep, NameStep, Refused, Step } from "./Steps";
import { TEXT, stepText } from "./wording";

export function SharedNoticeStep({
  title,
  count,
  text,
  onDone,
  onCancel,
}: {
  title: string;
  count?: string;
  text: string;
  onDone: () => void;
  onCancel: () => void;
}) {
  return (
    <Step title={title} why={text} count={count} onSubmit={onDone}>
      <Buttons done={TEXT.next} onCancel={onCancel} />
    </Step>
  );
}

export function InviteFieldStep({
  count,
  refusal,
  onDone,
  onCancel,
}: {
  count?: string;
  refusal?: string;
  onDone: (invite: string) => void;
  onCancel: () => void;
}) {
  const [invite, setInvite] = useState("");

  return (
    <Step
      title={TEXT.joinInviteTitle}
      why={TEXT.joinInviteWhy}
      count={count}
      onSubmit={() => onDone(invite)}
    >
      <label className="field">
        <span>{TEXT.joinInvite}</span>
        <textarea
          name="invite"
          className="invite-field"
          rows={4}
          autoFocus
          spellCheck={false}
          autoCapitalize="none"
          value={invite}
          onChange={(event) => setInvite(event.target.value)}
        />
      </label>
      <Refused text={refusal} />
      <Buttons done={TEXT.next} onCancel={onCancel} />
    </Step>
  );
}

export function CodeStep({
  count,
  code,
  onCancel,
}: {
  count?: string;
  code?: string;
  onCancel: () => void;
}) {
  return (
    <div className="step" role="status">
      {count === undefined ? null : <p className="step-count">{count}</p>}
      <h2 className="step-title">{code === undefined ? TEXT.joinConnecting : TEXT.joinCodeTitle}</h2>
      {code === undefined ? null : (
        <>
          <p className="step-why">{TEXT.joinCodeWhy}</p>
          <Code code={code} />
        </>
      )}
      <div className="step-buttons">
        <button type="button" className="button outlined" onClick={onCancel}>
          {TEXT.cancel}
        </button>
      </div>
    </div>
  );
}

export function Join({
  joining,
  send,
  services,
  problem,
  choose,
  onJoined,
}: {
  joining: Joining;
  send: (event: JoiningEvent) => void;
  services: Services | null;
  problem: string | null;
  choose: Choose;
  onJoined: (identity: IdentityState) => void;
}) {
  const at = joinStep(joining);
  const count = at === null ? undefined : stepText(at, JOIN_STEPS);
  const invite = useRef("");
  const cancel = () => {
    invite.current = "";
    void joinCancel();
    send({ type: "cancel" });
  };

  switch (joining.step) {
    case "closed":
      return null;
    case "relays":
      return (
        <StepScreen>
          <Consent
            services={services === null ? null : { ...services, shared: null }}
            problem={problem}
            count={count}
            choose={choose}
            onAnswered={(on) => send({ type: "relays_answered", on })}
            onCancel={cancel}
          />
        </StepScreen>
      );
    case "blocked":
      return services === null ? null : (
        <StepScreen>
          <Blocked
            services={services}
            choose={choose}
            onUse={() => send({ type: "relays_answered", on: true })}
            onClose={cancel}
          />
        </StepScreen>
      );
    case "name":
      return (
        <StepScreen>
          <NameStep
            count={count}
            why={TEXT.joinNameWhy}
            hint={joining.hint}
            onCancel={cancel}
            onDone={(name) => {
              send({ type: "named", name });
              void join(name, invite.current).then((joined) => {
                invite.current = "";
                if (joined.ok) {
                  onJoined(joined.value);
                } else {
                  send({ type: "failed", text: joined.text });
                }
              });
            }}
          />
        </StepScreen>
      );
    case "invite":
      return (
        <StepScreen>
          <InviteFieldStep
            key={joining.refusal}
            count={count}
            refusal={joining.refusal}
            onCancel={cancel}
            onDone={(pasted) => {
              void joinPlace(pasted).then((placed) => {
                if (placed.ok) {
                  invite.current = pasted;
                  send({ type: "placed", notice: placed.value.shared });
                } else {
                  send({ type: "refused", text: placed.text });
                }
              });
            }}
          />
        </StepScreen>
      );
    case "notice":
      return (
        <StepScreen>
          <SharedNoticeStep
            title={TEXT.joinSharedTitle}
            count={count}
            text={joining.text}
            onCancel={cancel}
            onDone={() => send({ type: "continued" })}
          />
        </StepScreen>
      );
    case "waiting":
      return (
        <StepScreen>
          <CodeStep count={count} code={joining.code} onCancel={cancel} />
        </StepScreen>
      );
    case "failed":
      return (
        <StepScreen>
          <FailedStep
            title={TEXT.joinFailedTitle}
            message={joining.text}
            onAgain={() => send({ type: "again" })}
            onClose={cancel}
          />
        </StepScreen>
      );
  }
}

export function FinishStep({
  hint,
  refusal,
  busy,
  onDone,
  onCancel,
}: {
  hint: string;
  refusal?: string;
  busy?: boolean;
  onDone: (passphrase: string, name: string) => void;
  onCancel: () => void;
}) {
  const [passphrase, setPassphrase] = useState("");
  const [name, setName] = useState(hint);

  return (
    <Step title={TEXT.finishTitle} why={TEXT.finishWhy} onSubmit={() => onDone(passphrase, name)}>
      <label className="field">
        <span>{TEXT.passphrase}</span>
        <input
          type="password"
          name="passphrase"
          autoFocus
          autoComplete="off"
          value={passphrase}
          onChange={(event) => setPassphrase(event.target.value)}
        />
      </label>
      <label className="field">
        <span>{TEXT.name}</span>
        <input
          type="text"
          name="device"
          spellCheck={false}
          value={name}
          onChange={(event) => setName(event.target.value)}
        />
      </label>
      <Refused text={refusal} />
      <Buttons done={TEXT.finish} busy={busy} onCancel={onCancel} />
    </Step>
  );
}

export function Finish({
  hint,
  onDone,
  onCancel,
}: {
  hint: string;
  onDone: (identity: IdentityState) => void;
  onCancel: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<string | undefined>(undefined);

  return (
    <StepScreen>
      <FinishStep
        key={refusal}
        hint={hint}
        refusal={refusal}
        busy={busy}
        onCancel={onCancel}
        onDone={(passphrase, name) => {
          setBusy(true);
          void deviceFinish(passphrase, name).then((finished) => {
            setBusy(false);
            if (finished.ok) {
              onDone(finished.value);
            } else {
              setRefusal(finished.text);
            }
          });
        }}
      />
    </StepScreen>
  );
}
