import { useState } from "react";

import { type InviteShown, type Qr, inviteAnswer, inviteCancel, inviteStart } from "./bridge";
import type { Pairing, PairingEvent } from "./flow";
import { StepScreen } from "./Screen";
import { Buttons, FailedStep, Refused, Step } from "./Steps";
import { TEXT, inviteLimits, pairedText, spacedCode } from "./wording";

export function QrCode({ qr }: { qr: Qr }) {
  return (
    <svg
      className="qr"
      viewBox={`0 0 ${qr.size} ${qr.size}`}
      width={196}
      height={196}
      shapeRendering="crispEdges"
      role="img"
      aria-label="The invite as a QR code"
    >
      <rect width={qr.size} height={qr.size} fill="#ffffff" />
      <path d={qr.path} fill="#000000" />
    </svg>
  );
}

export function Code({ code }: { code: string }) {
  return (
    <p className="code" aria-label={code.split("").join(" ")}>
      {spacedCode(code)}
    </p>
  );
}

export function AskStep({
  refusal,
  busy,
  onDone,
  onCancel,
}: {
  refusal?: string;
  busy?: boolean;
  onDone: (passphrase: string, role: string) => void;
  onCancel: () => void;
}) {
  const [passphrase, setPassphrase] = useState("");
  const [role, setRole] = useState("full");
  const roles = [
    { id: "full", name: TEXT.roleFull, why: TEXT.roleFullWhy },
    { id: "limited", name: TEXT.roleLimited, why: TEXT.roleLimitedWhy },
  ];

  return (
    <Step title={TEXT.askTitle} why={TEXT.askWhy} onSubmit={() => onDone(passphrase, role)}>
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
      <fieldset className="choice">
        <legend>{TEXT.role}</legend>
        {roles.map((option) => (
          <label key={option.id} className="option">
            <input
              type="radio"
              name="role"
              value={option.id}
              checked={role === option.id}
              onChange={() => setRole(option.id)}
            />
            <span>
              <span className="option-name">{option.name}</span>
              <span className="option-why">{option.why}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <Refused text={refusal} />
      <Buttons done={TEXT.askDone} busy={busy} onCancel={onCancel} />
    </Step>
  );
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

export function InviteStep({
  invite,
  copied,
  onCopy,
  onCancel,
}: {
  invite: InviteShown;
  copied?: boolean | null;
  onCopy: () => void;
  onCancel: () => void;
}) {
  return (
    <div className="step">
      <h2 className="step-title">{TEXT.inviteTitle}</h2>
      <p className="step-why">{TEXT.inviteHow}</p>
      <div className="invite">
        <QrCode qr={invite.qr} />
        <div className="invite-side">
          <p className="invite-text">{invite.text}</p>
          <p className="step-why">{inviteLimits(invite.minutes)}</p>
          {invite.note === null ? null : <p className="step-why invite-note">{invite.note}</p>}
        </div>
      </div>
      {copied === false ? <Refused text={TEXT.notCopied} /> : null}
      <div className="step-buttons">
        <button type="button" className="button filled" onClick={onCopy}>
          {copied === true ? TEXT.copied : TEXT.copy}
        </button>
        <button type="button" className="button outlined" onClick={onCancel}>
          {TEXT.cancel}
        </button>
      </div>
      <p className="quiet" role="status">
        {TEXT.inviteWaiting}
      </p>
    </div>
  );
}

export function RequestStep({
  name,
  code,
  refusal,
  busy,
  onMatch,
  onNoMatch,
}: {
  name: string;
  code: string;
  refusal?: string;
  busy?: boolean;
  onMatch: (name: string) => void;
  onNoMatch: () => void;
}) {
  const [typed, setTyped] = useState(name);

  return (
    <Step title={TEXT.requestTitle} why={TEXT.requestWhy} onSubmit={() => onMatch(typed)}>
      <Code code={code} />
      <label className="field">
        <span>{TEXT.requestName}</span>
        <input
          type="text"
          name="device"
          spellCheck={false}
          value={typed}
          onChange={(event) => setTyped(event.target.value)}
        />
      </label>
      <Refused text={refusal} />
      <Buttons done={TEXT.match} busy={busy} cancel={TEXT.noMatch} onCancel={onNoMatch} />
    </Step>
  );
}

export function PairedStep({ name, onDone }: { name: string; onDone: () => void }) {
  return (
    <div className="step">
      <h2 className="step-title">{TEXT.pairedTitle}</h2>
      <p className="step-why">{pairedText(name)}</p>
      <div className="step-buttons">
        <button type="button" className="button filled" autoFocus onClick={onDone}>
          {TEXT.done}
        </button>
      </div>
    </div>
  );
}

export function Pair({
  pairing,
  send,
  onDone,
}: {
  pairing: Pairing;
  send: (event: PairingEvent) => void;
  onDone: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState<boolean | null>(null);
  const close = () => {
    void inviteCancel();
    setCopied(null);
    send({ type: "cancel" });
    onDone();
  };
  const during = async (work: () => Promise<void>) => {
    setBusy(true);
    try {
      await work();
    } finally {
      setBusy(false);
    }
  };

  switch (pairing.step) {
    case "closed":
      return null;
    case "ask":
      return (
        <StepScreen>
          <AskStep
            key={pairing.refusal}
            refusal={pairing.refusal}
            busy={busy}
            onCancel={close}
            onDone={(passphrase, role) =>
              void during(async () => {
                const shown = await inviteStart(passphrase, role);
                send(
                  shown.ok
                    ? { type: "shown", invite: shown.value }
                    : { type: "refused", text: shown.text },
                );
              })
            }
          />
        </StepScreen>
      );
    case "shown":
      return (
        <StepScreen>
          <InviteStep
            invite={pairing.invite}
            copied={copied}
            onCancel={close}
            onCopy={() => void copyText(pairing.invite.text).then(setCopied)}
          />
        </StepScreen>
      );
    case "request":
      return (
        <StepScreen>
          <RequestStep
            name={pairing.name}
            code={pairing.code}
            refusal={pairing.refusal}
            busy={busy}
            onNoMatch={() =>
              void during(async () => {
                await inviteAnswer(false, "");
                send({ type: "answered" });
              })
            }
            onMatch={(name) =>
              void during(async () => {
                const answered = await inviteAnswer(true, name);
                send(
                  answered.ok ? { type: "answered" } : { type: "refused", text: answered.text },
                );
              })
            }
          />
        </StepScreen>
      );
    case "issuing":
      return (
        <StepScreen>
          <div className="step" role="status">
            <h2 className="step-title">{TEXT.issuing}</h2>
          </div>
        </StepScreen>
      );
    case "paired":
      return (
        <StepScreen>
          <PairedStep name={pairing.name} onDone={close} />
        </StepScreen>
      );
    case "ended":
      return (
        <StepScreen>
          <FailedStep title={TEXT.endedTitle} message={pairing.text} onClose={close} />
        </StepScreen>
      );
  }
}
