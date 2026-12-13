import { useState } from "react";

import { type Device, type IdentityState, deviceRemove, deviceReset } from "./bridge";
import { StepScreen } from "./Screen";
import { Buttons, Refused, Step } from "./Steps";
import { TEXT, removeTitle } from "./wording";

export function RemoveStep({
  device,
  advice,
  refusal,
  busy,
  onDone,
  onCancel,
}: {
  device: Device;
  advice: string | null;
  refusal?: string;
  busy?: boolean;
  onDone: (name: string, passphrase: string) => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState("");
  const [passphrase, setPassphrase] = useState("");

  return (
    <Step title={removeTitle(device.name)} onSubmit={() => onDone(name, passphrase)}>
      <p className="step-why">{TEXT.removeLoses}</p>
      <p className="step-why">{TEXT.removeForever}</p>
      {advice === null ? null : <p className="step-why advice">{advice}</p>}
      <label className="field">
        <span>{TEXT.removeName}</span>
        <input
          type="text"
          name="device"
          autoFocus
          spellCheck={false}
          autoComplete="off"
          value={name}
          onChange={(event) => setName(event.target.value)}
        />
      </label>
      <label className="field">
        <span>{TEXT.passphrase}</span>
        <input
          type="password"
          name="passphrase"
          autoComplete="off"
          value={passphrase}
          onChange={(event) => setPassphrase(event.target.value)}
        />
      </label>
      <Refused text={refusal} />
      <Buttons done={TEXT.removeDone} busy={busy} onCancel={onCancel} />
    </Step>
  );
}

export function Remove({
  device,
  advice,
  onDone,
  onCancel,
}: {
  device: Device;
  advice: string | null;
  onDone: (identity: IdentityState) => void;
  onCancel: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<string | undefined>(undefined);

  return (
    <StepScreen>
      <RemoveStep
        device={device}
        advice={advice}
        refusal={refusal}
        busy={busy}
        onCancel={onCancel}
        onDone={(name, passphrase) => {
          setBusy(true);
          void deviceRemove(device.node, name, passphrase).then((removed) => {
            setBusy(false);
            if (removed.ok) {
              onDone(removed.value);
            } else {
              setRefusal(removed.text);
            }
          });
        }}
      />
    </StepScreen>
  );
}

export function ResetStep({
  removed,
  refusal,
  busy,
  onDone,
  onCancel,
}: {
  removed: boolean;
  refusal?: string;
  busy?: boolean;
  onDone: () => void;
  onCancel: () => void;
}) {
  return (
    <Step title={TEXT.resetTitle} onSubmit={onDone}>
      <p className="step-why">{TEXT.resetDeletes}</p>
      <p className="step-why">{TEXT.resetAfter}</p>
      {removed ? null : <p className="step-why">{TEXT.resetStillListed}</p>}
      <Refused text={refusal} />
      <Buttons done={TEXT.resetDone} busy={busy} onCancel={onCancel} />
    </Step>
  );
}

export function Reset({
  removed,
  onDone,
  onCancel,
}: {
  removed: boolean;
  onDone: (identity: IdentityState) => void;
  onCancel: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<string | undefined>(undefined);

  return (
    <StepScreen>
      <ResetStep
        removed={removed}
        refusal={refusal}
        busy={busy}
        onCancel={onCancel}
        onDone={() => {
          setBusy(true);
          void deviceReset().then((reset) => {
            setBusy(false);
            if (reset.ok) {
              onDone(reset.value);
            } else {
              setRefusal(reset.text);
            }
          });
        }}
      />
    </StepScreen>
  );
}
