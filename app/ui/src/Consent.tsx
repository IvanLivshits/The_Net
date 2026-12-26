import { useState } from "react";

import type { Services, Told } from "./bridge";
import { FailedStep, Refused } from "./Steps";
import { TEXT } from "./wording";

export type Choose = (on: boolean) => Promise<Told<Services>>;

function Sentences({ title, sentences }: { title: string; sentences: string[] }) {
  return (
    <section className="notice-part">
      <h3 className="notice-title">{title}</h3>
      <ul className="notice-list">
        {sentences.map((sentence) => (
          <li key={sentence}>{sentence}</li>
        ))}
      </ul>
    </section>
  );
}

export function ConsentStep({
  services,
  count,
  refusal,
  busy,
  other,
  onUse,
  onOther,
  onCancel,
}: {
  services: Services;
  count?: string;
  refusal?: string;
  busy?: boolean;
  other?: string;
  onUse: () => void;
  onOther: () => void;
  onCancel?: () => void;
}) {
  const notice = services.notice;

  return (
    <div className="step consent">
      {count === undefined ? null : <p className="step-count">{count}</p>}
      <h2 className="step-title">{TEXT.relaysTitle}</h2>
      {services.shared === null ? null : <p className="step-why shared-relay">{services.shared}</p>}
      <p className="step-why">{notice.operator}</p>
      <div className="notice">
        <Sentences title={TEXT.relaysSee} sentences={notice.sees} />
        <Sentences title={TEXT.relaysCannotSee} sentences={notice.cannot_see} />
      </div>
      <p className="step-why">{notice.without}</p>
      <Refused text={refusal} />
      <div className="step-buttons">
        <button type="button" className="button filled" disabled={busy === true} onClick={onUse}>
          {TEXT.relaysUse}
        </button>
        <button type="button" className="button outlined" disabled={busy === true} onClick={onOther}>
          {other ?? TEXT.relaysNotNow}
        </button>
      </div>
      {onCancel === undefined ? null : (
        <button type="button" className="link" onClick={onCancel}>
          {TEXT.cancel}
        </button>
      )}
    </div>
  );
}

export function StopStep({
  services,
  refusal,
  busy,
  onStop,
  onCancel,
}: {
  services: Services;
  refusal?: string;
  busy?: boolean;
  onStop: () => void;
  onCancel: () => void;
}) {
  return (
    <div className="step">
      <h2 className="step-title">{TEXT.relaysStop}</h2>
      <p className="step-why">{services.notice.without}</p>
      <Refused text={refusal} />
      <div className="step-buttons">
        <button type="button" className="button filled" disabled={busy === true} onClick={onStop}>
          {TEXT.relaysStopDone}
        </button>
        <button type="button" className="button outlined" onClick={onCancel}>
          {TEXT.cancel}
        </button>
      </div>
    </div>
  );
}

export function BlockedStep({
  services,
  refusal,
  busy,
  onUse,
  onClose,
}: {
  services: Services;
  refusal?: string;
  busy?: boolean;
  onUse: () => void;
  onClose: () => void;
}) {
  return (
    <div className="step">
      <h2 className="step-title">{TEXT.joinBlockedTitle}</h2>
      <p className="step-why">{TEXT.joinBlockedWhy}</p>
      <p className="step-why">{services.notice.without}</p>
      <Refused text={refusal} />
      <div className="step-buttons">
        <button type="button" className="button filled" disabled={busy === true} onClick={onUse}>
          {TEXT.relaysUse}
        </button>
        <button type="button" className="button outlined" onClick={onClose}>
          {TEXT.close}
        </button>
      </div>
    </div>
  );
}

export function useChoice(choose: Choose, onAnswered: (on: boolean) => void) {
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<string | undefined>(undefined);
  const answer = (on: boolean) => {
    setBusy(true);
    void choose(on).then((chosen) => {
      setBusy(false);
      if (chosen.ok) {
        setRefusal(undefined);
        onAnswered(on);
      } else {
        setRefusal(chosen.text);
      }
    });
  };
  return { busy, refusal, answer };
}

export function Consent({
  services,
  problem,
  count,
  choose,
  onAnswered,
  onCancel,
}: {
  services: Services | null;
  problem: string | null;
  count?: string;
  choose: Choose;
  onAnswered: (on: boolean) => void;
  onCancel?: () => void;
}) {
  const { busy, refusal, answer } = useChoice(choose, onAnswered);

  if (services === null) {
    return problem === null ? null : (
      <FailedStep
        title={TEXT.relaysNoRead}
        message={problem}
        onClose={onCancel ?? (() => onAnswered(false))}
      />
    );
  }
  return (
    <ConsentStep
      services={services}
      count={count}
      refusal={refusal}
      busy={busy}
      onUse={() => answer(true)}
      onOther={() => answer(false)}
      onCancel={onCancel}
    />
  );
}

export function Relays({
  services,
  choose,
  onClose,
}: {
  services: Services;
  choose: Choose;
  onClose: () => void;
}) {
  const { busy, refusal, answer } = useChoice(choose, onClose);

  if (services.choice === "on") {
    return (
      <StopStep
        services={services}
        refusal={refusal}
        busy={busy}
        onStop={() => answer(false)}
        onCancel={onClose}
      />
    );
  }
  return (
    <ConsentStep
      services={services}
      refusal={refusal}
      busy={busy}
      other={TEXT.cancel}
      onUse={() => answer(true)}
      onOther={onClose}
    />
  );
}

export function Blocked({
  services,
  choose,
  onUse,
  onClose,
}: {
  services: Services;
  choose: Choose;
  onUse: () => void;
  onClose: () => void;
}) {
  const { busy, refusal, answer } = useChoice(choose, onUse);

  return (
    <BlockedStep
      services={services}
      refusal={refusal}
      busy={busy}
      onUse={() => answer(true)}
      onClose={onClose}
    />
  );
}
