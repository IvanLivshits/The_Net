import { useEffect, useState } from "react";

import {
  type IdentityState,
  type Services,
  plantCancel,
  plantCheck,
  plantFinish,
  plantName,
  nameHint,
  plantPhrase,
  plantStart,
} from "./bridge";
import { type Choose, Consent } from "./Consent";
import { type Event, type Flow, PLANT_STEPS, plantStep } from "./flow";
import { SharedNoticeStep } from "./Join";
import { StepScreen } from "./Screen";
import {
  FailedStep,
  NameStep,
  PassphraseStep,
  PhraseStep,
  PlantingStep,
  RepeatStep,
} from "./Steps";
import { TEXT, stepText } from "./wording";

type Send = (event: Event) => void;

function ShownPhrase({
  count,
  notice,
  send,
  onCancel,
}: {
  count?: string;
  notice?: string;
  send: Send;
  onCancel: () => void;
}) {
  const [words, setWords] = useState<string[] | null>(null);

  useEffect(() => {
    let live = true;
    void plantPhrase().then((answer) => {
      if (!live) {
        return;
      }
      if (answer.ok) {
        setWords(answer.value);
      } else {
        send({ type: "refused", refusal: answer.refusal });
      }
    });
    return () => {
      live = false;
      setWords(null);
    };
  }, [send]);

  return (
    <PhraseStep
      count={count}
      words={words}
      notice={notice}
      onDone={() => send({ type: "wrote_down" })}
      onCancel={onCancel}
    />
  );
}

function Planting({ send, onPlanted }: { send: Send; onPlanted: (identity: IdentityState) => void }) {
  useEffect(() => {
    let live = true;
    void plantFinish().then((answer) => {
      if (!live) {
        return;
      }
      if (answer.ok) {
        onPlanted(answer.value);
      } else {
        send({ type: "refused", refusal: answer.refusal });
      }
    });
    return () => {
      live = false;
    };
  }, [send, onPlanted]);

  return <PlantingStep />;
}

export function Plant({
  flow,
  send,
  services,
  problem,
  choose,
  onPlanted,
}: {
  flow: Flow;
  send: Send;
  services: Services | null;
  problem: string | null;
  choose: Choose;
  onPlanted: (identity: IdentityState) => void;
}) {
  const [busy, setBusy] = useState(false);
  const at = plantStep(flow);
  const count = at === null ? undefined : stepText(at, PLANT_STEPS.length);
  const cancel = () => {
    void plantCancel();
    send({ type: "cancel" });
  };
  const during = async (work: () => Promise<void>) => {
    setBusy(true);
    try {
      await work();
    } finally {
      setBusy(false);
    }
  };

  switch (flow.step) {
    case "closed":
      return null;
    case "relays":
      return (
        <StepScreen>
          <Consent
            services={services}
            problem={problem}
            count={count}
            choose={choose}
            onAnswered={() => send({ type: "relays_answered" })}
            onCancel={cancel}
          />
        </StepScreen>
      );
    case "notice":
      return (
        <StepScreen>
          <SharedNoticeStep
            title={TEXT.plantSharedTitle}
            count={count}
            text={flow.text}
            onCancel={cancel}
            onDone={() => send({ type: "continued" })}
          />
        </StepScreen>
      );
    case "passphrase":
      return (
        <StepScreen>
          <PassphraseStep
            key={flow.refusal}
            count={count}
            refusal={flow.refusal}
            busy={busy}
            onCancel={cancel}
            onDone={(passphrase, repeat) =>
              void during(async () => {
                const started = await plantStart(passphrase, repeat);
                if (!started.ok) {
                  send({ type: "refused", refusal: started.refusal });
                  return;
                }
                const hint = await nameHint();
                send({ type: "passphrase_accepted", hint: hint.ok ? hint.value : "" });
              })
            }
          />
        </StepScreen>
      );
    case "name":
      return (
        <StepScreen>
          <NameStep
            count={count}
            hint={flow.hint}
            refusal={flow.refusal}
            busy={busy}
            onCancel={cancel}
            onDone={(name) =>
              void during(async () => {
                const named = await plantName(name);
                send(named.ok ? { type: "name_accepted" } : { type: "refused", refusal: named.refusal });
              })
            }
          />
        </StepScreen>
      );
    case "phrase":
      return (
        <StepScreen>
          <ShownPhrase count={count} notice={flow.notice} send={send} onCancel={cancel} />
        </StepScreen>
      );
    case "repeat":
      return (
        <StepScreen>
          <RepeatStep
            count={count}
            busy={busy}
            onCancel={cancel}
            onBack={() => send({ type: "show_again" })}
            onDone={(typed) =>
              void during(async () => {
                const checked = await plantCheck(typed);
                send(
                  checked.ok
                    ? { type: "checked", check: checked.value }
                    : { type: "refused", refusal: checked.refusal },
                );
              })
            }
          />
        </StepScreen>
      );
    case "planting":
      return (
        <StepScreen growing>
          <Planting send={send} onPlanted={onPlanted} />
        </StepScreen>
      );
    case "failed":
      return (
        <StepScreen>
          <FailedStep message={flow.message} onClose={cancel} />
        </StepScreen>
      );
  }
}
