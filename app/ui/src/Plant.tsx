import { useEffect, useState } from "react";

import {
  type IdentityState,
  plantCancel,
  plantCheck,
  plantFinish,
  plantName,
  plantNameHint,
  plantPhrase,
  plantStart,
} from "./bridge";
import type { Event, Flow } from "./flow";
import { StepScreen } from "./Screen";
import {
  FailedStep,
  NameStep,
  PassphraseStep,
  PhraseStep,
  PlantingStep,
  RepeatStep,
} from "./Steps";

type Send = (event: Event) => void;

function ShownPhrase({ notice, send, onCancel }: { notice?: string; send: Send; onCancel: () => void }) {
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
  onPlanted,
}: {
  flow: Flow;
  send: Send;
  onPlanted: (identity: IdentityState) => void;
}) {
  const [busy, setBusy] = useState(false);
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
    case "passphrase":
      return (
        <StepScreen>
          <PassphraseStep
            key={flow.refusal}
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
                const hint = await plantNameHint();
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
          <ShownPhrase notice={flow.notice} send={send} onCancel={cancel} />
        </StepScreen>
      );
    case "repeat":
      return (
        <StepScreen>
          <RepeatStep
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
