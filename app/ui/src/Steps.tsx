import { type FormEvent, type ReactNode, useState } from "react";

import { TEXT } from "./wording";

const WORDS = 7;

export function Step({
  title,
  why,
  count,
  children,
  onSubmit,
}: {
  title: string;
  why?: string;
  count?: string;
  children: ReactNode;
  onSubmit?: () => void;
}) {
  const submit = (event: FormEvent) => {
    event.preventDefault();
    onSubmit?.();
  };
  return (
    <form className="step" onSubmit={submit} autoComplete="off">
      {count === undefined ? null : <p className="step-count">{count}</p>}
      <h2 className="step-title">{title}</h2>
      {why === undefined ? null : <p className="step-why">{why}</p>}
      {children}
    </form>
  );
}

export function Refused({ text }: { text?: string }) {
  return text === undefined ? null : (
    <p className="refusal" role="alert">
      {text}
    </p>
  );
}

export function Buttons({
  done,
  busy,
  cancel,
  onCancel,
}: {
  done: string;
  busy?: boolean;
  cancel?: string;
  onCancel: () => void;
}) {
  return (
    <div className="step-buttons">
      <button type="submit" className="button filled" disabled={busy === true}>
        {done}
      </button>
      <button type="button" className="button outlined" onClick={onCancel}>
        {cancel ?? TEXT.cancel}
      </button>
    </div>
  );
}

export function PassphraseStep({
  count,
  refusal,
  busy,
  onDone,
  onCancel,
}: {
  count?: string;
  refusal?: string;
  busy?: boolean;
  onDone: (passphrase: string, repeat: string) => void;
  onCancel: () => void;
}) {
  const [passphrase, setPassphrase] = useState("");
  const [repeat, setRepeat] = useState("");

  return (
    <Step
      title={TEXT.passphraseTitle}
      why={TEXT.passphraseWhy}
      count={count}
      onSubmit={() => onDone(passphrase, repeat)}
    >
      <label className="field">
        <span>{TEXT.passphrase}</span>
        <input
          type="password"
          name="passphrase"
          autoFocus
          autoComplete="new-password"
          value={passphrase}
          onChange={(event) => setPassphrase(event.target.value)}
        />
      </label>
      <label className="field">
        <span>{TEXT.passphraseAgain}</span>
        <input
          type="password"
          name="repeat"
          autoComplete="new-password"
          value={repeat}
          onChange={(event) => setRepeat(event.target.value)}
        />
      </label>
      <Refused text={refusal} />
      <Buttons done={TEXT.next} busy={busy} onCancel={onCancel} />
    </Step>
  );
}

export function NameStep({
  count,
  why,
  hint,
  refusal,
  busy,
  onDone,
  onCancel,
}: {
  count?: string;
  why?: string;
  hint: string;
  refusal?: string;
  busy?: boolean;
  onDone: (name: string) => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState(hint);

  return (
    <Step
      title={TEXT.nameTitle}
      why={why ?? TEXT.nameWhy}
      count={count}
      onSubmit={() => onDone(name)}
    >
      <label className="field">
        <span>{TEXT.name}</span>
        <input
          type="text"
          name="device"
          autoFocus
          spellCheck={false}
          value={name}
          onChange={(event) => setName(event.target.value)}
        />
      </label>
      <Refused text={refusal} />
      <Buttons done={TEXT.next} busy={busy} onCancel={onCancel} />
    </Step>
  );
}

export function PhraseStep({
  count,
  words,
  notice,
  onDone,
  onCancel,
}: {
  count?: string;
  words: string[] | null;
  notice?: string;
  onDone: () => void;
  onCancel: () => void;
}) {
  return (
    <Step title={TEXT.phraseTitle} count={count} onSubmit={onDone}>
      <Refused text={notice} />
      <ol className="phrase" aria-label={TEXT.phraseTitle}>
        {(words ?? []).map((word, i) => (
          <li key={i}>
            <span className="place">{i + 1}</span>
            <span className="word">{word}</span>
          </li>
        ))}
      </ol>
      <ul className="phrase-facts">
        <li>{TEXT.phraseOnly}</li>
        <li>{TEXT.phraseThief}</li>
        <li>{TEXT.phraseKeep}</li>
        <li>{TEXT.phraseOnce}</li>
      </ul>
      <Buttons done={TEXT.phraseDone} busy={words === null} onCancel={onCancel} />
    </Step>
  );
}

export function spread(typed: string[], place: number, value: string): string[] {
  const parts = value.trim().split(/\s+/);
  const words = [...typed];
  if (parts.length < 2) {
    words[place] = value.trim();
    return words;
  }
  parts.slice(0, WORDS - place).forEach((part, i) => {
    words[place + i] = part;
  });
  return words;
}

function toNextWord(field: HTMLInputElement) {
  const fields = Array.from(field.form?.querySelectorAll<HTMLInputElement>("input.word") ?? []);
  fields[fields.indexOf(field) + 1]?.focus();
}

export function RepeatStep({
  count,
  busy,
  onDone,
  onBack,
  onCancel,
}: {
  count?: string;
  busy?: boolean;
  onDone: (typed: string) => void;
  onBack: () => void;
  onCancel: () => void;
}) {
  const [typed, setTyped] = useState<string[]>(() => Array.from({ length: WORDS }, () => ""));

  return (
    <Step
      title={TEXT.repeatTitle}
      why={TEXT.repeatWhy}
      count={count}
      onSubmit={() => onDone(typed.join(" "))}
    >
      <ol className="phrase typed">
        {typed.map((word, i) => (
          <li key={i}>
            <label>
              <span className="place">{i + 1}</span>
              <input
                type="text"
                name={`word-${i + 1}`}
                className="word"
                autoFocus={i === 0}
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                value={word}
                onChange={(event) => setTyped(spread(typed, i, event.target.value))}
                onKeyDown={(event) => {
                  if (event.key === " ") {
                    event.preventDefault();
                    toNextWord(event.currentTarget);
                  }
                }}
              />
            </label>
          </li>
        ))}
      </ol>
      <Buttons done={TEXT.repeatDone} busy={busy} onCancel={onCancel} />
      <button type="button" className="link" onClick={onBack}>
        {TEXT.back}
      </button>
    </Step>
  );
}

export function PlantingStep() {
  return (
    <div className="step waiting" role="status">
      <h2 className="step-title">{TEXT.plantingTitle}</h2>
      <p className="step-why">{TEXT.plantingWhy}</p>
    </div>
  );
}

export function FailedStep({
  title,
  message,
  again,
  onAgain,
  onClose,
}: {
  title?: string;
  message: string;
  again?: string;
  onAgain?: () => void;
  onClose: () => void;
}) {
  return (
    <div className="step">
      <h2 className="step-title">{title ?? TEXT.failedTitle}</h2>
      <p className="refusal" role="alert">
        {message}
      </p>
      <div className="step-buttons">
        {onAgain === undefined ? null : (
          <button type="button" className="button filled" onClick={onAgain}>
            {again ?? TEXT.again}
          </button>
        )}
        <button type="button" className="button outlined" onClick={onClose}>
          {TEXT.close}
        </button>
      </div>
    </div>
  );
}
