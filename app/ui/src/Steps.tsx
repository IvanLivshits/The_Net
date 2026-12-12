import { type FormEvent, type ReactNode, useState } from "react";

import { TEXT } from "./wording";

const WORDS = 7;

function Step({
  title,
  why,
  wide,
  children,
  onSubmit,
}: {
  title: string;
  why?: string;
  wide?: boolean;
  children: ReactNode;
  onSubmit?: () => void;
}) {
  const submit = (event: FormEvent) => {
    event.preventDefault();
    onSubmit?.();
  };
  return (
    <form className={wide === true ? "step wide" : "step"} onSubmit={submit} autoComplete="off">
      <h2 className="step-title">{title}</h2>
      {why === undefined ? null : <p className="step-why">{why}</p>}
      {children}
    </form>
  );
}

function Refused({ text }: { text?: string }) {
  return text === undefined ? null : (
    <p className="refusal" role="alert">
      {text}
    </p>
  );
}

function Buttons({
  done,
  busy,
  onCancel,
}: {
  done: string;
  busy?: boolean;
  onCancel: () => void;
}) {
  return (
    <div className="step-buttons">
      <button type="submit" className="button filled" disabled={busy === true}>
        {done}
      </button>
      <button type="button" className="button outlined" onClick={onCancel}>
        {TEXT.cancel}
      </button>
    </div>
  );
}

export function PassphraseStep({
  refusal,
  busy,
  onDone,
  onCancel,
}: {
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
  hint,
  refusal,
  busy,
  onDone,
  onCancel,
}: {
  hint: string;
  refusal?: string;
  busy?: boolean;
  onDone: (name: string) => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState(hint);

  return (
    <Step title={TEXT.nameTitle} why={TEXT.nameWhy} onSubmit={() => onDone(name)}>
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
  words,
  notice,
  onDone,
  onCancel,
}: {
  words: string[] | null;
  notice?: string;
  onDone: () => void;
  onCancel: () => void;
}) {
  return (
    <Step title={TEXT.phraseTitle} wide onSubmit={onDone}>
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
  busy,
  onDone,
  onBack,
  onCancel,
}: {
  busy?: boolean;
  onDone: (typed: string) => void;
  onBack: () => void;
  onCancel: () => void;
}) {
  const [typed, setTyped] = useState<string[]>(() => Array.from({ length: WORDS }, () => ""));

  return (
    <Step title={TEXT.repeatTitle} why={TEXT.repeatWhy} wide onSubmit={() => onDone(typed.join(" "))}>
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

export function FailedStep({ message, onClose }: { message: string; onClose: () => void }) {
  return (
    <div className="step">
      <h2 className="step-title">{TEXT.failedTitle}</h2>
      <p className="refusal" role="alert">
        {message}
      </p>
      <div className="step-buttons">
        <button type="button" className="button outlined" onClick={onClose}>
          {TEXT.close}
        </button>
      </div>
    </div>
  );
}
