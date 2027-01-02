import { type ReactNode, useEffect, useState } from "react";

import {
  type AssistantView,
  type ModelEvent,
  type ModelRow,
  type Told,
  type TrialView,
  modelAllow,
  modelAsk,
  modelCancel,
  modelClose,
  modelDelete,
  modelDownload,
  modelPause,
  modelView,
} from "./bridge";
import { AssistantTalk } from "./AssistantTalk";
import { copyText } from "./Pair";
import { StepScreen } from "./Screen";
import { TEXT } from "./wording";

type Progress = { id: string; line: string; percent: number };

export function Assistant({
  tabs,
  onEvents,
}: {
  tabs: ReactNode;
  onEvents: (told: (event: ModelEvent) => void) => () => void;
}) {
  const [view, setView] = useState<AssistantView | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [progress, setProgress] = useState<Progress | null>(null);
  const [chosen, setChosen] = useState<string | null>(null);
  const [request, setRequest] = useState<string | null>(null);
  const [answer, setAnswer] = useState("");
  const [trial, setTrial] = useState<TrialView | null>(null);
  const [asking, setAsking] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);

  const take = (shown: Told<AssistantView>) => {
    if (shown.ok) {
      setView(shown.value);
      setProblem(null);
    } else {
      setProblem(shown.text);
    }
  };

  const refresh = () => {
    void modelView().then((shown) => {
      if (shown.ok) {
        setView(shown.value);
      } else {
        setProblem(shown.text);
      }
    });
  };

  useEffect(() => {
    refresh();
    const stop = onEvents((event) => {
      if (event.kind === "model") {
        setProgress(null);
        refresh();
      } else if (event.kind === "model_progress") {
        setProgress(event);
      } else {
        setAnswer((before) => before + event.text);
      }
    });
    return () => {
      stop();
      void modelClose();
    };
  }, [onEvents]);

  if (view === null) {
    return (
      <StepScreen>
        {tabs}
        <AssistantTalk />
        <h2 className="step-title">{TEXT.assistantTitle}</h2>
        {problem === null ? null : (
          <p className="problem" role="alert">
            {problem}
          </p>
        )}
      </StepScreen>
    );
  }

  const there = view.models.filter((model) => model.state.kind === "there");
  const tried = there.find((model) => model.id === chosen) ?? there[0];
  const ask = () => {
    if (tried === undefined) {
      return;
    }
    setAsking(true);
    setAnswer("");
    setTrial(null);
    void modelAsk(tried.id, request ?? view.request).then((done) => {
      setAsking(false);
      if (done.ok) {
        setTrial(done.value);
        setAnswer(done.value.answer);
        setProblem(null);
      } else {
        setProblem(done.text);
      }
      refresh();
    });
  };
  const copy = (path: string) => {
    void copyText(path).then((done) =>
      setCopied(done ? TEXT.modelPathCopied : TEXT.notCopied),
    );
  };
  const remove = (id: string) => {
    setAnswer("");
    setTrial(null);
    void modelDelete(id).then(take);
  };

  return (
    <StepScreen>
      {tabs}
      <AssistantTalk />
      <h2 className="step-title">{TEXT.assistantTitle}</h2>
      <div className="assistant">
        <p className="step-why assistant-machine">{view.machine}</p>
        {view.consent === null ? null : (
          <section className="assistant-consent" aria-label={TEXT.modelConsent}>
            <h3 className="sound-head">{TEXT.modelConsent}</h3>
            <p>{view.consent.source}</p>
            <p>
              {TEXT.modelHosts} {view.consent.hosts.join(", ")}
            </p>
            <h4 className="assistant-sub">{TEXT.modelSees}</h4>
            <ul>
              {view.consent.sees.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
            <h4 className="assistant-sub">{TEXT.modelCannotSee}</h4>
            <ul>
              {view.consent.cannot_see.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
            <p>{view.consent.after}</p>
            <p className="quiet">{view.consent.asked_once}</p>
            <button
              type="button"
              className="button"
              onClick={() => void modelAllow().then(take)}
            >
              {TEXT.modelAllow}
            </button>
          </section>
        )}
        <section aria-label={TEXT.modelList}>
          <h3 className="sound-head">{TEXT.modelList}</h3>
          <ul className="models">
            {view.models.map((model) => (
              <Row
                key={model.id}
                model={model}
                allowed={view.consent === null}
                progress={
                  progress !== null && progress.id === model.id
                    ? progress
                    : null
                }
                onDownload={() => void modelDownload(model.id).then(take)}
                onPause={() => void modelPause().then(take)}
                onCancel={() => void modelCancel(model.id).then(take)}
                onDelete={() => remove(model.id)}
                onCopy={() => copy(model.path)}
              />
            ))}
          </ul>
          {copied === null ? null : (
            <p className="quiet model-copied" role="status">
              {copied}
            </p>
          )}
        </section>
        {view.note === null ? null : (
          <p className="assistant-note" role="status">
            {view.note}
          </p>
        )}
        {tried === undefined ? null : (
          <section className="assistant-trial" aria-label={TEXT.modelTrial}>
            <h3 className="sound-head">{TEXT.modelTrial}</h3>
            {there.length < 2 ? null : (
              <label className="trial-field">
                <span>{TEXT.modelTrialWith}</span>
                <select
                  value={tried.id}
                  onChange={(event) => setChosen(event.target.value)}
                >
                  {there.map((model) => (
                    <option key={model.id} value={model.id}>
                      {model.name}
                    </option>
                  ))}
                </select>
              </label>
            )}
            <label className="trial-field">
              <span>{TEXT.modelRequest}</span>
              <textarea
                rows={3}
                value={request ?? view.request}
                onChange={(event) => setRequest(event.target.value)}
              />
            </label>
            <button
              type="button"
              className="button"
              disabled={asking}
              onClick={ask}
            >
              {TEXT.modelAsk}
            </button>
            {answer === "" ? null : (
              <p
                className="trial-answer"
                aria-label={TEXT.modelAnswer}
                aria-live="polite"
              >
                {answer}
              </p>
            )}
            {trial === null ? null : (
              <dl className="trial-numbers">
                {trial.numbers.map((number) => (
                  <div key={number.label}>
                    <dt>{number.label}</dt>
                    <dd>{number.value}</dd>
                  </div>
                ))}
              </dl>
            )}
          </section>
        )}
        {problem === null ? null : (
          <p className="problem" role="alert">
            {problem}
          </p>
        )}
      </div>
    </StepScreen>
  );
}

function Row({
  model,
  allowed,
  progress,
  onDownload,
  onPause,
  onCancel,
  onDelete,
  onCopy,
}: {
  model: ModelRow;
  allowed: boolean;
  progress: Progress | null;
  onDownload: () => void;
  onPause: () => void;
  onCancel: () => void;
  onDelete: () => void;
  onCopy: () => void;
}) {
  const state = model.state;
  const cancel = (
    <button
      type="button"
      className="button outlined"
      aria-label={TEXT.modelCancelOf(model.name)}
      onClick={onCancel}
    >
      {TEXT.modelCancel}
    </button>
  );
  return (
    <li className="model" data-state={state.kind}>
      <div className="model-about">
        <p className="model-name">
          <strong>{model.name}</strong>
          {model.fit === null ? null : (
            <span
              className={
                model.recommended ? "model-fit recommended" : "model-fit"
              }
            >
              {model.fit}
            </span>
          )}
        </p>
        <p className="model-line">{model.good_for}</p>
        <p className="quiet model-line">
          {model.size} {TEXT.modelLicence(model.licence)}
        </p>
      </div>
      {state.kind === "absent" ? (
        <div className="model-actions">
          <button
            type="button"
            className="button outlined"
            disabled={!allowed}
            aria-label={TEXT.modelDownloadOf(model.name)}
            onClick={onDownload}
          >
            {TEXT.modelDownload}
          </button>
        </div>
      ) : null}
      {state.kind === "downloading" ? (
        <div className="model-work">
          <progress
            className="model-bar"
            aria-label={TEXT.modelProgressOf(model.name)}
            max={100}
            value={progress?.percent ?? state.percent}
          />
          <p className="quiet model-line" role="status">
            {progress?.line ?? state.line}
          </p>
          <div className="model-actions">
            <button type="button" className="button outlined" onClick={onPause}>
              {TEXT.modelPause}
            </button>
            {cancel}
          </div>
        </div>
      ) : null}
      {state.kind === "part" ? (
        <div className="model-work">
          <progress
            className="model-bar"
            aria-label={TEXT.modelProgressOf(model.name)}
            max={100}
            value={state.percent}
          />
          <p className="quiet model-line">{state.line}</p>
          <div className="model-actions">
            <button
              type="button"
              className="button outlined"
              onClick={onDownload}
            >
              {TEXT.modelContinue}
            </button>
            {cancel}
          </div>
        </div>
      ) : null}
      {state.kind === "checking" ? (
        <p className="quiet model-line" role="status">
          {state.line}
        </p>
      ) : null}
      {state.kind === "there" ? (
        <div className="model-work">
          <p className="model-line">
            <span className="quiet">{TEXT.modelPath}: </span>
            <code className="model-path">{model.path}</code>
          </p>
          <div className="model-actions">
            <button type="button" className="button outlined" onClick={onCopy}>
              {TEXT.modelCopyPath}
            </button>
            <button
              type="button"
              className="button outlined"
              aria-label={TEXT.modelDeleteOf(model.name)}
              onClick={onDelete}
            >
              {TEXT.modelDelete}
            </button>
          </div>
        </div>
      ) : null}
    </li>
  );
}
