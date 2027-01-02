import { type FormEvent, useEffect, useState } from "react";

import { type TalkView, assistantSay, assistantView } from "./bridge";
import { TEXT } from "./wording";

export function AssistantTalk() {
  const [talk, setTalk] = useState<TalkView | null>(null);
  const [words, setWords] = useState("");
  const [waiting, setWaiting] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  useEffect(() => {
    void assistantView().then((shown) => {
      if (shown.ok) {
        setTalk((before) => before ?? shown.value);
      }
    });
  }, []);

  if (talk === null) {
    return null;
  }

  const say = (event: FormEvent) => {
    event.preventDefault();
    const said = words.trim();
    if (said === "" || waiting !== null) {
      return;
    }
    setWaiting(said);
    setWords("");
    setProblem(null);
    void assistantSay(said).then((shown) => {
      setWaiting(null);
      if (shown.ok) {
        setTalk(shown.value);
      } else {
        setProblem(shown.text);
      }
    });
  };

  return (
    <section className="assistant-talk" aria-label={talk.label}>
      <h2 className="sound-head">{talk.label}</h2>
      {talk.turns.length === 0 && waiting === null ? null : (
        <ol
          className="talk-turns"
          aria-label={TEXT.talkExchange}
          aria-live="polite"
        >
          {talk.turns.map((turn, index) => (
            <li key={index} className="talk-turn">
              <p className="talk-said" aria-label={TEXT.talkYou}>
                {turn.said}
              </p>
              <p className="talk-answer" aria-label={TEXT.talkAssistant}>
                {turn.answer}
              </p>
            </li>
          ))}
          {waiting === null ? null : (
            <li className="talk-turn">
              <p className="talk-said" aria-label={TEXT.talkYou}>
                {waiting}
              </p>
              <p
                className="talk-answer talk-waiting"
                aria-label={TEXT.talkAssistant}
              >
                {TEXT.talkWaiting}
              </p>
            </li>
          )}
        </ol>
      )}
      <form className="talk-form" onSubmit={say}>
        <input
          className="talk-words"
          aria-label={talk.label}
          placeholder={talk.example}
          value={words}
          maxLength={500}
          onChange={(event) => setWords(event.target.value)}
        />
        <button
          className="button"
          type="submit"
          disabled={waiting !== null || words.trim() === ""}
        >
          {TEXT.talkSend}
        </button>
      </form>
      {problem === null ? null : (
        <p className="problem" role="alert">
          {problem}
        </p>
      )}
    </section>
  );
}
