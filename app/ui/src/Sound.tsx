import { type ReactNode, useEffect, useState } from "react";

import {
  type AppSound,
  type Listed,
  type SoundLevel,
  type SoundView,
  numbersSet,
  numbersText,
  soundChoose,
  soundClose,
  soundOpen,
  soundTest,
  soundView,
  soundsListen,
  soundsSet,
} from "./bridge";
import { type NodeLine, StateLine } from "./Identity";
import { copyText } from "./Pair";
import { StepScreen } from "./Screen";
import { TEXT } from "./wording";

const DEFAULT = "";

function DeviceList({
  label,
  devices,
  chosen,
  mark,
  onChoose,
}: {
  label: string;
  devices: Listed[];
  chosen: string | null;
  mark: string;
  onChoose: (id: string | null) => void;
}) {
  return (
    <label className="sound-list">
      <span className="sound-label">{label}</span>
      <select
        value={chosen ?? DEFAULT}
        onChange={(event) => onChoose(event.target.value === DEFAULT ? null : event.target.value)}
      >
        <option value={DEFAULT}>{TEXT.soundDefault}</option>
        {devices.map((device) => (
          <option key={device.id} value={device.id}>
            {device.there ? device.name : `${device.name} (${mark})`}
          </option>
        ))}
      </select>
    </label>
  );
}

export function Sound({
  tabs,
  node,
  level,
  inCall,
}: {
  tabs: ReactNode;
  node: NodeLine;
  level: SoundLevel | null;
  inCall: boolean;
}) {
  const [view, setView] = useState<SoundView | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [played, setPlayed] = useState<string | null>(null);
  const [playing, setPlaying] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);
  const [listened, setListened] = useState<string | null>(null);

  useEffect(() => {
    void soundView().then((shown) => {
      if (shown.ok) {
        setView(shown.value);
      } else {
        setProblem(shown.text);
      }
    });
    void soundOpen();
    return () => {
      void soundClose();
    };
  }, []);

  const choose = (microphone: boolean) => (id: string | null) => {
    void soundChoose(microphone, id).then((shown) => {
      if (shown.ok) {
        setView(shown.value);
        setProblem(null);
      } else {
        setProblem(shown.text);
      }
    });
  };
  const play = () => {
    setPlaying(true);
    void soundTest().then((done) => {
      setPlaying(false);
      setPlayed(done.ok ? done.value : done.text);
    });
  };
  const show = (on: boolean) => {
    void numbersSet(on).then((shown) => {
      if (shown.ok) {
        setView(shown.value);
        setProblem(null);
      } else {
        setProblem(shown.text);
      }
    });
  };
  const copy = () => {
    void numbersText().then(async (text) => {
      if (!text.ok) {
        setCopied(text.text);
      } else if (await copyText(text.value)) {
        setCopied(view?.copied ?? null);
      } else {
        setCopied(TEXT.notCopied);
      }
    });
  };
  const turn = (sound: AppSound, on: boolean) => {
    void soundsSet(sound, on).then((shown) => {
      if (shown.ok) {
        setView(shown.value);
        setProblem(null);
      } else {
        setProblem(shown.text);
      }
    });
  };
  const listen = (sound: AppSound) => {
    void soundsListen(sound).then((done) => setListened(done.ok ? done.value : done.text));
  };
  const busy = inCall || level?.in_call === true;

  return (
    <StepScreen>
      {tabs}
      <h2 className="step-title">{TEXT.soundTitle}</h2>
      <div className="sound-columns">
        <div className="sound-column">
          <section aria-label={TEXT.soundDevices}>
            <h3 className="sound-head">{TEXT.soundDevices}</h3>
            {view === null ? null : (
              <>
                <DeviceList
                  label={TEXT.soundMicrophone}
                  devices={view.microphones}
                  chosen={view.microphone}
                  mark={view.not_there}
                  onChoose={choose(true)}
                />
                <DeviceList
                  label={TEXT.soundSpeaker}
                  devices={view.speakers}
                  chosen={view.speaker}
                  mark={view.not_there}
                  onChoose={choose(false)}
                />
              </>
            )}
            {problem === null ? null : (
              <p className="problem" role="alert">
                {problem}
              </p>
            )}
            <p className="quiet">{TEXT.soundNextCall}</p>
          </section>
          <section aria-label={TEXT.soundCheck}>
            <h3 className="sound-head">{TEXT.soundCheck}</h3>
            <p className="step-why">{TEXT.soundSay}</p>
            {level !== null && level.failed !== null ? (
              <p className="sound-failed" role="status">
                {level.failed}
              </p>
            ) : (
              <meter
                className="sound-level"
                aria-label={TEXT.soundLevel}
                min={0}
                max={1}
                value={level?.level ?? 0}
              />
            )}
            {level === null || level.fallback === null ? null : (
              <p className="quiet sound-fallback">{level.fallback}</p>
            )}
            {busy ? null : (
              <button type="button" className="button outlined" disabled={playing} onClick={play}>
                {TEXT.soundPlay}
              </button>
            )}
            {busy || played === null ? null : (
              <p className="quiet sound-played" role="status">
                {played}
              </p>
            )}
          </section>
        </div>
        <div className="sound-column">
          {view === null ? null : (
            <section aria-label={TEXT.soundsTitle}>
              <h3 className="sound-head">{TEXT.soundsTitle}</h3>
              <ul className="sounds">
                {view.sounds.map((sound) => (
                  <li className="sounds-row" key={sound.id}>
                    <label className="sounds-switch">
                      <input
                        type="checkbox"
                        role="switch"
                        checked={sound.on}
                        onChange={(event) => turn(sound.id, event.target.checked)}
                      />
                      <span>{TEXT.soundsOf[sound.id]}</span>
                    </label>
                    {busy ? null : (
                      <button
                        type="button"
                        className="button outlined sounds-listen"
                        aria-label={TEXT.soundsListenTo(TEXT.soundsOf[sound.id])}
                        onClick={() => listen(sound.id)}
                      >
                        {TEXT.soundsListen}
                      </button>
                    )}
                  </li>
                ))}
              </ul>
              {busy || listened === null ? null : (
                <p className="quiet sounds-listened" role="status">
                  {listened}
                </p>
              )}
            </section>
          )}
          <section aria-label={TEXT.soundConnection}>
            <h3 className="sound-head">{TEXT.soundConnection}</h3>
            <StateLine node={node} />
            {view === null ? null : (
              <>
                <label className="sound-switch">
                  <input
                    type="checkbox"
                    role="switch"
                    checked={view.numbers}
                    onChange={(event) => show(event.target.checked)}
                  />
                  <span>{view.numbers_label}</span>
                </label>
                <button type="button" className="button outlined" onClick={copy}>
                  {view.copy_label}
                </button>
                {copied === null ? null : (
                  <p className="quiet sound-copied" role="status">
                    {copied}
                  </p>
                )}
              </>
            )}
          </section>
        </div>
      </div>
      <p className="quiet sound-stays">{TEXT.soundStays}</p>
    </StepScreen>
  );
}
