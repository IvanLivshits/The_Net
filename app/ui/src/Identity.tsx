import { useState } from "react";

import type { IdentityState, Protection } from "./bridge";
import { shortKey } from "./person";
import {
  TEXT,
  actionText,
  checkedText,
  restoresText,
  severityText,
} from "./wording";

type Present = Extract<IdentityState, { state: "present" }>;

export function Key({ value, open }: { value: string; open?: boolean }) {
  const [whole, setWhole] = useState(open === true);

  if (whole) {
    return <span className="key whole">{value}</span>;
  }
  return (
    <button type="button" className="key short" title={TEXT.showFull} onClick={() => setWhole(true)}>
      {shortKey(value)}
    </button>
  );
}

function ProtectionFacts({ protection }: { protection: Protection }) {
  return (
    <section className="protection" aria-label={TEXT.protection}>
      <dl className="facts">
        <div className="fact">
          <dt>{TEXT.restoredBy}</dt>
          <dd>{restoresText(protection)}</dd>
        </div>
        <div className="fact">
          <dt>{TEXT.rotationsLeft}</dt>
          <dd className="number">{protection.rotations_left}</dd>
        </div>
        {protection.mode === "stored" ? null : (
          <div className="fact">
            <dt>{TEXT.phraseChecked}</dt>
            <dd>{checkedText(protection.checked_days)}</dd>
          </div>
        )}
      </dl>
      {protection.warnings.length === 0 ? (
        <p className="quiet">{TEXT.noWarnings}</p>
      ) : (
        <ul className="warnings">
          {protection.warnings.map((warning, i) => (
            <li key={i} className={`warning ${warning.severity}`}>
              <span className="severity">{severityText(warning.severity)}</span>
              <span className="warning-text">
                {warning.text}
                {actionText(warning) === null ? null : (
                  <span className="action"> {actionText(warning)}</span>
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function Identity({ identity }: { identity: Present }) {
  return (
    <div className="identity">
      <dl className="facts">
        <div className="fact">
          <dt>{TEXT.person}</dt>
          <dd>
            <Key value={identity.person} />
          </dd>
        </div>
        <div className="fact">
          <dt>{TEXT.device}</dt>
          {identity.node === null ? (
            <dd className="quiet">{TEXT.noNode}</dd>
          ) : (
            <dd>
              {identity.name === null || identity.name === "" ? null : (
                <span className="device-name">{identity.name}</span>
              )}
              <Key value={identity.node} />
            </dd>
          )}
        </div>
      </dl>
      {identity.protection === null ? null : <ProtectionFacts protection={identity.protection} />}
    </div>
  );
}
