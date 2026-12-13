import { useState } from "react";

import type { Device, IdentityState, NodeState, Protection } from "./bridge";
import { shortKey } from "./person";
import {
  TEXT,
  actionText,
  checkedText,
  nodeText,
  restoresText,
  roleText,
  severityText,
} from "./wording";

type Present = Extract<IdentityState, { state: "present" }>;

export type NodeLine = { state: NodeState; message: string | null };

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

export function StateLine({ node }: { node: NodeLine }) {
  return (
    <p className={`node-state ${node.state}`} role="status">
      <span className="node-mark" aria-hidden="true" />
      {nodeText(node.state, node.message)}
    </p>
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

function Devices({ devices }: { devices: Device[] }) {
  return (
    <section className="devices" aria-label={TEXT.devices}>
      <h2 className="list-title">{TEXT.devices}</h2>
      <ul className="device-list">
        {devices.map((device) => (
          <li key={device.node} className="device-row">
            <span className="device-name">{device.name === "" ? TEXT.noName : device.name}</span>
            <span className="quiet">
              {device.own ? `${roleText(device.role)}, ${TEXT.thisDevice}` : roleText(device.role)}
            </span>
            <Key value={device.node} />
          </li>
        ))}
      </ul>
    </section>
  );
}

export function Identity({
  identity,
  node,
  onAdd,
  onFinish,
}: {
  identity: Present;
  node?: NodeLine;
  onAdd?: () => void;
  onFinish?: () => void;
}) {
  const listed = identity.root && identity.proved && identity.devices.length > 0;

  return (
    <div className="identity">
      <div className="identity-main">
        <dl className="facts">
          <div className="fact">
            <dt>{TEXT.person}</dt>
            <dd>
              <Key value={identity.person} />
            </dd>
          </div>
          {listed ? null : (
            <div className="fact">
              <dt>{TEXT.device}</dt>
              {identity.node === null || !identity.proved ? (
                <dd className="quiet">
                  {identity.root ? TEXT.finishNotice : TEXT.noNode}
                </dd>
              ) : (
                <dd>
                  {identity.name === null || identity.name === "" ? null : (
                    <span className="device-name">{identity.name}</span>
                  )}
                  {identity.role === null ? null : (
                    <span className="quiet">{roleText(identity.role)}</span>
                  )}
                  <Key value={identity.node} />
                </dd>
              )}
            </div>
          )}
        </dl>
        {listed ? <Devices devices={identity.devices} /> : null}
        {node === undefined || !identity.proved ? null : <StateLine node={node} />}
        {identity.root ? null : <p className="quiet not-root">{TEXT.notRoot}</p>}
        {identity.root && !identity.proved ? (
          <button type="button" className="button filled" onClick={onFinish}>
            {TEXT.finishTitle}
          </button>
        ) : null}
        {listed ? (
          <button type="button" className="button outlined" onClick={onAdd}>
            {TEXT.addDevice}
          </button>
        ) : null}
      </div>
      {identity.protection === null ? null : <ProtectionFacts protection={identity.protection} />}
    </div>
  );
}
