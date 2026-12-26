import { useState } from "react";

import type { Device, IdentityState, NodeState, Protection, Services } from "./bridge";
import { type Checking, NOT_CHECKED, reachOf } from "./flow";
import { shortKey } from "./person";
import {
  TEXT,
  actionText,
  checkedAtText,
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

function reachText(device: Device, checking: Checking): string | null {
  if (device.own) {
    return null;
  }
  const reach = reachOf(checking, device.node);
  if (reach !== undefined) {
    return reach.text;
  }
  return checking.busy ? TEXT.checking : TEXT.notChecked;
}

function Devices({
  devices,
  checking,
  onCheck,
  onRemove,
}: {
  devices: Device[];
  checking: Checking;
  onCheck?: () => void;
  onRemove?: (device: Device) => void;
}) {
  const others = devices.some((device) => !device.own);

  return (
    <section className="devices" aria-label={TEXT.devices}>
      <div className="list-head">
        <h2 className="list-title">{TEXT.devices}</h2>
        {others ? (
          <span className="list-check">
            <span className="quiet" role="status">
              {checking.busy
                ? TEXT.checking
                : checking.probed === null
                  ? TEXT.notChecked
                  : checkedAtText(checking.probed.at)}
            </span>
            <button type="button" className="link" disabled={checking.busy} onClick={onCheck}>
              {TEXT.checkAgain}
            </button>
          </span>
        ) : null}
      </div>
      <ul className="device-list">
        {devices.map((device) => {
          const reach = reachText(device, checking);
          const online = reachOf(checking, device.node)?.online === true;
          return (
            <li key={device.node} className="device-row">
              <span className="device-line">
                <span className="device-name">
                  {device.name === "" ? TEXT.noName : device.name}
                </span>
                <span className="quiet">
                  {device.own
                    ? `${roleText(device.role)}, ${TEXT.thisDevice}`
                    : roleText(device.role)}
                </span>
                <Key value={device.node} />
              </span>
              {reach === null ? null : (
                <span className="device-line">
                  <span className={online ? "reach online" : "reach"}>{reach}</span>
                  <button type="button" className="link" onClick={() => onRemove?.(device)}>
                    {TEXT.remove}…
                  </button>
                </span>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function Removed({ onReset }: { onReset?: () => void }) {
  return (
    <div className="removed" role="alert">
      <h2 className="step-title">{TEXT.removedTitle}</h2>
      <p className="step-why">{TEXT.removedWhy}</p>
      <button type="button" className="button filled" onClick={onReset}>
        {TEXT.reset}
      </button>
    </div>
  );
}

export function Identity({
  identity,
  node,
  services,
  checking,
  onRelays,
  onAdd,
  onFriends,
  onFinish,
  onCheck,
  onRemove,
  onReset,
}: {
  identity: Present;
  node?: NodeLine;
  services?: Services | null;
  checking?: Checking;
  onRelays?: () => void;
  onAdd?: () => void;
  onFriends?: () => void;
  onFinish?: () => void;
  onCheck?: () => void;
  onRemove?: (device: Device) => void;
  onReset?: () => void;
}) {
  const listed = identity.root && identity.proved && identity.devices.length > 0;

  if (!identity.root && node?.state === "removed") {
    return (
      <div className="identity">
        <Removed onReset={onReset} />
      </div>
    );
  }

  return (
    <div className="identity">
      <div className="identity-main">
        <div className="identity-top">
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
          <div className="identity-actions">
            {listed ? (
              <button type="button" className="button outlined" onClick={onAdd}>
                {TEXT.addDevice}
              </button>
            ) : null}
            {identity.proved ? (
              <button type="button" className="button outlined" onClick={onFriends}>
                {TEXT.friends}
              </button>
            ) : null}
          </div>
        </div>
        {listed ? (
          <Devices
            devices={identity.devices}
            checking={checking ?? NOT_CHECKED}
            onCheck={onCheck}
            onRemove={onRemove}
          />
        ) : null}
        {node === undefined || !identity.proved ? null : <StateLine node={node} />}
        {services === undefined || services === null || services.shared === null ? null : (
          <p className="quiet shared-relay">{services.shared}</p>
        )}
        {services === undefined || services === null || !identity.proved ? null : (
          <button type="button" className="link" onClick={onRelays}>
            {services.choice === "on" ? TEXT.relaysStop : TEXT.relaysUse}…
          </button>
        )}
        {identity.root ? null : <p className="quiet not-root">{TEXT.notRoot}</p>}
        {identity.root || !identity.proved ? null : (
          <button type="button" className="link" onClick={onReset}>
            {TEXT.reset}…
          </button>
        )}
        {identity.root && !identity.proved ? (
          <button type="button" className="button filled" onClick={onFinish}>
            {TEXT.finishTitle}
          </button>
        ) : null}
      </div>
      {identity.protection === null ? null : <ProtectionFacts protection={identity.protection} />}
    </div>
  );
}
