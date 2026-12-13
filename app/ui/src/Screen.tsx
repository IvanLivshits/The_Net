import type { ReactNode } from "react";

import type { IdentityState } from "./bridge";
import { Identity, type NodeLine } from "./Identity";
import { Roots } from "./Roots";
import { TEXT } from "./wording";

function Frame({ children }: { children: ReactNode }) {
  return (
    <main className="frame">
      <header className="head">
        <h1 className="mark">THE NET</h1>
        <p className="tagline">Private device-to-device network</p>
      </header>
      <div className="ground" role="presentation" />
      {children}
    </main>
  );
}

export function StepScreen({ children, growing }: { children: ReactNode; growing?: boolean }) {
  return (
    <Frame>
      {growing === true ? <Roots growing /> : null}
      <section className={growing === true ? "below" : "below steps"}>{children}</section>
    </Frame>
  );
}

export type Actions = {
  onPlant?: () => void;
  onJoin?: () => void;
  onAdd?: () => void;
  onFinish?: () => void;
};

function Below({
  identity,
  node,
  actions,
}: {
  identity: IdentityState | null;
  node?: NodeLine;
  actions: Actions;
}) {
  if (identity === null) {
    return null;
  }
  if (identity.state === "none") {
    return (
      <div className="actions">
        <button type="button" className="button filled" onClick={actions.onPlant}>
          {TEXT.plant}
        </button>
        <button type="button" className="button outlined" aria-describedby="grow-later">
          {TEXT.grow}
        </button>
        <button type="button" className="button outlined" onClick={actions.onJoin}>
          {TEXT.join}
        </button>
        <p className="quiet later" id="grow-later">
          {TEXT.growLater}
        </p>
      </div>
    );
  }
  if (identity.state === "unreadable") {
    return (
      <p className="problem" role="alert">
        {identity.message}
      </p>
    );
  }
  return (
    <Identity identity={identity} node={node} onAdd={actions.onAdd} onFinish={actions.onFinish} />
  );
}

export function Screen({
  identity,
  node,
  grown,
  ...actions
}: {
  identity: IdentityState | null;
  node?: NodeLine;
  grown?: boolean;
} & Actions) {
  const present = identity?.state === "present" ? identity : undefined;

  return (
    <Frame>
      <Roots person={present?.person} devices={present?.devices.length} growing={grown} />
      <section className="below">
        <Below identity={identity} node={node} actions={actions} />
      </section>
    </Frame>
  );
}
