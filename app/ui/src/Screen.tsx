import type { ReactNode } from "react";

import type { Device, IdentityState, Services } from "./bridge";
import { type Checking, NOT_CHECKED, dotsOf } from "./flow";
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
  onCheck?: () => void;
  onRemove?: (device: Device) => void;
  onReset?: () => void;
  onRelays?: () => void;
};

function Below({
  identity,
  node,
  services,
  checking,
  actions,
}: {
  identity: IdentityState | null;
  node?: NodeLine;
  services?: Services | null;
  checking?: Checking;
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
    <Identity
      identity={identity}
      node={node}
      services={services}
      checking={checking}
      onRelays={actions.onRelays}
      onAdd={actions.onAdd}
      onFinish={actions.onFinish}
      onCheck={actions.onCheck}
      onRemove={actions.onRemove}
      onReset={actions.onReset}
    />
  );
}

export function Screen({
  identity,
  node,
  services,
  grown,
  checking,
  tabs,
  ...actions
}: {
  tabs?: ReactNode;
  identity: IdentityState | null;
  node?: NodeLine;
  services?: Services | null;
  grown?: boolean;
  checking?: Checking;
} & Actions) {
  const present = identity?.state === "present" ? identity : undefined;
  const dots = present === undefined ? undefined : dotsOf(present.devices, checking ?? NOT_CHECKED);

  return (
    <Frame>
      <Roots person={present?.person} dots={dots} growing={grown} />
      <section className="below">
        {present?.proved === true ? tabs : null}
        <Below
          identity={identity}
          node={node}
          services={services}
          checking={checking}
          actions={actions}
        />
      </section>
    </Frame>
  );
}
