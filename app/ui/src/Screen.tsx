import type { ReactNode } from "react";

import type { IdentityState } from "./bridge";
import { Identity } from "./Identity";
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

function Below({ identity, onPlant }: { identity: IdentityState | null; onPlant?: () => void }) {
  if (identity === null) {
    return null;
  }
  if (identity.state === "none") {
    return (
      <div className="actions">
        <button type="button" className="button filled" onClick={onPlant}>
          {TEXT.plant}
        </button>
        <button type="button" className="button outlined" aria-describedby="grow-later">
          {TEXT.grow}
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
  return <Identity identity={identity} />;
}

export function Screen({
  identity,
  grown,
  onPlant,
}: {
  identity: IdentityState | null;
  grown?: boolean;
  onPlant?: () => void;
}) {
  const person = identity?.state === "present" ? identity.person : undefined;

  return (
    <Frame>
      <Roots person={person} growing={grown} />
      <section className="below">
        <Below identity={identity} onPlant={onPlant} />
      </section>
    </Frame>
  );
}
