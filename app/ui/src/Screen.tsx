import type { IdentityState } from "./bridge";
import { shortPerson } from "./person";
import { Roots } from "./Roots";

function Below({ identity }: { identity: IdentityState | null }) {
  if (identity === null) {
    return null;
  }
  if (identity.state === "none") {
    return (
      <div className="actions">
        <button type="button" className="button filled">
          Plant a new identity
        </button>
        <button type="button" className="button outlined">
          Grow from seed
        </button>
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
    <dl className="identity">
      <div className="fact">
        <dt>Person</dt>
        <dd className="key" title={identity.person}>
          {shortPerson(identity.person)}
        </dd>
      </div>
      <div className="fact">
        <dt>This device</dt>
        {identity.node === null ? (
          <dd className="absent">No node key yet</dd>
        ) : (
          <dd className="key">{identity.node}</dd>
        )}
      </div>
    </dl>
  );
}

export function Screen({ identity }: { identity: IdentityState | null }) {
  const person = identity?.state === "present" ? identity.person : undefined;

  return (
    <main className="frame">
      <header className="head">
        <h1 className="mark">THE NET</h1>
        <p className="tagline">Private device-to-device network</p>
      </header>
      <div className="ground" role="presentation" />
      <Roots person={person} />
      <section className="below">
        <Below identity={identity} />
      </section>
    </main>
  );
}
