import { useEffect, useState } from "react";

import { type IdentityState, loadIdentity } from "./bridge";
import { Screen } from "./Screen";

export function App() {
  const [identity, setIdentity] = useState<IdentityState | null>(null);

  useEffect(() => {
    let live = true;
    void loadIdentity().then((state) => {
      if (live) {
        setIdentity(state);
      }
    });
    return () => {
      live = false;
    };
  }, []);

  return <Screen identity={identity} />;
}
