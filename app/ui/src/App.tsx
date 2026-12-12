import { useCallback, useEffect, useReducer, useState } from "react";

import { type IdentityState, loadIdentity } from "./bridge";
import { CLOSED, next } from "./flow";
import { Plant } from "./Plant";
import { Screen } from "./Screen";

export function App() {
  const [identity, setIdentity] = useState<IdentityState | null>(null);
  const [grown, setGrown] = useState(false);
  const [flow, send] = useReducer(next, CLOSED);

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

  const planted = useCallback((state: IdentityState) => {
    setIdentity(state);
    setGrown(true);
    send({ type: "planted" });
  }, []);

  if (flow.step !== "closed") {
    return <Plant flow={flow} send={send} onPlanted={planted} />;
  }
  return <Screen identity={identity} grown={grown} onPlant={() => send({ type: "open" })} />;
}
