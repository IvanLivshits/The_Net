import { useCallback, useEffect, useReducer, useState } from "react";

import { type IdentityState, listen, loadIdentity, nameHint } from "./bridge";
import { CLOSED, NO_JOINING, NO_PAIRING, joiningNext, next, pairingNext } from "./flow";
import type { NodeLine } from "./Identity";
import { Finish, Join } from "./Join";
import { Pair } from "./Pair";
import { Plant } from "./Plant";
import { Screen } from "./Screen";

export function App() {
  const [identity, setIdentity] = useState<IdentityState | null>(null);
  const [node, setNode] = useState<NodeLine>({ state: "stopped", message: null });
  const [grown, setGrown] = useState(false);
  const [finishing, setFinishing] = useState<string | null>(null);
  const [flow, send] = useReducer(next, CLOSED);
  const [pairing, sendPairing] = useReducer(pairingNext, NO_PAIRING);
  const [joining, sendJoining] = useReducer(joiningNext, NO_JOINING);

  const reload = useCallback(() => {
    void loadIdentity().then(setIdentity);
  }, []);

  useEffect(() => {
    reload();
    listen((event) => {
      if (event.kind === "node") {
        setNode({ state: event.state, message: event.message });
      } else {
        sendPairing({ type: "stream", event });
        sendJoining({ type: "stream", event });
      }
    });
  }, [reload]);

  const shown = useCallback((state: IdentityState) => {
    setIdentity(state);
    setGrown(true);
    send({ type: "planted" });
    sendJoining({ type: "cancel" });
    setFinishing(null);
  }, []);

  const hinted = (open: (hint: string) => void) => {
    void nameHint().then((hint) => open(hint.ok ? hint.value : ""));
  };

  if (flow.step !== "closed") {
    return <Plant flow={flow} send={send} onPlanted={shown} />;
  }
  if (joining.step !== "closed") {
    return <Join joining={joining} send={sendJoining} onJoined={shown} />;
  }
  if (pairing.step !== "closed") {
    return <Pair pairing={pairing} send={sendPairing} onDone={reload} />;
  }
  if (finishing !== null) {
    return <Finish hint={finishing} onDone={shown} onCancel={() => setFinishing(null)} />;
  }
  return (
    <Screen
      identity={identity}
      node={node}
      grown={grown}
      onPlant={() => send({ type: "open" })}
      onJoin={() => hinted((hint) => sendJoining({ type: "open", hint }))}
      onAdd={() => sendPairing({ type: "open" })}
      onFinish={() => hinted(setFinishing)}
    />
  );
}
