import { useCallback, useEffect, useReducer, useRef, useState } from "react";

import {
  type CallView,
  type Device,
  type IdentityState,
  type ModelEvent,
  type Services,
  type SoundLevel,
  devicesProbe,
  listen,
  loadIdentity,
  loadServices,
  nameHint,
  setServices,
} from "./bridge";
import { CallBar } from "./Call";
import { Consent, Relays } from "./Consent";
import {
  CLOSED,
  type Checking,
  askOnce,
  befriendingNext,
  NOT_CHECKED,
  NO_FRIENDS,
  NO_JOINING,
  NO_PAIRING,
  joiningNext,
  keepsChecks,
  next,
  pairingNext,
  probeKey,
} from "./flow";
import { Friends } from "./Friends";
import type { NodeLine } from "./Identity";
import { Finish, Join } from "./Join";
import { Pair } from "./Pair";
import { Plant } from "./Plant";
import { Remove, Reset } from "./Remove";
import { Screen, StepScreen } from "./Screen";
import { Assistant } from "./Assistant";
import { Sound } from "./Sound";
import { type Tab, Tabs } from "./Tabs";

function Screens({ call, onCall }: { call: CallView; onCall: (call: CallView) => void }) {
  const [identity, setIdentity] = useState<IdentityState | null>(null);
  const [node, setNode] = useState<NodeLine>({ state: "stopped", message: null });
  const [grown, setGrown] = useState(false);
  const [finishing, setFinishing] = useState<string | null>(null);
  const [removing, setRemoving] = useState<Device | null>(null);
  const [resetting, setResetting] = useState(false);
  const [relaying, setRelaying] = useState(false);
  const [services, setShownServices] = useState<Services | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [checking, setChecking] = useState<Checking>(NOT_CHECKED);
  const [flow, send] = useReducer(next, CLOSED);
  const [pairing, sendPairing] = useReducer(pairingNext, NO_PAIRING);
  const [joining, sendJoining] = useReducer(joiningNext, NO_JOINING);
  const [befriending, sendFriends] = useReducer(befriendingNext, NO_FRIENDS);
  const [friendChanges, setFriendChanges] = useState(0);
  const [sounding, setSounding] = useState(false);
  const [assisting, setAssisting] = useState(false);
  const modelListeners = useRef(new Set<(event: ModelEvent) => void>());
  const [tabFocused, setTabFocused] = useState(false);
  const [level, setLevel] = useState<SoundLevel | null>(null);

  const reload = useCallback(() => {
    void loadIdentity().then(setIdentity);
  }, []);

  const choose = useCallback(async (on: boolean) => {
    const chosen = await setServices(on);
    if (chosen.ok) {
      setShownServices(chosen.value);
      setProblem(null);
    }
    return chosen;
  }, []);

  const readServices = useCallback(() => {
    void loadServices().then((loaded) => {
      if (loaded.ok) {
        setShownServices(loaded.value);
      } else {
        setProblem(loaded.text);
      }
    });
  }, []);

  useEffect(readServices, [readServices]);

  useEffect(() => {
    reload();
    listen((event) => {
      if (event.kind === "node") {
        setNode({ state: event.state, message: event.message });
      } else if (event.kind === "devices") {
        reload();
      } else if (event.kind === "friends") {
        setFriendChanges((before) => before + 1);
      } else if (event.kind === "call") {
        onCall(event.call);
      } else if (event.kind === "sound_level") {
        setLevel(event);
      } else if (
        event.kind === "model" ||
        event.kind === "model_progress" ||
        event.kind === "model_piece"
      ) {
        modelListeners.current.forEach((told) => told(event));
      } else {
        sendPairing({ type: "stream", event });
        sendJoining({ type: "stream", event });
        sendFriends({ type: "stream", event });
      }
    });
  }, [reload, onCall]);

  const check = useCallback(() => {
    setChecking((before) => ({ ...before, busy: true }));
    void devicesProbe().then((probed) => {
      setChecking((before) => ({ busy: false, probed: probed.ok ? probed.value : before.probed }));
    });
  }, []);

  useEffect(() => {
    if (!keepsChecks(node.state)) {
      setChecking(NOT_CHECKED);
    }
  }, [node.state]);

  const open =
    flow.step === "closed" &&
    joining.step === "closed" &&
    pairing.step === "closed" &&
    befriending.step === "closed" &&
    !sounding &&
    !assisting &&
    finishing === null &&
    removing === null &&
    !resetting &&
    !relaying;
  const key = open ? probeKey(identity, node.state) : null;

  useEffect(() => {
    if (key !== null) {
      check();
    }
  }, [key, check]);

  const shown = useCallback(
    (state: IdentityState) => {
      setIdentity(state);
      setGrown(true);
      send({ type: "planted" });
      sendJoining({ type: "cancel" });
      setFinishing(null);
      readServices();
    },
    [readServices],
  );

  const hinted = (open: (hint: string) => void) => {
    void nameHint().then((hint) => open(hint.ok ? hint.value : ""));
  };

  const onModelEvents = useCallback((told: (event: ModelEvent) => void) => {
    modelListeners.current.add(told);
    return () => {
      modelListeners.current.delete(told);
    };
  }, []);

  const openTab = (tab: Tab, byKey: boolean) => {
    setTabFocused(byKey);
    setLevel(null);
    setSounding(tab === "sound");
    setAssisting(tab === "assistant");
    sendFriends({ type: tab === "friends" ? "open" : "close" });
  };
  const tabs = (tab: Tab) => <Tabs open={tab} focused={tabFocused} onOpen={openTab} />;

  if (flow.step !== "closed") {
    return (
      <Plant
        flow={flow}
        send={send}
        services={services}
        problem={problem}
        choose={choose}
        onPlanted={shown}
      />
    );
  }
  if (joining.step !== "closed") {
    return (
      <Join
        joining={joining}
        send={sendJoining}
        services={services}
        problem={problem}
        choose={choose}
        onJoined={shown}
      />
    );
  }
  if (pairing.step !== "closed") {
    return <Pair pairing={pairing} send={sendPairing} onDone={reload} />;
  }
  if (befriending.step !== "closed") {
    return (
      <Friends
        befriending={befriending}
        send={sendFriends}
        tabs={tabs("friends")}
        changes={friendChanges}
        inCall={call.kind !== "none" && call.kind !== "ended"}
        canChange={identity?.state === "present" && identity.role === "full"}
      />
    );
  }
  if (sounding && identity?.state === "present" && identity.proved) {
    return (
      <Sound tabs={tabs("sound")} node={node} level={level} inCall={call.kind === "talking"} />
    );
  }
  if (assisting && identity?.state === "present" && identity.proved) {
    return <Assistant tabs={tabs("assistant")} onEvents={onModelEvents} />;
  }
  if (finishing !== null) {
    return <Finish hint={finishing} onDone={shown} onCancel={() => setFinishing(null)} />;
  }
  if (removing !== null) {
    return (
      <Remove
        device={removing}
        advice={identity?.state === "present" ? identity.after_removal : null}
        onCancel={() => setRemoving(null)}
        onDone={(state) => {
          setIdentity(state);
          setRemoving(null);
        }}
      />
    );
  }
  if (resetting) {
    return (
      <Reset
        removed={node.state === "removed"}
        onCancel={() => setResetting(false)}
        onDone={(state) => {
          setIdentity(state);
          setGrown(false);
          setChecking(NOT_CHECKED);
          setResetting(false);
          readServices();
        }}
      />
    );
  }
  if (relaying && services !== null) {
    return (
      <StepScreen>
        <Relays services={services} choose={choose} onClose={() => setRelaying(false)} />
      </StepScreen>
    );
  }
  if (askOnce(identity, services, node.state)) {
    return (
      <StepScreen>
        <Consent services={services} problem={problem} choose={choose} onAnswered={() => {}} />
      </StepScreen>
    );
  }
  return (
    <Screen
      identity={identity}
      node={node}
      services={services}
      onRelays={() => setRelaying(true)}
      grown={grown}
      checking={checking}
      onPlant={() => send({ type: "open", notice: services?.shared ?? null })}
      onJoin={() => hinted((hint) => sendJoining({ type: "open", hint }))}
      onAdd={() => sendPairing({ type: "open" })}
      tabs={tabs("devices")}
      onFinish={() => hinted(setFinishing)}
      onCheck={check}
      onRemove={setRemoving}
      onReset={() => setResetting(true)}
    />
  );
}

const NO_CALL: CallView = { kind: "none" };

export function App() {
  const [call, setCall] = useState<CallView>(NO_CALL);
  return (
    <>
      <CallBar call={call} />
      <Screens call={call} onCall={setCall} />
    </>
  );
}
