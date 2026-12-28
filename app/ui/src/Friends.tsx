import { type ReactNode, useCallback, useEffect, useState } from "react";

import {
  type FriendInvite,
  type FriendRow,
  friendAnswer,
  friendCancel,
  friendInvitePaste,
  friendInviteStart,
  callStart,
  friendPing,
  friendRemove,
  friendsList,
} from "./bridge";
import type { Befriending, BefriendingEvent } from "./flow";
import { Code, copyText } from "./Pair";
import { StepScreen } from "./Screen";
import { Buttons, FailedStep, Refused, Step } from "./Steps";
import {
  TEXT,
  friendInviteLimits,
  pingText,
  removeFriendDone,
  removeFriendLines,
  removeFriendTitle,
} from "./wording";

const TICK = 30_000;

export function FriendList({
  rows,
  refusal,
  now,
  pinging,
  busy,
  canChange,
  inCall,
  onInvite,
  onPaste,
  onPing,
  onCall,
  onRemove,
  onClose,
}: {
  rows: FriendRow[] | null;
  refusal?: string;
  now: number;
  pinging?: string | null;
  busy?: boolean;
  canChange: boolean;
  inCall?: boolean;
  onInvite: () => void;
  onPaste: () => void;
  onPing: (friend: FriendRow) => void;
  onCall?: (friend: FriendRow) => void;
  onRemove: (friend: FriendRow) => void;
  onClose: () => void;
}) {
  return (
    <div className="step">
      <section className="devices" aria-label={TEXT.friends}>
        <div className="list-head">
          <h2 className="step-title">{TEXT.friends}</h2>
        </div>
        {rows === null ? null : rows.length === 0 ? (
          <p className="quiet">{TEXT.noFriends}</p>
        ) : (
          <ul className="device-list">
            {rows.map((friend) => (
              <li key={friend.person} className="device-row">
                <span className="device-line">
                  <span className="device-name">{friend.name}</span>
                </span>
                <span className="device-line">
                  <span
                    className={friend.last?.answered === true ? "reach online" : "reach"}
                    role="status"
                  >
                    {pinging === friend.person ? TEXT.pinging : pingText(friend.last, now)}
                  </span>
                  <button
                    type="button"
                    className="link"
                    disabled={pinging === friend.person}
                    onClick={() => onPing(friend)}
                  >
                    {TEXT.ping}
                  </button>
                  {onCall === undefined ? null : (
                    <button
                      type="button"
                      className="link"
                      disabled={inCall === true}
                      onClick={() => onCall(friend)}
                    >
                      {TEXT.call}
                    </button>
                  )}
                  {canChange ? (
                    <button type="button" className="link" onClick={() => onRemove(friend)}>
                      {TEXT.remove}
                    </button>
                  ) : null}
                </span>
                {friend.note === null ? null : (
                  <span className="device-line quiet" role="note">
                    {friend.note}
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>
      <Refused text={refusal} />
      {canChange ? (
        <div className="step-buttons">
          <button type="button" className="button outlined" onClick={onPaste}>
            {TEXT.haveInvite}
          </button>
          <button
            type="button"
            className="button filled"
            disabled={busy === true}
            onClick={onInvite}
          >
            {TEXT.addFriend}
          </button>
        </div>
      ) : (
        <p className="step-why">{TEXT.friendsLimited}</p>
      )}
      <p className="step-why">{TEXT.friendsSame}</p>
      <p className="step-why">{TEXT.friendsGet}</p>
      <button type="button" className="link" onClick={onClose}>
        {TEXT.close}
      </button>
    </div>
  );
}

export function FriendInviteStep({
  invite,
  copied,
  onCopy,
  onCancel,
}: {
  invite: FriendInvite;
  copied?: boolean | null;
  onCopy: () => void;
  onCancel: () => void;
}) {
  return (
    <div className="step">
      <h2 className="step-title">{TEXT.friendInviteTitle}</h2>
      <p className="step-why">{TEXT.friendInviteHow}</p>
      <p className="invite-text">{invite.text}</p>
      {invite.note === null ? null : <p className="step-why invite-note">{invite.note}</p>}
      {copied === false ? <Refused text={TEXT.notCopied} /> : null}
      <div className="step-buttons">
        <button type="button" className="button filled" onClick={onCopy}>
          {copied === true ? TEXT.copied : TEXT.copy}
        </button>
        <button type="button" className="button outlined" onClick={onCancel}>
          {TEXT.cancel}
        </button>
      </div>
      <p className="step-why">{friendInviteLimits(invite.minutes)}</p>
      <p className="quiet" role="status">
        {TEXT.friendWaiting}
      </p>
    </div>
  );
}

export function FriendPasteStep({
  refusal,
  busy,
  onDone,
  onCancel,
}: {
  refusal?: string;
  busy?: boolean;
  onDone: (invite: string) => void;
  onCancel: () => void;
}) {
  const [invite, setInvite] = useState("");

  return (
    <Step title={TEXT.friendPasteTitle} onSubmit={() => onDone(invite)}>
      <label className="field">
        <span>{TEXT.joinInvite}</span>
        <textarea
          name="invite"
          rows={3}
          autoFocus
          spellCheck={false}
          autoComplete="off"
          value={invite}
          onChange={(event) => setInvite(event.target.value)}
        />
      </label>
      <Refused text={refusal} />
      <Buttons done={TEXT.next} busy={busy} onCancel={onCancel} />
      <p className="step-why">{TEXT.friendPasteWhy}</p>
    </Step>
  );
}

export function FriendDigitsStep({
  code,
  refusal,
  busy,
  onMatch,
  onNoMatch,
}: {
  code: string;
  refusal?: string;
  busy?: boolean;
  onMatch: (name: string) => void;
  onNoMatch: () => void;
}) {
  const [name, setName] = useState("");

  return (
    <Step title={TEXT.friendDigitsTitle} why={TEXT.friendDigitsWhy} onSubmit={() => onMatch(name)}>
      <Code code={code} />
      <label className="field">
        <span>{TEXT.friendName}</span>
        <input
          type="text"
          name="friend"
          autoFocus
          spellCheck={false}
          autoComplete="off"
          value={name}
          onChange={(event) => setName(event.target.value)}
        />
      </label>
      <Refused text={refusal} />
      <Buttons done={TEXT.match} busy={busy} cancel={TEXT.friendNoMatch} onCancel={onNoMatch} />
      <p className="step-why">{TEXT.friendBoth}</p>
      {busy === true ? (
        <p className="quiet" role="status">
          {TEXT.friendWaiting}
        </p>
      ) : null}
    </Step>
  );
}

export function FriendRemoveStep({
  friend,
  refusal,
  busy,
  onDone,
  onKeep,
}: {
  friend: FriendRow;
  refusal?: string;
  busy?: boolean;
  onDone: () => void;
  onKeep: () => void;
}) {
  return (
    <Step title={removeFriendTitle(friend.name)} onSubmit={onDone}>
      {removeFriendLines(friend.name).map((line) => (
        <p key={line} className="step-why">
          {line}
        </p>
      ))}
      <Refused text={refusal} />
      <Buttons
        done={removeFriendDone(friend.name)}
        busy={busy}
        cancel={TEXT.keep}
        onCancel={onKeep}
      />
    </Step>
  );
}

export function Friends({
  befriending,
  send,
  changes,
  canChange,
  inCall,
  clock,
  tabs,
}: {
  tabs?: ReactNode;
  befriending: Befriending;
  send: (event: BefriendingEvent) => void;
  changes: number;
  canChange: boolean;
  inCall?: boolean;
  clock?: () => number;
}) {
  const read = clock ?? (() => Math.floor(Date.now() / 1000));
  const [rows, setRows] = useState<FriendRow[] | null>(null);
  const [now, setNow] = useState(read);
  const [busy, setBusy] = useState(false);
  const [pinging, setPinging] = useState<string | null>(null);
  const [copied, setCopied] = useState<boolean | null>(null);

  const load = useCallback(async () => {
    const listed = await friendsList();
    if (listed.ok) {
      setRows(listed.value);
    } else {
      send({ type: "refused", text: listed.text });
    }
  }, [send]);

  useEffect(() => {
    void load();
  }, [load, changes]);

  useEffect(() => {
    const tick = setInterval(() => setNow(read()), TICK);
    return () => clearInterval(tick);
  });

  const during = async (work: () => Promise<void>) => {
    setBusy(true);
    try {
      await work();
    } finally {
      setBusy(false);
    }
  };
  const back = () => {
    setCopied(null);
    setNow(read());
    send({ type: "list" });
    void load();
  };
  const cancel = () => {
    void friendCancel();
    back();
  };

  switch (befriending.step) {
    case "closed":
      return null;
    case "list":
      return (
        <StepScreen>
          {tabs}
          <FriendList
            rows={rows}
            refusal={befriending.refusal}
            now={now}
            pinging={pinging}
            busy={busy}
            canChange={canChange}
            inCall={inCall}
            onCall={(friend) => {
              void callStart(friend.person).then((started) => {
                if (!started.ok) {
                  send({ type: "refused", text: started.text });
                }
              });
            }}
            onClose={() => send({ type: "close" })}
            onPaste={() => send({ type: "paste" })}
            onRemove={(friend) => send({ type: "remove", friend })}
            onInvite={() =>
              void during(async () => {
                const shown = await friendInviteStart();
                send(
                  shown.ok
                    ? { type: "invited", invite: shown.value }
                    : { type: "refused", text: shown.text },
                );
              })
            }
            onPing={(friend) => {
              setPinging(friend.person);
              void friendPing(friend.person).then((pinged) => {
                setPinging(null);
                setNow(read());
                if (pinged.ok) {
                  setRows((before) =>
                    (before ?? []).map((row) =>
                      row.person === friend.person ? { ...row, last: pinged.value } : row,
                    ),
                  );
                  void load();
                } else {
                  send({ type: "refused", text: pinged.text });
                }
              });
            }}
          />
        </StepScreen>
      );
    case "invite":
      return (
        <StepScreen>
          <FriendInviteStep
            invite={befriending.invite}
            copied={copied}
            onCancel={cancel}
            onCopy={() => void copyText(befriending.invite.text).then(setCopied)}
          />
        </StepScreen>
      );
    case "paste":
      return (
        <StepScreen>
          <FriendPasteStep
            refusal={befriending.refusal}
            busy={busy}
            onCancel={cancel}
            onDone={(invite) =>
              void during(async () => {
                const pasted = await friendInvitePaste(invite);
                send(
                  pasted.ok
                    ? { type: "digits", code: pasted.value.code }
                    : { type: "refused", text: pasted.text },
                );
              })
            }
          />
        </StepScreen>
      );
    case "digits":
      return (
        <StepScreen>
          <FriendDigitsStep
            code={befriending.code}
            refusal={befriending.refusal}
            busy={busy}
            onNoMatch={() => {
              void friendAnswer(false, "");
              back();
            }}
            onMatch={(name) =>
              void during(async () => {
                const answered = await friendAnswer(true, name);
                if (!answered.ok) {
                  send({ type: "refused", text: answered.text });
                } else if (answered.value.kind === "ended") {
                  send({ type: "ended", text: answered.value.text });
                } else {
                  back();
                }
              })
            }
          />
        </StepScreen>
      );
    case "remove":
      return (
        <StepScreen>
          <FriendRemoveStep
            friend={befriending.friend}
            refusal={befriending.refusal}
            busy={busy}
            onKeep={back}
            onDone={() =>
              void during(async () => {
                const removed = await friendRemove(befriending.friend.person);
                if (removed.ok) {
                  back();
                } else {
                  send({ type: "refused", text: removed.text });
                }
              })
            }
          />
        </StepScreen>
      );
    case "ended":
      return (
        <StepScreen>
          <FailedStep title={TEXT.friendEndedTitle} message={befriending.text} onClose={back} />
        </StepScreen>
      );
  }
}
