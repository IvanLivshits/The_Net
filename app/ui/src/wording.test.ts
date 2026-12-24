import { describe, expect, it } from "vitest";

import type { Protection } from "./bridge";
import {
  actionText,
  checkedAtText,
  checkedText,
  differsText,
  inviteLimits,
  nodeText,
  pairedText,
  refusalText,
  agoText,
  friendInviteLimits,
  pingText,
  removeFriendDone,
  removeFriendLines,
  removeFriendTitle,
  removeTitle,
  restoresText,
  severityText,
  spacedCode,
  stepText,
} from "./wording";

const PROTECTION: Protection = {
  mode: "phrase",
  restores: "phrase",
  threshold: null,
  rotations_left: 16,
  checked_days: 0,
  warnings: [],
};

describe("the texts of the app", () => {
  it("show the text of the core for a refusal of the core", () => {
    expect(refusalText({ kind: "core", message: "the passphrase must have at least 10 characters" })).toBe(
      "the passphrase must have at least 10 characters",
    );
  });

  it("have their own text for a refusal that the core has no text for", () => {
    const texts = (["mismatch", "exists", "no_draft"] as const).map((kind) => refusalText({ kind }));

    expect(new Set(texts).size).toBe(3);
    expect(refusalText({ kind: "not_checked" })).toBe(refusalText({ kind: "no_draft" }));
  });

  it("name the position of the wrong word and no word", () => {
    expect(differsText(5)).toBe("Word 5 is not the word that was shown. Look at the phrase again.");
  });

  it("say what restores the identity", () => {
    expect(restoresText(PROTECTION)).toBe("The recovery phrase");
    expect(restoresText({ ...PROTECTION, restores: "quorum", threshold: 3 })).toContain("Any 3 of");
    expect(restoresText({ ...PROTECTION, restores: "stored" })).toContain("next key");
    expect(restoresText({ ...PROTECTION, restores: "other" })).toContain("Not known");
  });

  it("say when the phrase was checked", () => {
    expect([null, 0, 1, 12].map(checkedText)).toEqual(["Never", "Today", "1 day ago", "12 days ago"]);
  });

  it("name each severity", () => {
    expect((["critical", "warning", "info"] as const).map(severityText)).toEqual([
      "Critical",
      "Warning",
      "Note",
    ]);
  });

  it("add an action to a warning that has one, without a command of the command line", () => {
    const kinds = [
      "not_restorable",
      "share_not_delivered",
      "no_share",
      "revoked_holds_share",
      "next_key_stored",
      "phrase_never_checked",
      "phrase_not_checked",
    ];

    for (const kind of kinds) {
      const action = actionText({ severity: "warning", kind, text: "" });
      expect(action).not.toBeNull();
      expect(action).not.toMatch(/`|net /);
    }
    expect(actionText({ severity: "info", kind: "devices_alone_restore", text: "" })).toBeNull();
    expect(actionText({ severity: "info", kind: "other", text: "" })).toBeNull();
  });

  it("say that an invite works one time and for how long", () => {
    expect(inviteLimits(10)).toContain("one time, for 10 minutes");
  });

  it("split the 6 digits in two groups and number a step", () => {
    expect(spacedCode("042917")).toBe("042 917");
    expect(stepText(2, 4)).toBe("2 of 4");
  });

  it("name the new device, also when it has no name", () => {
    expect(pairedText("kitchen tablet")).toBe("kitchen tablet is now your device.");
    expect(pairedText("")).toBe("The new device is now your device.");
  });

  it("have one short text for each state of the node", () => {
    const states = [
      "stopped",
      "starting",
      "online",
      "local",
      "offline",
      "norelay",
      "ownrelay",
      "ownrelaydown",
      "paused",
      "failed",
      "removed",
    ] as const;
    const texts = states.map((state) => nodeText(state, null));

    expect(new Set(texts).size).toBe(states.length);
    expect(nodeText("online", null)).toBe("Online through public relays");
    expect(nodeText("norelay", null)).toBe("No relay: your devices cannot reach each other");
    expect(nodeText("ownrelay", null)).toBe("Online through your own relay");
    expect(nodeText("ownrelay", "This device is online through your own relay.")).toBe(
      "This device is online through your own relay",
    );
    expect(nodeText("ownrelaydown", null)).toBe("This device cannot reach your own relay");
    expect(nodeText("paused", null)).toBe(
      "Another command of The Net is using this device. This one is paused until it ends",
    );
    expect(nodeText("paused", "A sentence of the core.")).toBe("A sentence of the core");
    expect(nodeText("ownrelaydown", "This device cannot reach your own relay. A second sentence.")).toBe(
      "This device cannot reach your own relay. A second sentence",
    );
    expect(nodeText("norelay", "No relay: a sentence of the core.")).toBe(
      "No relay: a sentence of the core",
    );
    expect(nodeText("failed", "This device is revoked.")).toBe(
      "The node did not start. This device is revoked.",
    );
  });

  it("name the device in the title of its removal and say when the devices were checked", () => {
    const at = new Date(2026, 11, 13, 9, 5).getTime() / 1000;

    expect(removeTitle("kitchen tablet")).toBe("Remove kitchen tablet");
    expect(removeTitle("")).toBe("Remove this device");
    expect(checkedAtText(at)).toBe("Checked at 09:05");
  });

  it("say how long ago a friend was pinged", () => {
    expect([0, 59, 60, 119, 120, 3599, 3600, 7200, 86400, 200000].map(agoText)).toEqual([
      "just now",
      "just now",
      "1 minute ago",
      "1 minute ago",
      "2 minutes ago",
      "59 minutes ago",
      "1 hour ago",
      "2 hours ago",
      "1 day ago",
      "2 days ago",
    ]);
  });

  it("put the words of the core for a ping before its time", () => {
    const last = { answered: true, ms: 42, text: "Answered in 42 ms", at: 1000 };

    expect(pingText(null, 5000)).toBe("Not pinged yet");
    expect(pingText(last, 1010)).toBe("Answered in 42 ms, just now");
    expect(pingText({ ...last, answered: false, ms: null, text: "No answer" }, 1125)).toBe(
      "No answer, 2 minutes ago",
    );
  });

  it("name the friend in each text of a removal and say what an invite for a friend does", () => {
    expect(removeFriendTitle("Bob")).toBe("Remove Bob?");
    expect(removeFriendDone("Bob")).toBe("Remove Bob");
    expect(removeFriendLines("Bob")).toHaveLength(3);
    expect(removeFriendLines("Bob").every((line) => line.includes("Bob"))).toBe(true);
    expect(friendInviteLimits(10)).toContain("one time, for 10 minutes");
    expect(friendInviteLimits(10)).toContain("makes nobody a friend by itself");
  });
});
