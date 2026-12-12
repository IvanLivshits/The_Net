import { describe, expect, it } from "vitest";

import type { Protection } from "./bridge";
import {
  actionText,
  checkedText,
  differsText,
  refusalText,
  restoresText,
  severityText,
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
});
