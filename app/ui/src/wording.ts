import type { Protection, Refusal, Severity, Warning } from "./bridge";

export const TEXT = {
  plant: "Plant a new identity",
  grow: "Grow from seed",
  growLater: "Restoring an identity comes with pairing, in a later version.",
  next: "Continue",
  cancel: "Cancel",
  passphraseTitle: "Choose a passphrase",
  passphraseWhy:
    "The passphrase encrypts the keys of your identity on this device. You type it when you add a device or change the keys.",
  passphrase: "Passphrase",
  passphraseAgain: "Passphrase again",
  nameTitle: "Name this device",
  nameWhy: "Your other devices show this name in their lists.",
  name: "Name",
  phraseTitle: "Your recovery phrase",
  phraseOnly: "This phrase is the only way to get your identity back.",
  phraseThief: "Anyone who has it and one of your devices can take your identity.",
  phraseKeep: "Keep it yourself, on paper or in a password manager of your own. Do not put it in a cloud.",
  phraseOnce: "It is shown one time. Write it down now.",
  phraseDone: "I wrote it down",
  repeatTitle: "Type the phrase again",
  repeatWhy: "Type all 7 words to show that you have them.",
  repeatDone: "Plant",
  back: "Show the phrase again",
  plantingTitle: "Planting your identity",
  plantingWhy: "This takes a few seconds.",
  failedTitle: "The identity was not planted",
  close: "Close",
  person: "Person",
  device: "This device",
  noNode: "No node key yet",
  showFull: "Show the whole value",
  protection: "Protection",
  restoredBy: "Restored by",
  rotationsLeft: "Rotations left",
  phraseChecked: "Phrase checked",
  noWarnings: "No warnings.",
} as const;

export function refusalText(refusal: Refusal): string {
  switch (refusal.kind) {
    case "core":
      return refusal.message;
    case "mismatch":
      return "The two passphrases are not the same.";
    case "exists":
      return "This device already has an identity.";
    default:
      return "This step is over. Start again.";
  }
}

export function differsText(position: number): string {
  return `Word ${position} is not the word that was shown. Look at the phrase again.`;
}

export function restoresText(protection: Protection): string {
  switch (protection.restores) {
    case "phrase":
      return "The recovery phrase";
    case "quorum":
      return `Any ${protection.threshold ?? "few"} of the recovery phrase and your devices`;
    case "stored":
      return "The file of the next key on this device";
    default:
      return "Not known to this version";
  }
}

export function checkedText(days: number | null): string {
  if (days === null) {
    return "Never";
  }
  if (days === 0) {
    return "Today";
  }
  return days === 1 ? "1 day ago" : `${days} days ago`;
}

export function severityText(severity: Severity): string {
  return { critical: "Critical", warning: "Warning", info: "Note" }[severity];
}

const ACTIONS: Record<string, string> = {
  not_restorable: "Open the app on your other devices, so that they can answer.",
  share_not_delivered: "Open the app on that device, so that it can take its share.",
  no_share: "Make a new set of shares.",
  revoked_holds_share: "Rotate the root key.",
  next_key_stored: "Move the identity to a recovery phrase.",
  phrase_never_checked: "Check the recovery phrase.",
  phrase_not_checked: "Check the recovery phrase.",
};

export function actionText(warning: Warning): string | null {
  return ACTIONS[warning.kind] ?? null;
}
