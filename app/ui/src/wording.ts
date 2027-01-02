import type { NodeState, Pinged, Protection, Refusal, Severity, Warning } from "./bridge";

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
  join: "Join my devices",
  joinNameWhy: "The person on your other device sees this name and can change it.",
  joinInviteTitle: "Paste the invite",
  joinInviteWhy:
    "On the device that holds your identity, choose \"Add a device\". Copy the invite from there and paste it here.",
  joinInvite: "Invite",
  joinSharedTitle: "The relay of this invite",
  plantSharedTitle: "The relay of this device",
  joinConnecting: "Looking for your other device",
  joinCodeTitle: "Check the 6 digits",
  joinCodeWhy:
    "Your other device shows 6 digits. If they are the same as these, choose \"They match\" there. This device waits.",
  joinFailedTitle: "This device did not join",
  again: "Try again",
  addDevice: "Add a device",
  askTitle: "Add a device",
  askWhy: "Your passphrase unlocks the root key, which signs the certificate of the new device.",
  role: "What the new device can do",
  roleFull: "Everything",
  roleFullWhy: "The device acts for you without a limit.",
  roleLimited: "Limited",
  roleLimitedWhy: "The device is yours, and it can do only the actions of a limited device. This version has none.",
  askDone: "Make an invite",
  inviteTitle: "Give this invite to the new device",
  inviteHow: "On the new device, choose \"Join my devices\" and paste the invite, or scan the code.",
  copy: "Copy the invite",
  copied: "Copied",
  notCopied: "Copy failed. Select the text and copy it by hand.",
  inviteWaiting: "Waiting for the new device.",
  requestTitle: "Do the 6 digits match?",
  requestWhy: "The new device shows 6 digits. Approve it only if they are the same as these.",
  requestName: "Name of the new device",
  match: "They match",
  noMatch: "They don't",
  issuing: "Adding the device",
  pairedTitle: "The device was added",
  endedTitle: "No device was added",
  done: "Done",
  devices: "Devices",
  thisDevice: "this device",
  noName: "(no name)",
  finishTitle: "Finish this device",
  finishWhy:
    "This machine has the root keys of the identity, and it is not yet one of its devices. Your passphrase unlocks the root key, which signs the certificate of this machine.",
  finishNotice: "This machine is not yet a device of the identity.",
  finish: "Finish",
  notRoot:
    "The root keys of this identity are on another device. Add devices and read the protection status there.",
  checkAgain: "Check again",
  checking: "Checking",
  notChecked: "Not checked yet",
  remove: "Remove",
  removeLoses:
    "The device loses access at once on each of your devices that has the new list. A device takes the list when it connects to one that has it.",
  removeForever: "This cannot be undone. To bring the device back, pair it again.",
  removeName: "Type the name of the device",
  removeDone: "Remove the device",
  removedTitle: "This device was removed from your identity",
  removedWhy:
    "Your other devices do not accept it any more. Reset it to use it again: then it can join your devices with a new invite, or plant a new identity.",
  reset: "Reset this device",
  resetTitle: "Reset this device",
  resetDeletes:
    "This deletes from this device: its key, its certificate of your identity, and the lists and shares that it keeps for the identity.",
  resetAfter:
    "The device gets a new key and starts as a new device. Your identity and your other devices do not change.",
  resetStillListed:
    "Your other devices still list this device. Remove it on the device that holds the root keys.",
  resetDone: "Reset",
  relaysTitle: "Public relays",
  relaysSee: "They see",
  relaysCannotSee: "They do not see",
  relaysUse: "Use the public relays",
  relaysNotNow: "Not now",
  relaysStop: "Stop using the public relays",
  relaysStopDone: "Stop using them",
  relaysNoRead: "The choice for the public relays was not read",
  joinBlockedTitle: "This device cannot join yet",
  joinBlockedWhy: "To join, this device must reach the device that holds your identity.",
  friends: "Friends",
  haveInvite: "I have an invite",
  addFriend: "Add a friend",
  noFriends: "You have no friends yet.",
  friendsSame: "This list is the same on all your devices.",
  friendsGet: "A friend can ping your devices and call you. A friend gets nothing else.",
  friendsLimited: "A device with the limited role cannot add or remove a friend.",
  ping: "Ping",
  call: "Call",
  callTitle: "Call",
  callFriend: "your friend",
  callCalling: (name: string) => `Calling ${name}`,
  callIncoming: (name: string) => `${name} calls you`,
  callTalking: (name: string) => `In a call with ${name}.`,
  callAccept: "Accept",
  callDecline: "Decline",
  callStop: "Stop calling",
  callHangUp: "Hang up",
  callMute: "Mute",
  callUnmute: "Unmute",
  callClose: "Close",
  callMark: "The Net",
  callsYou: "calls you",
  callOpen: (name: string) => `${name}: show the app`,
  callTime: "Time of the call",
  tabs: "Parts of the app",
  soundTab: "Sound",
  assistantTab: "Assistant",
  assistantTitle: "A model on this machine",
  talkExchange: "The exchange with the assistant",
  talkYou: "You",
  talkAssistant: "The assistant",
  talkSend: "Send",
  talkWaiting: "…",
  modelConsent: "Before the first download",
  modelHosts: "Hosts:",
  modelSees: "What the hosts see",
  modelCannotSee: "What the hosts do not get",
  modelAllow: "Allow the download",
  modelList: "Models",
  modelLicence: (licence: string) => `Licence: ${licence}`,
  modelDownload: "Download",
  modelDownloadOf: (name: string) => `Download ${name}`,
  modelProgressOf: (name: string) => `Download of ${name}`,
  modelPause: "Pause",
  modelContinue: "Continue",
  modelCancel: "Cancel",
  modelCancelOf: (name: string) => `Cancel the download of ${name}`,
  modelPath: "File of the model",
  modelCopyPath: "Copy the path",
  modelPathCopied: "The path is copied.",
  modelDelete: "Delete the model",
  modelDeleteOf: (name: string) => `Delete the model ${name}`,
  modelTrial: "Trial",
  modelTrialWith: "Model of the trial",
  modelRequest: "Request",
  modelAsk: "Ask the model",
  modelAnswer: "Answer",
  soundTitle: "Sound and connection",
  soundCheck: "Check yourself",
  soundSay: "Say something. The bar moves when the microphone hears you.",
  soundLevel: "Level of the microphone",
  soundPlay: "Play a test sound",
  soundConnection: "Connection",
  soundsTitle: "Sounds of the app",
  soundsOf: {
    ring: "A friend calls you",
    waiting: "You call and wait for the answer",
    ended: "A call ends",
  },
  soundsListen: "Listen",
  soundsListenTo: (sound: string) => `Listen: ${sound}`,
  soundStays: "These settings stay on this device. Nothing here is sent to anyone.",
  pinging: "Pinging",
  notPinged: "Not pinged yet",
  friendInviteTitle: "Give this invite to your friend",
  friendInviteHow:
    "Send it in a message. Your friend opens The Net, chooses \"I have an invite\" and pastes it.",
  friendWaiting: "Waiting for your friend.",
  friendPasteTitle: "Paste the invite of your friend",
  friendPasteWhy: "Nothing is added yet. In the next step you both check 6 digits.",
  friendDigitsTitle: "Do the 6 digits match?",
  friendDigitsWhy:
    "Your friend sees 6 digits too. Call or message your friend and compare them. Choose \"They match\" only if they are the same.",
  friendName: "Your name for this friend",
  friendNoMatch: "They do not match",
  friendBoth: "You both see this screen and you both confirm.",
  friendEndedTitle: "Nobody was added",
  keep: "Keep",
} as const;

export function friendInviteLimits(minutes: number): string {
  return `The invite works one time, for ${minutes} minutes. It makes nobody a friend by itself: you both check 6 digits in the next step.`;
}

export function removeFriendTitle(name: string): string {
  return `Remove ${name}?`;
}

export function removeFriendDone(name: string): string {
  return `Remove ${name}`;
}

export function removeFriendLines(name: string): string[] {
  return [
    `From now on your devices refuse the devices of ${name}.`,
    `All your devices remove ${name}.`,
    `You stay in the list of ${name} until ${name} removes you. A ping from ${name} gets no answer.`,
  ];
}

export function agoText(seconds: number): string {
  const count = (value: number, unit: string) =>
    value === 1 ? `1 ${unit} ago` : `${value} ${unit}s ago`;
  if (seconds < 60) {
    return "just now";
  }
  if (seconds < 3600) {
    return count(Math.floor(seconds / 60), "minute");
  }
  if (seconds < 86400) {
    return count(Math.floor(seconds / 3600), "hour");
  }
  return count(Math.floor(seconds / 86400), "day");
}

export function pingText(last: Pinged | null, now: number): string {
  return last === null ? TEXT.notPinged : `${last.text}, ${agoText(now - last.at)}`;
}

export function removeTitle(name: string): string {
  return name === "" ? "Remove this device" : `Remove ${name}`;
}

export function checkedAtText(at: number): string {
  const time = new Date(at * 1000);
  const two = (value: number) => String(value).padStart(2, "0");
  return `Checked at ${two(time.getHours())}:${two(time.getMinutes())}`;
}

export function stepText(step: number, of: number): string {
  return `${step} of ${of}`;
}

export function inviteLimits(minutes: number): string {
  return `The invite works one time, for ${minutes} minutes. Anyone who has it in that time can ask to join, so show it only to the new device.`;
}

export function pairedText(name: string): string {
  return name === "" ? "The new device is now your device." : `${name} is now your device.`;
}

export function roleText(role: string): string {
  return role === "full" ? "full" : role;
}

export function spacedCode(code: string): string {
  const half = Math.floor(code.length / 2);
  return `${code.slice(0, half)} ${code.slice(half)}`;
}

export function nodeText(state: NodeState, message: string | null): string {
  switch (state) {
    case "online":
      return "Online through public relays";
    case "norelay":
      return (message ?? "No relay: your devices cannot reach each other.").replace(/\.$/, "");
    case "ownrelay":
      return (message ?? "Online through its relay.").replace(/\.$/, "");
    case "ownrelaydown":
      return (message ?? "This device cannot reach its relay.").replace(/\.$/, "");
    case "paused":
      return (
        message ??
        "Another command of The Net is using this device. This one is paused until it ends."
      ).replace(/\.$/, "");
    case "local":
      return "Local mode";
    case "offline":
      return "Offline: no relay answered";
    case "starting":
      return "Starting";
    case "removed":
      return "Removed from your identity";
    case "failed":
      return message === null ? "The node did not start" : `The node did not start. ${message}`;
    default:
      return "The node does not run";
  }
}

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
