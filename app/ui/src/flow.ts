import type { Check, Refusal } from "./bridge";
import { differsText, refusalText } from "./wording";

export type Flow =
  | { step: "closed" }
  | { step: "passphrase"; refusal?: string }
  | { step: "name"; hint: string; refusal?: string }
  | { step: "phrase"; notice?: string }
  | { step: "repeat" }
  | { step: "planting" }
  | { step: "failed"; message: string };

export type Event =
  | { type: "open" }
  | { type: "cancel" }
  | { type: "passphrase_accepted"; hint: string }
  | { type: "name_accepted" }
  | { type: "wrote_down" }
  | { type: "show_again" }
  | { type: "checked"; check: Check }
  | { type: "planted" }
  | { type: "refused"; refusal: Refusal };

export const CLOSED: Flow = { step: "closed" };

export function next(flow: Flow, event: Event): Flow {
  if (event.type === "cancel" || event.type === "planted") {
    return CLOSED;
  }
  if (event.type === "open") {
    return flow.step === "closed" ? { step: "passphrase" } : flow;
  }
  if (event.type === "refused") {
    const text = refusalText(event.refusal);
    switch (flow.step) {
      case "passphrase":
        return { step: "passphrase", refusal: text };
      case "name":
        return { step: "name", hint: flow.hint, refusal: text };
      case "closed":
        return flow;
      default:
        return { step: "failed", message: text };
    }
  }
  switch (flow.step) {
    case "passphrase":
      return event.type === "passphrase_accepted" ? { step: "name", hint: event.hint } : flow;
    case "name":
      return event.type === "name_accepted" ? { step: "phrase" } : flow;
    case "phrase":
      return event.type === "wrote_down" ? { step: "repeat" } : flow;
    case "repeat":
      if (event.type === "show_again") {
        return { step: "phrase" };
      }
      if (event.type !== "checked") {
        return flow;
      }
      switch (event.check.kind) {
        case "matches":
          return { step: "planting" };
        case "differs":
          return { step: "phrase", notice: differsText(event.check.position) };
        default:
          return { step: "phrase", notice: event.check.message };
      }
    default:
      return flow;
  }
}
