import { invoke } from "@tauri-apps/api/core";

export type Severity = "critical" | "warning" | "info";

export type Warning = { severity: Severity; kind: string; text: string };

export type Protection = {
  mode: "stored" | "phrase" | "quorum";
  restores: "phrase" | "quorum" | "stored" | "other";
  threshold: number | null;
  rotations_left: number;
  checked_days: number | null;
  warnings: Warning[];
};

export type IdentityState =
  | { state: "none" }
  | {
      state: "present";
      person: string;
      node: string | null;
      name: string | null;
      protection: Protection | null;
    }
  | { state: "unreadable"; message: string };

export type Refusal =
  | { kind: "mismatch" | "exists" | "no_draft" | "no_name" | "not_checked" }
  | { kind: "core"; message: string };

export type Check =
  | { kind: "matches" }
  | { kind: "differs"; position: number }
  | { kind: "refused"; message: string };

export type Answer<T> = { ok: true; value: T } | { ok: false; refusal: Refusal };

export function refusalOf(error: unknown): Refusal {
  if (typeof error === "object" && error !== null && "kind" in error) {
    return error as Refusal;
  }
  return { kind: "core", message: String(error) };
}

async function ask<T>(command: string, args?: Record<string, unknown>): Promise<Answer<T>> {
  try {
    return { ok: true, value: await invoke<T>(command, args) };
  } catch (error) {
    return { ok: false, refusal: refusalOf(error) };
  }
}

export async function loadIdentity(): Promise<IdentityState> {
  try {
    return await invoke<IdentityState>("identity");
  } catch (error) {
    return { state: "unreadable", message: String(error) };
  }
}

export const plantStart = (passphrase: string, repeat: string) =>
  ask<null>("plant_start", { passphrase, repeat });
export const plantNameHint = () => ask<string>("plant_name_hint");
export const plantName = (name: string) => ask<null>("plant_name", { name });
export const plantPhrase = () => ask<string[]>("plant_phrase");
export const plantCheck = (typed: string) => ask<Check>("plant_check", { typed });
export const plantFinish = () => ask<IdentityState>("plant_finish");
export const plantCancel = () => ask<null>("plant_cancel");
