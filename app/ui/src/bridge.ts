import { invoke } from "@tauri-apps/api/core";

export type IdentityState =
  | { state: "none" }
  | { state: "present"; person: string; node: string | null }
  | { state: "unreadable"; message: string };

export async function loadIdentity(): Promise<IdentityState> {
  try {
    return await invoke<IdentityState>("identity");
  } catch (error) {
    return { state: "unreadable", message: String(error) };
  }
}
