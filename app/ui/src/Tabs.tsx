import type { KeyboardEvent } from "react";

import { TEXT } from "./wording";

export type Tab = "devices" | "friends" | "sound" | "assistant";

const ORDER: Tab[] = ["devices", "friends", "sound", "assistant"];
const NAME: Record<Tab, string> = {
  devices: TEXT.devices,
  friends: TEXT.friends,
  sound: TEXT.soundTab,
  assistant: TEXT.assistantTab,
};

export function Tabs({
  open,
  focused,
  onOpen,
}: {
  open: Tab;
  focused: boolean;
  onOpen: (tab: Tab, byKey: boolean) => void;
}) {
  const onKey = (event: KeyboardEvent<HTMLButtonElement>) => {
    const at = ORDER.indexOf(open);
    const to =
      event.key === "ArrowRight"
        ? ORDER[(at + 1) % ORDER.length]
        : event.key === "ArrowLeft"
          ? ORDER[(at + ORDER.length - 1) % ORDER.length]
          : event.key === "Home"
            ? ORDER[0]
            : event.key === "End"
              ? ORDER[ORDER.length - 1]
              : undefined;
    if (to !== undefined) {
      event.preventDefault();
      onOpen(to, true);
    }
  };
  return (
    <div className="tabs" role="tablist" aria-label={TEXT.tabs}>
      {ORDER.map((tab) => (
        <button
          key={tab}
          type="button"
          role="tab"
          className="tab"
          aria-selected={tab === open}
          tabIndex={tab === open ? 0 : -1}
          ref={(found) => {
            if (tab === open && focused && found !== null) {
              found.focus();
            }
          }}
          onClick={() => onOpen(tab, false)}
          onKeyDown={onKey}
        >
          {NAME[tab]}
        </button>
      ))}
    </div>
  );
}
