// The passwords that unlock a folder, so that each is typed once. They are held
// outside the page, which only has a number for each, and are forgotten when
// the folder locks.

import { invoke } from "@tauri-apps/api/core";
import { isUnlocked, onSession, unlock } from "./session";

const held = new Map<string, number[]>();

export const passwordsOf = (vault: string) => held.get(vault) ?? [];

/** Keeps a password that opened something in the folder, and unlocks it. */
export function keepFor(vault: string, number: number) {
  held.set(vault, [...passwordsOf(vault), number]);
  unlock(vault);
}

onSession(() => {
  for (const [vault, numbers] of held) {
    if (isUnlocked(vault)) continue;
    for (const number of numbers) void invoke("forget_password", { number });
    held.delete(vault);
  }
});
