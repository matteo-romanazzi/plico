// What is remembered from one run to the next, and the screen that shows it.
// The file is read and written by `settings.rs`.

import { invoke } from "@tauri-apps/api/core";

import { setIdleMinutes } from "./session";

type Preferences = { authority: string; lock_minutes: number; hide_names: boolean };
type Shown = {
  preferences: Preferences;
  file: string | null;
  portable: boolean;
  damaged: boolean;
};

export let preferences: Preferences = { authority: "", lock_minutes: 5, hide_names: false };

const $ = <T extends HTMLElement = HTMLElement>(id: string) =>
  document.getElementById(id) as T;

export async function savePreferences(change: Partial<Preferences>) {
  preferences = { ...preferences, ...change };
  setIdleMinutes(preferences.lock_minutes);
  await invoke("set_preferences", { preferences });
}

/** Reads what was remembered and sets up the Settings screen. */
export async function setUpPreferences(report: (problem: string) => void) {
  const shown = await invoke<Shown>("settings");
  preferences = shown.preferences;
  setIdleMinutes(preferences.lock_minutes);
  if (shown.damaged) {
    report("The settings file could not be read, so the usual settings are in use.");
  }

  const dialog = $<HTMLDialogElement>("settings-dialog");
  const lock = $<HTMLSelectElement>("lock-after");
  const hide = $<HTMLInputElement>("hide-by-default");
  const save = (change: Partial<Preferences>) =>
    savePreferences(change).catch((error) => ($("settings-problem").textContent = String(error)));
  lock.onchange = () => void save({ lock_minutes: Number(lock.value) });
  hide.onchange = () => void save({ hide_names: hide.checked });
  $("settings-close").onclick = () => dialog.close();
  $("open-settings").onclick = () => {
    lock.value = String(preferences.lock_minutes);
    hide.checked = preferences.hide_names;
    $("settings-problem").textContent = "";
    $("settings-file").textContent = shown.file ?? "not saved";
    $("settings-portable").textContent = shown.portable
      ? "Portable: everything Plico remembers stays in plico-data beside the program. " +
        "Take that folder with it when you move or update Plico."
      : "Nothing can be written beside the program, so this is kept in your user folder.";
    dialog.showModal();
  };
}
