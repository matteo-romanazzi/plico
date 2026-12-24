// The right-click menu and the question asked before deleting.

import { icon, type IconName } from "./icons";

/** The picture beside each thing a menu can offer. */
const pictures: Record<string, IconName> = {
  Open: "open",
  "Show in Explorer": "folderOpen",
  Rename: "rename",
  "Hide name": "eyeOff",
  Delete: "remove",
  Lock: "lockClosed",
  Unlock: "lockOpen",
  "Remove from list": "dismiss",
};

const $ = <T extends HTMLElement = HTMLElement>(id: string) =>
  document.getElementById(id) as T;

export function showMenu(event: MouseEvent, items: [string, () => void][]) {
  event.preventDefault();
  const menu = $("menu");
  menu.replaceChildren(
    ...items.map(([label, run]) => {
      const button = document.createElement("button");
      button.setAttribute("role", "menuitem");
      button.textContent = label;
      if (label === "Delete") button.className = "destructive";
      if (label in pictures) button.prepend(icon(pictures[label]));
      button.onclick = () => {
        menu.hidden = true;
        run();
      };
      return button;
    }),
  );
  menu.hidden = false;
  // Keep it inside the window.
  menu.style.left = `${Math.min(event.clientX, innerWidth - menu.offsetWidth - 4)}px`;
  menu.style.top = `${Math.min(event.clientY, innerHeight - menu.offsetHeight - 4)}px`;
  (menu.firstElementChild as HTMLElement).focus();
}

function close() {
  $("menu").hidden = true;
}
document.addEventListener("pointerdown", (event) => {
  if (!$("menu").contains(event.target as Node)) close();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") close();
});
addEventListener("blur", close);

/** What must be typed to delete something for good. */
export type Proof = {
  label: string;
  secret: boolean;
  /** Something a click copies, to paste instead of typing it. */
  copy?: string;
  /** Does the deleting with what was typed, and throws if that is not right. */
  run: (typed: string) => Promise<unknown>;
};

/** Asks before something is deleted, and runs `run` if the answer is yes. With
 * `proof`, something has to be typed, and the deletion cannot be undone. */
export function confirmDelete(name: string, consequence: string, run: () => void, proof?: Proof) {
  const dialog = $<HTMLDialogElement>("delete-dialog");
  const field = $<HTMLInputElement>("delete-typed");
  const yes = $<HTMLButtonElement>("delete-yes");
  $("delete-title").textContent = `Delete “${name}”${proof ? " for good" : ""}?`;
  $("delete-consequence").textContent = consequence;
  $("delete-warning").hidden = $("delete-proof").hidden = !proof;
  $("delete-label").textContent = proof?.label ?? "";
  const copy = $<HTMLButtonElement>("delete-copy");
  copy.hidden = !proof?.copy;
  copy.replaceChildren(icon("copy"), proof?.copy ?? "");
  copy.onclick = async () => {
    await navigator.clipboard.writeText(proof!.copy!);
    $("delete-problem").textContent = "Copied. Paste it below.";
    field.focus();
  };
  $("delete-problem").textContent = "";
  field.type = proof?.secret ? "password" : "text";
  field.value = "";
  yes.disabled = false;
  $("delete-no").onclick = () => dialog.close();
  dialog.onclose = () => (field.value = "");
  $("delete-fields").onsubmit = async (event) => {
    event.preventDefault();
    if (yes.disabled || (proof && !field.value)) return;
    if (proof) {
      yes.disabled = true;
      $("delete-problem").textContent = "Deleting…";
      try {
        await proof.run(field.value);
      } catch (error) {
        yes.disabled = false;
        $("delete-problem").textContent = String(error);
        return;
      }
    }
    dialog.close();
    run();
  };
  dialog.showModal();
  if (proof) field.focus();
  else $("delete-no").focus();
}
