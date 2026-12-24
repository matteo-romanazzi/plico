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

/** Asks before something is deleted, and runs `run` if the answer is yes. */
export function confirmDelete(name: string, consequence: string, run: () => void) {
  const dialog = $<HTMLDialogElement>("delete-dialog");
  $("delete-title").textContent = `Delete “${name}”?`;
  $("delete-consequence").textContent = consequence;
  $("delete-no").onclick = () => dialog.close();
  $("delete-yes").onclick = () => {
    dialog.close();
    run();
  };
  dialog.showModal();
  $("delete-no").focus();
}
