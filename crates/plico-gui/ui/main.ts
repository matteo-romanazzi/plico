import { invoke } from "@tauri-apps/api/core";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import {
  forgetOpened,
  openedLocked,
  setTrustedRoots,
  showBundle,
  showProof,
  showVerify,
} from "./browser";
import {
  addFiles,
  drop,
  extensionOf,
  nameOf,
  newDraft,
  setUpDraft,
  showDraft,
  type Draft,
} from "./draft";
import { decorate } from "./icons";
import { preferences, savePreferences, setUpPreferences } from "./preferences";
import { isUnlocked, onSession, secondsLeft, unlock } from "./session";
import { notePdf } from "./note-pdf";
import { addDraft, currentVault, destination, nameTaken, saved, setUpVaults } from "./vault";

type Screen = "vault" | "draft" | "open";
type Authority = {
  name: string;
  url: string;
  revocation: string;
  limit: string | null;
};

const $ = <T extends HTMLElement = HTMLElement>(id: string) =>
  document.getElementById(id) as T;

let screen: Screen = "vault";
let draft: Draft | undefined;
/** Files dropped on the vault, waiting for the new plico they will go into. */
let waiting: string[] = [];

function notice(text: string) {
  $("notice").textContent = text;
  $("notice").hidden = !text;
}

$("notice").onclick = () => notice("");

/** Shows how long until the unlocked folders lock. */
function countDown() {
  const left = secondsLeft();
  $("countdown").textContent =
    left === undefined
      ? ""
      : `Locks in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
}
setInterval(countDown, 500);
onSession(countDown);

/** Empties password fields. */
function forget(...ids: string[]) {
  for (const id of ids) $<HTMLInputElement>(id).value = "";
}

function show(next: Screen) {
  if (next !== screen) {
    screen = next;
    // A password typed for one thing is not carried to another.
    forget("open-password");
    forgetOpened();
    notice("");
  }
  for (const id of ["vault", "draft", "open"]) {
    $(id).hidden = id !== screen;
  }
  $("ask-stamp").hidden = screen !== "draft" || !draft || draft.stamped;
  $("back").hidden = true;
  // Opening needs the advanced settings too, so they move to where they apply.
  $(screen === "open" ? "unlock" : "fields").append($("advanced"));
  if (screen !== "open") $("fields").append($("fields").querySelector(".end")!);
  $("ocsp").hidden = screen === "open";
  document.body.dataset.screen = screen;
  for (const button of document.querySelectorAll<HTMLElement>("nav button[data-screen]")) {
    button.classList.toggle("active", button.dataset.screen === screen);
  }
}

const unlockDialog = $<HTMLDialogElement>("unlock-dialog");
/** The vault being unlocked, and what to do once it is. */
let wanted: { vault: string; then?: () => void } | undefined;
function askUnlock(vault: { id: string; name: string }, then?: () => void) {
  wanted = { vault: vault.id, then };
  $("unlock-title").textContent = `Unlock “${vault.name}”`;
  unlockDialog.showModal();
}
$("unlock-cancel").onclick = () => unlockDialog.close();
unlockDialog.onclose = () => forget("vault-password");
$("unlock-fields").onsubmit = (event) => {
  event.preventDefault();
  if (!wanted || !$<HTMLInputElement>("vault-password").value) return;
  unlock(wanted.vault);
  unlockDialog.close();
  wanted.then?.();
};

/** Whether the vault on screen is unlocked. Only the made-up ones can lock:
 * a real folder holds files that each have their own password. */
const vaultOpen = () => !!currentVault()?.real || isUnlocked(currentVault()?.id ?? "");

const closeDialogs = () =>
  document.querySelectorAll<HTMLDialogElement>("dialog[open]").forEach((d) => d.close());

onSession(() => {
  // Nothing of a locked vault stays on screen.
  if (screen === "open" && openedLocked()) {
    closeDialogs();
    showVerify();
    return show("vault");
  }
  if (screen !== "draft" || vaultOpen()) return;
  closeDialogs();
  show("vault");
});

function openDraft(next: Draft) {
  // An unstamped plico is encrypted too.
  const vault = currentVault()!;
  if (!vaultOpen()) return askUnlock(vault, () => openDraft(next));
  draft = next;
  show("draft");
  showDraft(next);
}

function openBundle(name: string, real: boolean, good = true, vault?: string, path?: string) {
  show("open");
  showBundle(name, real, good, vault, path);
}

const newDialog = $<HTMLDialogElement>("new-dialog");
function askNew() {
  $("new-problem").textContent = "";
  $<HTMLInputElement>("new-name").value = "";
  if (!currentVault()) return notice("Add a folder first.");
  // In a real folder every plico is given its own password.
  const typed = !!currentVault()!.real || !vaultOpen();
  $("new-secret").hidden = !typed;
  $("new-known").hidden = typed;
  // Only a file on disk has a name to hide.
  $("new-hide").hidden = $("new-hide-note").hidden = !currentVault()!.real;
  $<HTMLInputElement>("new-hidden").checked = preferences.hide_names;
  newDialog.showModal();
}
$("new-plico").onclick = askNew;
$("new-cancel").onclick = () => newDialog.close();
newDialog.onclose = () => {
  forget("new-password", "new-repeat");
  waiting = [];
};
/** Set while a plico is being made, so that a second press does nothing. */
let making = false;
$("new-fields").onsubmit = async (event) => {
  event.preventDefault();
  if (making) return;
  const value = (id: string) => $<HTMLInputElement>(id).value;
  const name = value("new-name").trim();
  const real = currentVault()!.real;
  const hidden = real && $<HTMLInputElement>("new-hidden").checked;
  const typed = real || !vaultOpen();
  if (/[\\/:]/.test(name)) {
    $("new-problem").textContent = "Give it a name without / \\ or :";
  } else if (!name || (typed && !value("new-password"))) {
    $("new-problem").textContent = typed ? "Give it a name and a password." : "Give it a name.";
  } else if (hidden && new TextEncoder().encode(name).length > 255) {
    $("new-problem").textContent = "That name is too long to hide.";
  } else if (nameTaken(`${name}.plico`)) {
    $("new-problem").textContent = "There is already a plico with that name here.";
  } else if (typed && value("new-password") !== value("new-repeat")) {
    $("new-problem").textContent = "The passwords are not the same.";
  } else {
    const made = newDraft(`${name}.plico`);
    made.hidden = hidden;
    addFiles(made, waiting);
    if (real) {
      making = true;
      try {
        made.password = await invoke<number>("keep_password", { password: value("new-password") });
      } finally {
        making = false;
      }
    } else {
      unlock(currentVault()!.id);
    }
    addDraft(made);
    newDialog.close();
    openDraft(made);
  }
};

const stampDialog = $<HTMLDialogElement>("stamp-dialog");
/** While stamping, the dialog stays open. */
let stamping = false;
$("ask-stamp").onclick = () => {
  $("stamp-problem").textContent = "";
  $("stamp-go").textContent = destination(draft!) ? "Stamp" : "Pretend to stamp";
  stampDialog.showModal();
};
stampDialog.addEventListener("cancel", (event) => {
  if (stamping) event.preventDefault();
});
$("cancel").onclick = () => stampDialog.close();
$("fields").onsubmit = (event) => {
  event.preventDefault();
  if (!draft?.items.length) {
    $("stamp-problem").textContent = "Add a note or a file first.";
  } else if (!$<HTMLInputElement>("tsa").value) {
    $("stamp-problem").textContent = "Choose a timestamp authority.";
  } else if (destination(draft)) {
    void stamp(draft, destination(draft)!);
  } else {
    // Pretend: nothing is sent anywhere.
    draft.stamped = true;
    stampDialog.close();
    openDraft(draft);
  }
};

async function stamp(made: Draft, folder: string) {
  const value = (id: string) => $<HTMLInputElement>(id).value;
  const problem = (text: string) => ($("stamp-problem").textContent = text);
  if (stamping) return;
  const buttons = [$<HTMLButtonElement>("stamp-go"), $<HTMLButtonElement>("cancel")];
  stamping = true;
  buttons.forEach((button) => (button.disabled = true));
  problem("Stamping…");
  try {
    const items = [];
    for (const item of made.items) {
      items.push(
        item.kind === "file"
          ? { path: item.path }
          : { name: `${item.name}.pdf`, pdf: await notePdf(item.name, item.editor.getJSON()) },
      );
    }
    const { time, file } = await invoke<{ time: string; file: string }>("stamp_plico", {
      folder,
      name: made.name,
      hidden: !!made.hidden,
      items,
      number: made.password,
      tsa: value("tsa"),
      roots,
      ocsp: !$<HTMLInputElement>("skip-ocsp").checked,
    });
    stampDialog.close();
    draft = undefined;
    show("vault");
    saved(made, file);
    notice(`${made.name} is stamped and saved. Date: ${time}.`);
  } catch (error) {
    problem(error instanceof Error ? error.message : String(error));
  } finally {
    stamping = false;
    buttons.forEach((button) => (button.disabled = false));
  }
}

$("choose-bundle").onclick = async () => {
  const chosen = await invoke<string | null>("pick_file", { proof: true });
  if (chosen) openFile(chosen);
};

$("verify-another").onclick = () => showVerify();

/** Opens a bundle, or a proof someone shared. */
function openFile(path: string) {
  if (extensionOf(path) === "zip") {
    show("open");
    void showProof(path);
  } else {
    openBundle(nameOf(path), true, true, undefined, path);
  }
}

/** A dropped bundle or proof is opened; other files go into a plico. */
async function take(paths: string[]) {
  if (paths.length === 0 || document.querySelector("dialog[open]")) return;
  notice("");
  const [first] = paths;
  if (screen === "draft" && extensionOf(first) !== "plico") {
    await drop(paths);
  } else if (paths.length === 1 && ["plico", "zip"].includes(extensionOf(first))) {
    openFile(first);
  } else {
    show("vault");
    askNew();
    waiting = paths;
  }
}

for (const tab of document.querySelectorAll<HTMLElement>("nav button[data-screen]")) {
  tab.onclick = () => {
    show(tab.dataset.screen as Screen);
    if (tab.dataset.screen === "open") showVerify();
  };
}

/** The root certificates to trust instead of the usual ones. */
let roots: string | null = null;
function setRoots(path: string | null) {
  roots = path;
  $("roots").textContent = path ? nameOf(path) : "the system's roots and Plico's";
  $("roots").title = path ?? "";
  $("clear-roots").hidden = !path;
  setTrustedRoots(path);
}
$("choose-roots").onclick = async () => {
  const chosen = await invoke<string | null>("pick_file", { proof: false });
  if (chosen) setRoots(chosen);
};
$("clear-roots").onclick = () => setRoots(null);

async function setUpAuthorities() {
  const { checked, list } = await invoke<{ checked: string; list: Authority[] }>(
    "authorities",
  );
  const select = $<HTMLSelectElement>("authority");
  const tsa = $<HTMLInputElement>("tsa");
  for (const authority of list) {
    select.add(new Option(authority.name, authority.url));
  }

  const changed = () => {
    const found = list.find((authority) => authority.url === tsa.value);
    select.value = found?.url ?? "";
    $("about").hidden = !found;
    if (found) {
      const limit = found.limit ? ` Limit: ${found.limit}.` : "";
      $("about").textContent =
        `Revocation: ${found.revocation}.${limit} ` +
        `Tried on ${checked}; authorities change. Being listed is not an endorsement.`;
    }
  };
  const remember = () =>
    void savePreferences({ authority: tsa.value }).catch((error) => notice(String(error)));
  select.onchange = () => {
    tsa.value = select.value;
    changed();
    remember();
  };
  tsa.oninput = changed;
  tsa.onchange = remember;
  tsa.value = preferences.authority;
  changed();
}

// What a browser does and a desktop program does not: its own right-click menu
// outside text, and reloading, which would also lose the notes.
document.addEventListener("contextmenu", (event) => {
  const target = event.target as HTMLElement;
  if (!target.closest("input, .ProseMirror, pre, dd")) event.preventDefault();
});
document.addEventListener("keydown", (event) => {
  const key = event.key.toLowerCase();
  const command = event.ctrlKey || event.metaKey;
  if (key === "f5" || key === "f3" || (command && "rpfgju".includes(key))) {
    event.preventDefault();
  }
});

void setUpPreferences(notice).then(setUpAuthorities);
void invoke<string>("version").then((version) => ($("version").textContent = `Version ${version}`));
void getCurrentWebview().onDragDropEvent(({ payload }) => {
  document.body.classList.toggle(
    "dragging",
    payload.type === "enter" || payload.type === "over",
  );
  if (payload.type === "drop") void take(payload.paths);
});
$("back").onclick = () => show("vault");
$("draft-back").onclick = () => show("vault");
setUpDraft(notice);
setUpVaults({
  choose: (name, real, good, vault, path) => {
    openBundle(name, real, good, vault, path);
    $("back").hidden = false;
    // A bundle from a vault is not the Verify screen, though it looks like it.
    document.querySelector('nav button[data-screen="open"]')!.classList.remove("active");
  },
  edit: openDraft,
  askUnlock,
  show: () => show("vault"),
  report: notice,
});
decorate();
show("vault");
