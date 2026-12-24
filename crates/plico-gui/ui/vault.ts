// The vaults: folders of bundles, listed in the sidebar. A real folder is listed
// and each timestamp in it checked. Locking and making folders are only done for
// the made-up vaults.

import { invoke } from "@tauri-apps/api/core";
import { trustedRoots } from "./browser";
import { addNote, newDraft, type Draft } from "./draft";
import { icon, shields } from "./icons";
import { confirmDelete, showMenu } from "./menu";
import { isUnlocked, lock, onSession } from "./session";

type Entry = {
  name: string;
  detail: string;
  shield: keyof typeof shields;
  status: string;
  folder: string;
  draft?: Draft;
};

export type Vault = {
  /** The folder's path, or a made-up name for an example. */
  id: string;
  name: string;
  real: boolean;
  /** Example bundles, or those found in the folder on screen. */
  entries: Entry[];
  /** The subfolders that are known, and those made here. */
  folders: Set<string>;
  made: Set<string>;
  /** The folder on screen, as a path below the vault such as "Home/Flat". */
  here: string;
};

type Hooks = {
  /** `path` is given for a real bundle. */
  choose: (name: string, real: boolean, good: boolean, vault: string, path?: string) => void;
  edit: (draft: Draft) => void;
  askUnlock: (vault: Vault) => void;
  /** Brings the vault screen forward. */
  show: () => void;
  report: (error: string) => void;
};

const $ = <T extends HTMLElement = HTMLElement>(id: string) =>
  document.getElementById(id) as T;

const vaults: Vault[] = [];
let current: Vault | undefined;
/** The locked vault the user chose to look around in. */
let browsing: string | undefined;
/** Whether the vault on screen was unlocked when it was last drawn. */
let wasOpen = false;
let hooks: Hooks;
/** The plicos made since Plico was started. They are only in memory. */
const drafts: { draft: Draft; vault: string; folder: string }[] = [];

export const currentVault = () => current;

const join = (folder: string, name: string) => (folder ? `${folder}/${name}` : name);

function exampleVault(name: string, folders: string[], bundles: [string, string, string, "bad"?][]): Vault {
  return {
    id: `example:${name}`,
    name: `${name} (example)`,
    real: false,
    folders: new Set(folders),
    made: new Set(),
    here: "",
    entries: bundles.map(([bundle, date, folder, state]) => ({
      name: `${bundle}.plico`,
      folder,
      detail: `Stamped ${date}`,
      shield: state ?? "locked",
      status: state ? "Not trusted" : "Genuine timestamp",
    })),
  };
}

const examples = () => [
  exampleVault(
    "Personal",
    ["Home", "Home/Flat"],
    [
      ["Flat move-in", "3 November 2026", "Home/Flat"],
      ["Garden fence photos", "30 August 2026", "Home/Flat", "bad"],
      ["Meter readings", "1 April 2026", "Home/Flat"],
      ["Bike receipt", "21 October 2026", "Home"],
      ["Song lyrics, draft 3", "2 October 2026", ""],
      ["Thesis chapter 2", "11 June 2026", ""],
    ],
  ),
  exampleVault("Work", [], [["Contract as sent", "14 September 2026", ""]]),
];

const realVault = (path: string): Vault => ({
  id: path,
  name: path.split(/[\\/]/).filter(Boolean).pop() ?? path,
  real: true,
  entries: [],
  folders: new Set(),
  made: new Set(),
  here: "",
});

const rowOfDraft = ({ draft, folder }: { draft: Draft; folder: string }): Entry => ({
  name: draft.name,
  folder,
  detail: "not saved yet",
  shield: draft.stamped ? "locked" : "draft",
  status: draft.stamped ? "Pretend stamp" : "Not stamped",
  draft,
});

/** Tells the window how many plicos closing it would lose. */
function countUnsaved() {
  const count = drafts.filter((d) => d.draft.password !== undefined).length;
  void invoke("set_unsaved", { count });
}

/** Whether the folder on screen already has a plico called `name`. */
export function nameTaken(name: string) {
  const wanted = name.toLowerCase();
  const here = drafts.filter((d) => d.vault === current?.id && d.folder === current.here);
  return [...here.map((d) => d.draft), ...(current?.entries ?? [])].some(
    (other) => other.name.toLowerCase() === wanted,
  );
}

export function addDraft(draft: Draft) {
  if (!current) return;
  drafts.unshift({ draft, vault: current.id, folder: current.here });
  countUnsaved();
  draw();
}

/** Where a plico that is not yet stamped will be saved, if its vault is real. */
export function destination(draft: Draft): string | undefined {
  const found = drafts.find((other) => other.draft === draft);
  const vault = vaults.find((other) => other.id === found?.vault);
  if (!found || !vault?.real) return undefined;
  return found.folder ? `${vault.id}/${found.folder}` : vault.id;
}

/** Forgets a plico that is now a file, and reads its folder again. */
export function saved(draft: Draft) {
  const at = drafts.findIndex((other) => other.draft === draft);
  if (at >= 0) drafts.splice(at, 1);
  countUnsaved();
  if (current) void go(current, current.here);
}

/** The names of the folders directly inside the one on screen. */
function subfolders(vault: Vault) {
  const prefix = vault.here ? `${vault.here}/` : "";
  return [...new Set([...vault.folders, ...vault.made])]
    .filter((path) => path.startsWith(prefix) && path !== vault.here)
    .map((path) => path.slice(prefix.length))
    .filter((name) => !name.includes("/"))
    .sort((a, b) => a.localeCompare(b));
}

/** Goes to a folder of a vault, reading it if the vault is a real one. */
async function go(vault: Vault, folder: string) {
  current = vault;
  vault.here = folder;
  if (vault.real) {
    vault.entries = [];
    try {
      const found = await invoke<{
        folders: string[];
        bundles: { name: string; modified: number | null }[];
      }>("list_folder", { folder: folder ? `${vault.id}/${folder}` : vault.id });
      if (vault.here !== folder) return;
      for (const name of found.folders) vault.folders.add(join(folder, name));
      vault.entries = found.bundles.map(({ name, modified }) => ({
        name,
        folder,
        detail: modified ? `File changed ${new Date(modified).toLocaleDateString()}` : "",
        shield: "unknown",
        status: "Checking…",
      }));
      void checkAll(vault, folder, vault.entries);
    } catch (error) {
      hooks.report(String(error));
    }
  }
  draw();
}

/** Checks the timestamp of each plico listed, which needs no password. That the
 * files inside are the stamped ones is only checked when one is opened. */
async function checkAll(vault: Vault, folder: string, entries: Entry[]) {
  for (const entry of entries) {
    // Another folder is on screen by now, or this one was read again.
    if (vault.entries !== entries && !vault.entries.includes(entry)) return;
    try {
      const found = await invoke<{ time: string; problem: string | null }>("check_postmark", {
        plico: `${vault.id}/${join(folder, entry.name)}`,
        roots: trustedRoots(),
      });
      entry.shield = found.problem ? "bad" : "locked";
      entry.status = found.problem ? "Not trusted" : "Genuine timestamp";
      entry.detail = found.time;
    } catch {
      entry.shield = "unknown";
      entry.status = "Cannot be checked";
    }
    draw();
  }
}

function add(vault: Vault) {
  const known = vaults.find((other) => other.id === vault.id);
  if (!known) vaults.push(vault);
  return known ?? vault;
}

/** A made-up unsealed plico, to try editing in place. */
function seed(vault: Vault) {
  if (drafts.some((d) => d.vault === vault.id)) return;
  const canvas = document.createElement("canvas");
  canvas.width = 480;
  canvas.height = 240;
  const paint = canvas.getContext("2d")!;
  paint.fillStyle = "#3b6fd4";
  paint.fillRect(0, 0, 480, 240);
  paint.fillStyle = "white";
  paint.font = "28px sans-serif";
  paint.fillText("Kitchen counter (sample)", 40, 130);

  const draft = newDraft("Moving out.plico");
  addNote(
    draft,
    "<h2>Before handing back the keys</h2><ul><li><p>Photograph every room</p></li>" +
      "<li><p>Read the meters</p></li><li><p>Ask for the deposit in writing</p></li></ul>",
  );
  draft.items[0].name = "Checklist";
  addNote(
    draft,
    `<p>Scratch that was already there when we moved in:</p><img src="${canvas.toDataURL()}">`,
  );
  draft.items[1].name = "Kitchen damage";
  draft.selected = 0;
  drafts.push({ draft, vault: vault.id, folder: "" });
}

/** The sidebar: each vault, with a padlock to lock or unlock it. */
function drawVaults() {
  $("vaults").replaceChildren(
    ...vaults.map((vault) => {
      const open = isUnlocked(vault.id);
      const name = document.createElement("button");
      name.className = "vault-name";
      name.textContent = vault.name;
      name.title = vault.real ? vault.id : "Made up";
      name.onclick = () => {
        // A locked vault asks again what to do with it.
        browsing = undefined;
        hooks.show();
        void go(vault, vault.here);
      };
      const padlock = document.createElement("button");
      padlock.className = open ? "padlock open" : "padlock";
      padlock.title = open ? "Unlocked. Click to lock." : "Locked. Click to unlock.";
      padlock.setAttribute("aria-label", `${vault.name}: ${padlock.title}`);
      padlock.append(icon(open ? "lockOpen" : "lockClosed"));
      padlock.onclick = () => (open ? lock(vault.id) : hooks.askUnlock(vault));
      const item = document.createElement("li");
      if (vault === current) item.setAttribute("aria-current", "true");
      item.append(name);
      // Locking is not done for real folders yet, so they offer none.
      if (!vault.real) item.append(padlock);
      item.oncontextmenu = (event) =>
        showMenu(event, [
          ...(vault.real
            ? []
            : [[open ? "Lock" : "Unlock", () => padlock.click()] as [string, () => void]]),
          [
            "Remove from list",
            () => {
              lock(vault.id);
              vaults.splice(vaults.indexOf(vault), 1);
              if (current === vault) current = vaults[0];
              if (vault.real) {
                invoke("remove_vault", { folder: vault.id }).catch((e) => hooks.report(String(e)));
              }
              hooks.show();
              if (current) void go(current, current.here);
              else draw();
            },
          ],
        ]);
      return item;
    }),
  );
}

/** The way from the top of the vault to the folder on screen. */
function drawPath(vault: Vault) {
  const parts = vault.here ? vault.here.split("/") : [];
  $("path").replaceChildren(
    ...[vault.name, ...parts].flatMap((name, depth) => {
      const step = document.createElement("button");
      step.textContent = name;
      step.onclick = () => void go(vault, parts.slice(0, depth).join("/"));
      return depth ? [document.createTextNode("›"), step] : [step];
    }),
  );
}

function folderRow(vault: Vault, name: string) {
  const picture = icon("folderOpen");
  picture.classList.add("folder");
  const label = document.createElement("span");
  label.className = "name";
  label.textContent = name;
  const row = document.createElement("button");
  row.append(picture, label);
  row.onclick = () => void go(vault, join(vault.here, name));
  row.oncontextmenu = (event) => showMenu(event, [["Open", () => row.click()]]);
  const item = document.createElement("li");
  item.append(row);
  return item;
}

/** A mock-up: nothing on disk is touched. */
function askDelete(vault: Vault, entry: Entry) {
  const stamped = entry.draft ? entry.draft.stamped : true;
  const consequence = stamped
    ? "Its proof of date goes with it, and a new stamp can only prove a later date."
    : "Everything in it is gone for good.";
  const mock =
    vault.real && !entry.draft ? " (Mock-up: the file on your disk is not touched.)" : "";
  confirmDelete(entry.name, consequence + mock, () => {
    if (entry.draft) {
      if (entry.draft.password !== undefined) {
        void invoke("forget_password", { number: entry.draft.password });
      }
      drafts.splice(drafts.findIndex((other) => other.draft === entry.draft), 1);
      countUnsaved();
    } else {
      vault.entries = vault.entries.filter((other) => other !== entry);
    }
    draw();
  });
}

function bundleRow(vault: Vault, entry: Entry) {
  const shield = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  shield.setAttribute("viewBox", "0 0 48 48");
  shield.innerHTML = shields[entry.shield];
  const name = document.createElement("span");
  name.className = "name";
  name.textContent = entry.name;
  const detail = document.createElement("small");
  detail.textContent = `${entry.status} · ${entry.detail}`;
  const text = document.createElement("span");
  text.append(name, detail);
  const row = document.createElement("button");
  row.append(shield, text);
  row.onclick = () =>
    entry.draft
      ? hooks.edit(entry.draft)
      : hooks.choose(
          entry.name,
          vault.real,
          entry.shield !== "bad",
          vault.id,
          vault.real ? `${vault.id}/${join(vault.here, entry.name)}` : undefined,
        );
  // Deleting a file from disk is not done yet, so it is not offered.
  const removable = !vault.real || !!entry.draft;
  row.oncontextmenu = (event) =>
    showMenu(event, [
      ["Open", () => row.click()],
      ...(removable ? [["Delete", () => askDelete(vault, entry)] as [string, () => void]] : []),
    ]);
  // The Delete key does the same.
  row.onkeydown = (event) => {
    if (removable && event.key === "Delete") askDelete(vault, entry);
  };
  const item = document.createElement("li");
  item.append(row);
  return item;
}

function draw() {
  drawVaults();
  const vault = current;
  const open = !!vault && isUnlocked(vault.id);
  if (wasOpen && !open) browsing = undefined;
  wasOpen = open;
  const gate = !!vault && !vault.real && !open && browsing !== vault.id;
  $("gate").hidden = !gate;
  $("vault-bar").hidden = gate;
  $("vault-list").hidden = gate;
  if (gate) $("gate-title").textContent = `${vault.name} is locked`;
  for (const id of ["new-plico", "new-folder", "search"]) {
    $<HTMLButtonElement>(id).disabled = !vault;
  }
  // Making folders is only done in the made-up vaults.
  $("new-folder").hidden = !vault || vault.real;
  if (!vault) {
    $("path").replaceChildren();
    $("bundles").replaceChildren();
    $("vault-empty").hidden = false;
    $("vault-empty").textContent = "Add the folder where you keep your plicos.";
    return;
  }
  drawPath(vault);
  const wanted = $<HTMLInputElement>("search").value.toLowerCase();
  const matches = (name: string) => name.toLowerCase().includes(wanted);
  const inside = subfolders(vault).filter(matches);
  const found = [
    ...drafts.filter((d) => d.vault === vault.id).map(rowOfDraft),
    ...vault.entries,
  ].filter((entry) => entry.folder === vault.here && matches(entry.name));
  $("bundles").replaceChildren(
    ...inside.map((name) => folderRow(vault, name)),
    ...found.map((entry) => bundleRow(vault, entry)),
  );
  $("vault-empty").hidden = found.length + inside.length > 0;
  $("vault-empty").textContent = wanted
    ? "Nothing here has that name."
    : vault.here
      ? "This folder is empty."
      : "Make a new plico with the button above.";
}

export function setUpVaults(given: Hooks) {
  hooks = given;
  $("add-vault").onclick = async () => {
    try {
      const folder = await invoke<string | null>("add_vault");
      if (!folder) return;
      hooks.show();
      void go(add(realVault(folder)), "");
    } catch (error) {
      hooks.report(String(error));
    }
  };
  $("example-vault").onclick = () => {
    const [first] = examples().map(add);
    seed(first);
    hooks.show();
    void go(first, "");
  };

  const dialog = $<HTMLDialogElement>("folder-dialog");
  $("new-folder").onclick = () => {
    $<HTMLInputElement>("folder-name").value = "";
    $("folder-problem").textContent = "";
    dialog.showModal();
  };
  $("folder-cancel").onclick = () => dialog.close();
  $("folder-fields").onsubmit = (event) => {
    event.preventDefault();
    const vault = current!;
    const name = $<HTMLInputElement>("folder-name").value.trim();
    if (!name || /[\\/:]/.test(name) || name.startsWith(".")) {
      $("folder-problem").textContent = "Give it a name without / \\ or :";
    } else if (subfolders(vault).some((o) => o.toLowerCase() === name.toLowerCase())) {
      $("folder-problem").textContent = "There is already a folder with that name.";
    } else {
      vault.made.add(join(vault.here, name));
      dialog.close();
      draw();
    }
  };

  $("search").oninput = draw;
  new MutationObserver(draw).observe($("vault"), { attributeFilter: ["hidden"] });
  onSession(draw);
  $("gate-unlock").onclick = () => hooks.askUnlock(current!);
  $("gate-browse").onclick = () => {
    browsing = current!.id;
    draw();
  };

  draw();
  void invoke<string[]>("vaults").then((paths) => {
    paths.forEach((path) => add(realVault(path)));
    if (current) draw();
    else if (vaults[0]) void go(vaults[0], "");
  });
}
