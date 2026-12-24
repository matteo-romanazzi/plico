// The vaults: folders of bundles, listed in the sidebar. A real folder is listed
// and each timestamp in it checked. Locking and making folders are only done for
// the made-up vaults.

import { invoke } from "@tauri-apps/api/core";
import { trustedRoots } from "./browser";
import { addNote, newDraft, type Draft } from "./draft";
import { icon, shields } from "./icons";
import { keepFor, passwordsOf } from "./keys";
import { confirmDelete, showMenu } from "./menu";
import { isUnlocked, lock, onSession } from "./session";

type Entry = {
  /** The file's name. */
  name: string;
  /** Whether the real name is inside, for a password to read. */
  hidden?: boolean;
  /** When the file last changed, as listed. */
  modified?: number | null;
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

/** The real names of hidden plicos read so far, by path. Only in memory. */
const revealed = new Map<string, string>();
/** Which passwords have been tried on which hidden plico, as trying is slow. */
const tried = new Set<string>();
const pathOf = (vault: Vault, entry: Entry) => `${vault.id}/${join(entry.folder, entry.name)}`;
const short = (title: string) => title.replace(/\.plico$/i, "");
/** What to call a plico on screen. Hidden ones are told apart by their ending. */
const titleOf = (vault: Vault, entry: Entry) =>
  entry.hidden
    ? (revealed.get(pathOf(vault, entry)) ??
      `Hidden name (${entry.name.replace(/\.plico$/i, "")})`)
    : entry.name;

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
  const names = [
    ...here.map((d) => d.draft.name),
    ...(current?.entries ?? []).map((entry) => titleOf(current!, entry)),
  ];
  return names.some((name) => name.toLowerCase() === wanted);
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
export function saved(draft: Draft, file: string) {
  const folder = destination(draft);
  const at = drafts.findIndex((other) => other.draft === draft);
  const vault = drafts[at]?.vault;
  // An unlocked folder shows the name just typed; a locked one does not.
  if (draft.hidden && folder && vault && isUnlocked(vault)) {
    revealed.set(`${folder}/${file}`, draft.name);
  }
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

/** Goes to a folder of a vault, reading it if the vault is a real one. When it
 * is the folder already on screen being read `again`, what has not changed
 * stays as it is. */
async function go(vault: Vault, folder: string, again = false) {
  current = vault;
  vault.here = folder;
  if (vault.real) {
    const known = new Map(again ? vault.entries.map((entry) => [entry.name, entry]) : []);
    if (!again) vault.entries = [];
    try {
      const found = await invoke<{
        folders: string[];
        bundles: { name: string; hidden: boolean; modified: number | null }[];
      }>("list_folder", { folder: folder ? `${vault.id}/${folder}` : vault.id });
      if (vault.here !== folder) return;
      // Forget the subfolders that are no longer there.
      const prefix = folder ? `${folder}/` : "";
      for (const path of vault.folders) {
        const below = path.startsWith(prefix) ? path.slice(prefix.length) : "";
        if (below && !found.folders.includes(below.split("/")[0])) vault.folders.delete(path);
      }
      for (const name of found.folders) vault.folders.add(join(folder, name));
      vault.entries = found.bundles.map(({ name, hidden, modified }) => {
        const before = known.get(name);
        if (before && before.modified === modified && before.folder === folder) return before;
        return {
          name,
          hidden,
          modified,
          folder,
          detail: modified ? `File changed ${new Date(modified).toLocaleDateString()}` : "",
          shield: "unknown",
          status: "Checking…",
        };
      });
      void revealKnown(vault, folder);
      void checkAll(
        vault,
        folder,
        vault.entries.filter((entry) => entry.status === "Checking…"),
      );
    } catch (error) {
      // The folder itself may be gone: show the one above.
      if (folder) return go(vault, folder.split("/").slice(0, -1).join("/"));
      vault.entries = [];
      vault.folders.clear();
      hooks.report(String(error));
    }
  }
  draw();
}

/** The real names that a password reads in one folder, as paths and names. */
async function namesRead(folder: string, number: number) {
  const found = await invoke<[string, string][]>("reveal_names", { folder, number });
  return found.map(([file, name]) => [`${folder}/${file}`, name] as const);
}

/** Reads the hidden names on screen with the passwords the vault already has. */
async function revealKnown(vault: Vault, folder: string) {
  for (const number of passwordsOf(vault.id)) {
    const missing = vault.entries
      .filter((entry) => entry.hidden && !revealed.has(pathOf(vault, entry)))
      .map((entry) => `${number} ${pathOf(vault, entry)}`)
      .filter((attempt) => !tried.has(attempt));
    if (missing.length === 0) continue;
    missing.forEach((attempt) => tried.add(attempt));
    try {
      const names = await namesRead(folder ? `${vault.id}/${folder}` : vault.id, number);
      // Locked meanwhile: they are not wanted.
      if (!passwordsOf(vault.id).includes(number)) return;
      for (const [path, name] of names) revealed.set(path, name);
      draw();
    } catch (error) {
      hooks.report(String(error));
    }
  }
}

/** Checks the timestamp of each plico listed, which needs no password. That the
 * files inside are the stamped ones is only checked when one is opened. */
async function checkAll(vault: Vault, folder: string, entries: Entry[]) {
  for (const entry of entries) {
    // Another folder is on screen by now, or this file is no longer listed.
    if (!vault.entries.includes(entry)) continue;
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
      padlock.onclick = () => {
        if (open) lock(vault.id);
        else if (!vault.real) hooks.askUnlock(vault);
        else {
          hooks.show();
          // Ask only once the folder is read and has something to unlock.
          void go(vault, vault.here).then(() => {
            if (!$("show-names").hidden) $("show-names").click();
            else hooks.report("There are no plicos in this folder to unlock.");
          });
        }
      };
      const item = document.createElement("li");
      if (vault === current) item.setAttribute("aria-current", "true");
      item.append(name);
      item.append(padlock);
      item.oncontextmenu = (event) =>
        showMenu(event, [
          ...(vault.real && !open
            ? [["Unlock", () => padlock.click()] as [string, () => void]]
            : [[open ? "Lock" : "Unlock", () => padlock.click()] as [string, () => void]]),
          ...(vault.real
            ? [["Show in Explorer", () => show(vault.id)] as [string, () => void]]
            : []),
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
  const path = `${vault.id}/${join(vault.here, name)}`;
  const change = vault.real
    ? ([
        ["Show in Explorer", () => show(path)],
        ["Rename", () => keepsDrafts(vault, name) || askRename(vault, name, path)],
        ["Delete", () => keepsDrafts(vault, name) || void askDeleteFolder(vault, name, path)],
      ] as [string, () => void][])
    : [];
  row.oncontextmenu = (event) => showMenu(event, [["Open", () => row.click()], ...change]);
  row.onkeydown = (event) => {
    if (event.key === "F2") change[1]?.[1]();
    if (event.key === "Delete") change[2]?.[1]();
  };
  const item = document.createElement("li");
  item.append(row);
  return item;
}

const dirOf = (vault: Vault) => (vault.here ? `${vault.id}/${vault.here}` : vault.id);

const show = (path: string) =>
  void invoke("show_in_folder", { path }).catch((error) => hooks.report(String(error)));

/** Whether a folder holds unstamped plicos, which moving it would lose. */
function keepsDrafts(vault: Vault, name: string) {
  const below = join(vault.here, name);
  const kept = drafts.some(
    (d) => d.vault === vault.id && (d.folder === below || d.folder.startsWith(`${below}/`)),
  );
  if (kept) hooks.report("That folder has plicos that are not stamped yet. Stamp or delete them first.");
  return kept;
}

async function askDeleteFolder(vault: Vault, name: string, path: string) {
  try {
    if (await invoke<boolean>("holds_plicos", { path })) {
      return hooks.report(`“${name}” still has plicos in it. Delete them one by one first.`);
    }
  } catch (error) {
    return hooks.report(String(error));
  }
  confirmDelete(
    name,
    "The folder and every file in it goes.",
    () => void go(vault, vault.here, true),
    {
      label: "Type or paste the folder's name to delete it",
      secret: false,
      copy: name,
      run: (typed) => invoke("delete_folder", { path, name: typed }),
    },
  );
}

/** Asks for a new name for a folder, or else for the plico `entry`. */
function askRename(vault: Vault, name: string, path: string, entry?: Entry) {
  heading("Rename", false);
  const field = $<HTMLInputElement>("rename-name");
  const known = !entry?.hidden || revealed.has(path);
  const shown = entry?.hidden ? (revealed.get(path) ?? "") : name;
  field.value = entry ? shown.replace(/\.plico$/i, "") : shown;
  $<HTMLInputElement>("rename-password").value = "";
  $("rename-problem").textContent = "";
  // A hidden name is inside the file, and writing it takes its password.
  $("rename-secret").hidden = !entry?.hidden || (known && passwordsOf(vault.id).length > 0);
  renaming = { vault, path, entry };
  $<HTMLDialogElement>("rename-dialog").showModal();
  field.select();
}
let renaming: { vault: Vault; path: string; entry?: Entry; hide?: boolean } | undefined;

/** Sets the rename dialog up for renaming, or else for hiding a name. */
function heading(title: string, hiding: boolean) {
  $("rename-title").textContent = title;
  $("rename-go").replaceChildren(icon(hiding ? "eyeOff" : "rename"), hiding ? "Hide" : "Rename");
  $("hide-about").hidden = !hiding;
  $("rename-new").hidden = hiding;
}

/** Asks for the password to hide a plico's name with, unless the folder has it. */
async function askHide(vault: Vault, entry: Entry) {
  const path = pathOf(vault, entry);
  renaming = { vault, path, entry, hide: true };
  heading(`Hide the name of “${short(entry.name)}”`, true);
  $<HTMLInputElement>("rename-name").value = entry.name;
  $<HTMLInputElement>("rename-password").value = "";
  $("rename-problem").textContent = "";
  $("rename-secret").hidden = passwordsOf(vault.id).length > 0;
  $<HTMLDialogElement>("rename-dialog").showModal();
}

/** Runs `command` with the password typed, or else with whichever of the
 * folder's passwords it works with. */
async function withPassword<T>(vault: Vault, command: (number: number) => Promise<T>) {
  const typed = $<HTMLInputElement>("rename-password").value;
  if (!$("rename-secret").hidden && !typed) throw "Type the plico's password.";
  const own = typed ? await invoke<number>("keep_password", { password: typed }) : undefined;
  try {
    let failure: unknown = "Type the plico's password.";
    for (const number of own !== undefined ? [own] : passwordsOf(vault.id)) {
      try {
        return await command(number);
      } catch (error) {
        failure = error;
      }
    }
    $("rename-secret").hidden = false;
    throw failure;
  } finally {
    if (own !== undefined) void invoke("forget_password", { number: own });
  }
}

async function hide(vault: Vault, path: string, entry: Entry) {
  const file = await withPassword(vault, (number) =>
    invoke<string>("hide_name", { path, number }),
  );
  // An unlocked folder goes on showing it.
  if (isUnlocked(vault.id)) {
    revealed.set(`${vault.id}/${join(entry.folder, file)}`, entry.name);
  }
}

async function rename(vault: Vault, path: string, entry: Entry | undefined, name: string) {
  if (!entry?.hidden) {
    await invoke("rename_entry", { path, name: entry ? `${name}.plico` : name });
    return;
  }
  await withPassword(vault, (number) => invoke("rename_hidden", { path, name, number }));
  if (revealed.has(path)) revealed.set(path, `${name}.plico`);
}

/** Deletes a plico: a saved one for good. */
function askDelete(vault: Vault, entry: Entry) {
  const saved = vault.real && !entry.draft;
  const stamped = entry.draft ? entry.draft.stamped : true;
  const consequence = saved
    ? "Its proof of date goes with it, and a new stamp can only prove a later date."
    : stamped
      ? "Its proof of date goes with it, and a new stamp can only prove a later date."
      : "Everything in it is gone for good.";
  const proof = saved
    ? {
        label: "Type this plico's password to delete it",
        secret: true,
        run: (password: string) =>
          invoke("delete_plico", { path: pathOf(vault, entry), password }),
      }
    : undefined;
  confirmDelete(short(titleOf(vault, entry)), consequence, () => {
    if (saved) return void go(vault, vault.here, true);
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
  }, proof);
}

function bundleRow(vault: Vault, entry: Entry) {
  const shield = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  shield.setAttribute("viewBox", "0 0 48 48");
  shield.innerHTML = shields[entry.shield];
  const name = document.createElement("span");
  name.className = "name";
  const title = titleOf(vault, entry);
  name.textContent = short(title);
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
          title,
          vault.real,
          entry.shield !== "bad",
          vault.id,
          vault.real ? `${vault.id}/${join(vault.here, entry.name)}` : undefined,
        );
  // Only what is on disk can be shown or renamed here; a draft has its own name field.
  const onDisk = vault.real && !entry.draft;
  const renameIt = () => askRename(vault, entry.name, pathOf(vault, entry), entry);
  row.oncontextmenu = (event) =>
    showMenu(event, [
      ["Open", () => row.click()],
      ...(onDisk
        ? ([
            ["Show in Explorer", () => show(pathOf(vault, entry))],
            ["Rename", renameIt],
            ...(entry.hidden ? [] : [["Hide name", () => void askHide(vault, entry)]]),
          ] as [string, () => void][])
        : []),
      ["Delete", () => askDelete(vault, entry)],
    ]);
  // The keys do the same.
  row.onkeydown = (event) => {
    if (event.key === "Delete") askDelete(vault, entry);
    if (event.key === "F2" && onDisk) renameIt();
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
  $("new-folder").hidden = !vault;
  if (!vault) {
    $("show-names").hidden = $("lock-folder").hidden = true;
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
  ].filter((entry) => entry.folder === vault.here && matches(titleOf(vault, entry)));
  // Unlocking again is for names that another password reads.
  const unread = vault.entries.some((e) => e.hidden && !revealed.has(pathOf(vault, e)));
  $("show-names").hidden = !unread && (!vault.real || open || vault.entries.length === 0);
  $("lock-folder").hidden = !vault.real || !open;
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
    $("folder-mock").hidden = !!current!.real;
    dialog.showModal();
  };
  $("folder-cancel").onclick = () => dialog.close();
  $("folder-fields").onsubmit = async (event) => {
    event.preventDefault();
    const vault = current!;
    const name = $<HTMLInputElement>("folder-name").value.trim();
    if (!name || /[\\/:]/.test(name) || name.startsWith(".")) {
      $("folder-problem").textContent = "Give it a name without / \\ or :";
    } else if (subfolders(vault).some((o) => o.toLowerCase() === name.toLowerCase())) {
      $("folder-problem").textContent = "There is already a folder with that name.";
    } else if (vault.real) {
      try {
        await invoke("new_folder", { folder: dirOf(vault), name });
        dialog.close();
        void go(vault, vault.here, true);
      } catch (error) {
        $("folder-problem").textContent = String(error);
      }
    } else {
      vault.made.add(join(vault.here, name));
      dialog.close();
      draw();
    }
  };

  const renameDialog = $<HTMLDialogElement>("rename-dialog");
  $("rename-cancel").onclick = () => renameDialog.close();
  renameDialog.onclose = () => ($<HTMLInputElement>("rename-password").value = "");
  $("rename-fields").onsubmit = async (event) => {
    event.preventDefault();
    const { vault, path, entry, hide: hiding } = renaming!;
    const name = $<HTMLInputElement>("rename-name").value.trim();
    const button = $<HTMLButtonElement>("rename-go");
    if (!name || button.disabled) return;
    button.disabled = true;
    $("rename-problem").textContent = hiding ? "Hiding…" : "Renaming…";
    try {
      if (hiding) await hide(vault, path, entry!);
      else await rename(vault, path, entry, name);
      renameDialog.close();
      void go(vault, vault.here, true);
    } catch (error) {
      $("rename-problem").textContent = String(error);
    } finally {
      button.disabled = false;
    }
  };

  const names = $<HTMLDialogElement>("names-dialog");
  const password = $<HTMLInputElement>("names-password");
  $("show-names").onclick = () => {
    $("names-problem").textContent = "";
    names.showModal();
  };
  $("names-cancel").onclick = () => names.close();
  names.onclose = () => (password.value = "");
  $("names-fields").onsubmit = async (event) => {
    event.preventDefault();
    const vault = current!;
    const folder = vault.here ? `${vault.id}/${vault.here}` : vault.id;
    const go = $<HTMLButtonElement>("names-go");
    if (!password.value || go.disabled) return;
    go.disabled = true;
    $("names-problem").textContent = "Looking…";
    let number: number | undefined;
    try {
      number = await invoke<number>("keep_password", { password: password.value });
      const found = await namesRead(folder, number);
      const news = found.some(([path]) => !revealed.has(path));
      // With no name to check it on, the password is tried on the plicos.
      const right = news || (!isUnlocked(vault.id) && (await invoke<boolean>("opens_any", { folder, number })));
      // Closing the dialog meanwhile means it is not wanted.
      if (!names.open) return;
      if (!right) {
        $("names-problem").textContent = isUnlocked(vault.id)
          ? "That password shows no more names here."
          : "That password opens none of the newest plicos here.";
      } else {
        for (const [path, name] of found) revealed.set(path, name);
        names.close();
        keepFor(vault.id, number);
        number = undefined;
        draw();
      }
    } catch (error) {
      $("names-problem").textContent = String(error);
    } finally {
      // One that was not kept for the folder.
      if (number !== undefined) void invoke("forget_password", { number });
      go.disabled = false;
    }
  };
  $("lock-folder").onclick = () => lock(current!.id);
  onSession(() => {
    for (const vault of vaults.filter((v) => v.real && !isUnlocked(v.id))) {
      for (const path of revealed.keys()) {
        if (path.startsWith(`${vault.id}/`)) revealed.delete(path);
      }
      for (const attempt of tried) {
        if (attempt.includes(` ${vault.id}/`)) tried.delete(attempt);
      }
    }
  });

  $("search").oninput = draw;
  // Files can be moved or deleted outside Plico, so the folder is read again on
  // coming back to it, or to the window.
  const reread = () => {
    if (current && !$("vault").hidden) void go(current, current.here, true);
  };
  window.addEventListener("focus", reread);
  new MutationObserver(reread).observe($("vault"), { attributeFilter: ["hidden"] });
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
