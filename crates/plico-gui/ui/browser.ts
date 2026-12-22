// The bundle browser. Proofs are really checked and shown. For bundles it is a
// mock-up: it shows the sample data whatever is opened.

import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import * as pdfjs from "pdfjs-dist";
import worker from "pdfjs-dist/build/pdf.worker.min.mjs?url";
import { icon, shields, type IconName } from "./icons";
import { isUnlocked, onSession, unlock } from "./session";
import { files, verdicts, type SampleFile } from "./sample";

pdfjs.GlobalWorkerOptions.workerSrc = worker;

const $ = <T extends HTMLElement = HTMLElement>(id: string) =>
  document.getElementById(id) as T;

let verdict: keyof typeof verdicts = "good";
let unlocked = false;
/** The sample that was locked with a password of its own. */
const OTHER = "Thesis chapter 2.plico";
let other = false;
/** The vault the bundle was opened from, if it was opened from one. */
let from: string | undefined;
/** Where the bundle is, if it is a real one. */
let file: string | undefined;
/** Root certificates chosen to be trusted instead of the usual ones. */
let roots: string | null = null;
export function setTrustedRoots(path: string | null) {
  roots = path;
  // The verdict depends on them.
  if (proof && !$("open").hidden) void showProof(proof);
}
/** The proof on screen, if it is one that is. */
let proof: string | undefined;
/** Counts what has been opened, so that a slow check is not shown late. */
let opening = 0;
/** Counts what has been selected, so that a slow page is not drawn late. */
let selection = 0;

function element(tag: string, text: string, className = "") {
  const made = document.createElement(tag);
  made.textContent = text;
  made.className = className;
  return made;
}

/** The postmark, which needs no password. */
function showVerdict() {
  const { good, headline, details } = verdicts[verdict];
  const state = !good ? "bad" : unlocked ? "verified" : "locked";
  // Before the files are matched, say no more than the postmark shows.
  $("headline").textContent =
    state === "locked" ? "Genuine timestamp. Enter the password to check the files." : headline;
  $("shield").innerHTML = shields[state];
  $("verdict").dataset.state = state;
  $("details").replaceChildren(
    ...details.flatMap(([term, value]) => [element("dt", term), element("dd", value)]),
  );
  $("match").textContent = unlocked
    ? "The files match the timestamp."
    : "Not yet checked: that the files inside are the ones stamped. That needs the password.";
}

async function preview(file: SampleFile) {
  const current = ++selection;
  const pane = $("preview");
  pane.replaceChildren();
  pane.scrollTop = 0;
  await render(file, current);
}

async function render(file: SampleFile, current: number) {
  const pane = $("preview");
  switch (file.kind) {
    case "picture": {
      const image = document.createElement("img");
      image.src = file.data();
      image.alt = file.name;
      pane.append(image);
      break;
    }
    case "text":
      pane.append(element("pre", file.data()));
      break;
    case "pdf": {
      // Drawn by the page itself, from memory: no temporary file, no viewer
      // with its own "save" button.
      const task = pdfjs.getDocument({ data: file.data() });
      const document_ = await task.promise;
      for (let n = 1; n <= document_.numPages && current === selection; n++) {
        const page = await document_.getPage(n);
        const viewport = page.getViewport({ scale: 1.5 });
        const canvas = document.createElement("canvas");
        canvas.width = viewport.width;
        canvas.height = viewport.height;
        await page.render({ canvas, viewport }).promise;
        if (current === selection) pane.append(canvas);
      }
      await task.destroy();
      break;
    }
    default:
      pane.append(element("p", "No preview for this kind of file. Extract it to open it.", "empty"));
  }
}

const kinds: Record<SampleFile["kind"], IconName> = {
  pdf: "documentPdf",
  picture: "image",
  text: "documentText",
  other: "page",
};

function select(item: HTMLElement, file: SampleFile) {
  for (const other of $("entries").children) other.removeAttribute("aria-selected");
  item.setAttribute("aria-selected", "true");
  item.scrollIntoView({ block: "nearest" });
  void preview(file);
}

function listEntries() {
  $("entries").replaceChildren(
    ...files.map((file) => {
      const item = element("li", "");
      item.tabIndex = 0;
      item.setAttribute("role", "option");
      item.append(icon(kinds[file.kind]), element("span", file.name, "name"), element("small", file.size));
      item.onclick = () => select(item, file);
      item.onfocus = () => select(item, file);
      return item;
    }),
  );
}

function setUnlocked(value: boolean) {
  unlocked = value;
  selection++;
  $("locked").hidden = value;
  $("contents").hidden = !value;
  $("extract").hidden = !value;
  $<HTMLInputElement>("open-password").value = "";
  showVerdict();
  if (value) {
    listEntries();
    const first = $("entries").firstElementChild as HTMLElement;
    select(first, files[0]);
  }
}

/** Shows a bundle. A real one is not read by this mock-up, and says so. */
export function showBundle(name: string, real: boolean, good = true, vault?: string, path?: string) {
  opening++;
  proof = undefined;
  $("open-bar").hidden = false;
  $("verify-another").hidden = true;
  $("sample-warning").hidden = false;
  $("other-verdict").hidden = false;
  $("match").hidden = false;
  from = vault;
  file = path;
  $("bundle-name").textContent = name;
  $("bundle").hidden = false;
  $("no-bundle").hidden = true;
  $("result").textContent = "";
  $("upgrade").hidden = real;
  $("share").hidden = false;
  $("timestamp").hidden = real;
  $("sample-warning").textContent = real
    ? "Mock-up: your file has not been opened or checked. Only Share proof reads it."
    : "Mock-up: everything below is made up.";
  verdict = good ? "good" : "bad";
  other = name === OTHER;
  $("unlock-hint").textContent = other
    ? "This one has a different password from your vault. Any password works here."
    : "Any password works here.";
  setUnlocked(!real && !other && from !== undefined && isUnlocked(from));
  if (real) {
    $("locked").hidden = true;
    $("shield").innerHTML = shields.unknown;
    $("verdict").dataset.state = "unknown";
    $("headline").textContent = "Not checked";
    $("match").textContent = "Try the example vault to see what a checked bundle looks like.";
  }
}

function readableSize(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

const pictures: Record<string, string> = {
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
};

function kindOf(name: string): SampleFile["kind"] {
  const extension = name.split(".").pop()!.toLowerCase();
  if (extension === "pdf") return "pdf";
  if (extension in pictures) return "picture";
  return ["txt", "md", "csv", "log", "json"].includes(extension) ? "text" : "other";
}

/** Shows one file of a proof. Its bytes stay in memory. */
async function previewProofFile(path: string, index: number, name: string) {
  const current = ++selection;
  const pane = $("preview");
  pane.replaceChildren();
  pane.scrollTop = 0;
  const kind = kindOf(name);
  if (kind === "other") return render({ name, size: "", kind }, current);
  try {
    const bytes = await invoke<ArrayBuffer>("proof_file", { proof: path, roots, index });
    if (current !== selection) return;
    if (kind === "pdf") {
      await render({ name, size: "", kind, data: () => new Uint8Array(bytes) }, current);
    } else if (kind === "text") {
      const text = new TextDecoder().decode(bytes);
      await render({ name, size: "", kind, data: () => text }, current);
    } else {
      const type = pictures[name.split(".").pop()!.toLowerCase()];
      const url = URL.createObjectURL(new Blob([bytes], { type }));
      const image = document.createElement("img");
      image.onload = () => URL.revokeObjectURL(url);
      image.src = url;
      image.alt = name;
      pane.append(image);
    }
  } catch (error) {
    if (current === selection) pane.replaceChildren(element("p", String(error), "empty"));
  }
}

type Proof = {
  time: string;
  problem: string | null;
  files: { name: string; size: number }[];
  report: string;
};

/** Opens a proof someone shared, and checks it. No password is involved. */
export async function showProof(path: string) {
  const current = ++opening;
  $("open-bar").hidden = false;
  $("verify-another").hidden = false;
  selection++;
  proof = path;
  file = undefined;
  from = undefined;
  unlocked = false;
  $("bundle-name").textContent = path.split(/[\\/]/).pop()!;
  $("bundle").hidden = false;
  for (const id of ["no-bundle", "sample-warning", "locked", "contents", "other-verdict", "match"]) {
    $(id).hidden = true;
  }
  for (const id of ["upgrade", "share", "extract"]) $(id).hidden = true;
  $("result").textContent = "";
  $("timestamp").hidden = false;
  // Which roots to trust is chosen next to the verdict it changes.
  $("timestamp").append($("advanced"));
  const verdictIs = (state: keyof typeof shields, headline: string) => {
    $("shield").innerHTML = shields[state];
    $("verdict").dataset.state = state;
    $("headline").textContent = headline;
  };
  verdictIs("unknown", "Checking…");
  $("details").replaceChildren();
  $("entries").replaceChildren();
  $("preview").replaceChildren();

  let checked: Proof;
  try {
    checked = await invoke<Proof>("check_proof", { proof: path, roots });
  } catch (error) {
    if (current === opening) verdictIs("bad", `Do not rely on this: ${error}`);
    return;
  }
  if (current !== opening) return;
  const chosen = roots ? " Checked against the roots you chose." : "";
  verdictIs(
    checked.problem ? "bad" : "verified",
    checked.problem
      ? `Do not rely on this timestamp: ${checked.problem}`
      : `Verified: these files existed, exactly like this, by ${checked.time}.`,
  );
  $("match").hidden = false;
  $("match").textContent = `The timestamp does not show who made the files.${chosen}`;
  $("details").replaceChildren(element("pre", checked.report));
  $("contents").hidden = false;
  $("extract").hidden = false;
  $("entries").replaceChildren(
    ...checked.files.map(({ name, size }, index) => {
      const item = element("li", "");
      item.tabIndex = 0;
      item.setAttribute("role", "option");
      item.append(
        icon(kinds[kindOf(name)]),
        element("span", name, "name"),
        element("small", readableSize(size)),
      );
      const choose = () => {
        if (item.getAttribute("aria-selected") === "true") return;
        for (const other of $("entries").children) other.removeAttribute("aria-selected");
        item.setAttribute("aria-selected", "true");
        item.scrollIntoView({ block: "nearest" });
        void previewProofFile(path, index, name);
      };
      item.onclick = choose;
      item.onfocus = choose;
      return item;
    }),
  );
  ($("entries").firstElementChild as HTMLElement | null)?.click();
}

$("drop-shield").innerHTML = shields.verified;

/** Empties the screen, ready for a proof to check. */
export function showVerify() {
  opening++;
  selection++;
  proof = file = from = undefined;
  unlocked = false;
  $("bundle").hidden = true;
  $("no-bundle").hidden = false;
  $("open-bar").hidden = true;
  $("entries").replaceChildren();
  $("preview").replaceChildren();
}
$("unlock").onsubmit = (event) => {
  event.preventDefault();
  if (!$<HTMLInputElement>("open-password").value) return;
  // A bundle's own password does not become the vault's.
  if (!other && from !== undefined) unlock(from);
  setUnlocked(true);
};
onSession(() => {
  if (from !== undefined && !isUnlocked(from) && unlocked && !other) setUnlocked(false);
});
$("other-verdict").onclick = () => {
  verdict = verdict === "good" ? "bad" : "good";
  showVerdict();
};
const shareDialog = $<HTMLDialogElement>("share-dialog");
let sharing = false;
const status = (text: string) => ($("share-status").textContent = text);
$("share").onclick = () => {
  if (!file) {
    $("result").textContent = "Mock-up: a made-up bundle has nothing to share.";
    return;
  }
  status("");
  // The choice of roots applies here too, so it moves into the dialog.
  $("share-status").before($("advanced"));
  shareDialog.showModal();
};
$("share-cancel").onclick = () => shareDialog.close();
// Not while the proof is being written.
shareDialog.oncancel = (event) => {
  if (sharing) event.preventDefault();
};
shareDialog.onclose = () => {
  $<HTMLInputElement>("share-password").value = "";
  $("unlock").append($("advanced"));
};
$("share-fields").onsubmit = async (event) => {
  event.preventDefault();
  const password = $<HTMLInputElement>("share-password").value;
  const bundle = file;
  if (!bundle || !password) return status("Type the plico's password.");
  const output = await save({
    defaultPath: bundle.replace(/\.plico$/i, "") + " - proof.zip",
    filters: [{ name: "Zip", extensions: ["zip"] }],
  });
  if (!output) return;
  const buttons = [$<HTMLButtonElement>("share-save"), $<HTMLButtonElement>("share-cancel")];
  sharing = true;
  buttons.forEach((button) => (button.disabled = true));
  status("Checking and writing the proof…");
  try {
    const time = await invoke<string>("share_proof", { bundle, password, roots, output });
    shareDialog.close();
    $("result").textContent = `Proof saved. It shows the files existed by ${time}.`;
  } catch (error) {
    status(String(error));
  } finally {
    sharing = false;
    buttons.forEach((button) => (button.disabled = false));
  }
};
$("extract").onclick = async () => {
  const path = proof;
  if (!path) {
    $("result").textContent = "Mock-up: nothing was extracted.";
    return;
  }
  const folder = await open({ directory: true });
  if (!folder) return;
  try {
    const count = await invoke<number>("save_proof_files", { proof: path, roots, folder });
    $("result").textContent = count === 1 ? "1 file saved." : `${count} files saved.`;
  } catch (error) {
    $("result").textContent = String(error);
  }
};
$("upgrade").onclick = () => ($("result").textContent = "Mock-up: nothing was fetched or changed.");
// Up and down move through the files.
$("entries").onkeydown = (event) => {
  if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
  event.preventDefault();
  const from = document.activeElement as HTMLElement;
  const next = event.key === "ArrowDown" ? from.nextElementSibling : from.previousElementSibling;
  (next as HTMLElement | null)?.focus();
};
