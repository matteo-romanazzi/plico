// An unstamped plico being filled. It lives in memory only: nothing is saved or
// encrypted until it is stamped.

import { invoke } from "@tauri-apps/api/core";
import { Editor } from "@tiptap/core";
import Image from "@tiptap/extension-image";
import { Placeholder } from "@tiptap/extensions";
import StarterKit from "@tiptap/starter-kit";
import { icon } from "./icons";
import { confirmDelete, showMenu } from "./menu";

export const PICTURES = ["png", "jpg", "jpeg", "gif", "webp"];

type Note = { kind: "note"; name: string; editor: Editor; element: HTMLElement };
type File = { kind: "file"; name: string; path: string };
export type Draft = {
  name: string;
  items: (Note | File)[];
  selected: number;
  stamped: boolean;
  /** Whether to save it under a name only its password can read. */
  hidden?: boolean;
  /** Stands for the password, which is held outside the page. */
  password?: number;
};

const $ = <T extends HTMLElement = HTMLElement>(id: string) =>
  document.getElementById(id) as T;

export const nameOf = (path: string) => path.split(/[\\/]/).pop() || path;
export const extensionOf = (path: string) =>
  nameOf(path).split(".").pop()?.toLowerCase() ?? "";

/** The plico on screen. */
let draft: Draft | undefined;
let report: (text: string) => void;

export const newDraft = (name: string): Draft => ({
  name,
  items: [],
  selected: 0,
  stamped: false,
});

const current = () => draft?.items[draft.selected];
const currentNote = () => {
  const item = current();
  return item?.kind === "note" && !draft!.stamped ? item : undefined;
};

/** Whether a note called `name` would collide with something else in `to`. */
function clashes(to: Draft, name: string, self?: Note) {
  const wanted = name.toLowerCase();
  return to.items.some(
    (item) =>
      item !== self &&
      (item.name.toLowerCase() === wanted || item.name.toLowerCase() === `${wanted}.pdf`),
  );
}

export function addNote(to: Draft, text = "") {
  const element = document.createElement("div");
  element.className = "note";
  let number = 1;
  while (clashes(to, `note ${number}`)) number++;
  const editor: Editor = new Editor({
    element,
    content: text,
    extensions: [
      StarterKit.configure({ link: { openOnClick: false } }),
      // Only pictures held in the note itself: nothing is loaded from the web.
      Image.extend({
        parseHTML: () => [{ tag: 'img[src^="data:image/"]' }],
      }).configure({ allowBase64: true }),
      Placeholder.configure({ placeholder: "Write your note here…" }),
    ],
    editorProps: {
      // A pasted screenshot becomes a picture in the note.
      handlePaste: (_view, event) => {
        const pictures = [...(event.clipboardData?.files ?? [])].filter((file) =>
          file.type.startsWith("image/"),
        );
        for (const picture of pictures) {
          const reader = new FileReader();
          reader.onload = () => addPicture(editor, reader.result as string);
          reader.readAsDataURL(picture);
        }
        return pictures.length > 0;
      },
    },
  });
  editor.on("transaction", showStyles);
  to.items.push({ kind: "note", name: `Note ${number}`, editor, element });
  to.selected = to.items.length - 1;
}

export function addFiles(to: Draft, paths: string[]) {
  for (const path of paths) {
    const name = nameOf(path).toLowerCase();
    const note = to.items.find(
      (item) => item.kind === "note" && `${item.name.toLowerCase()}.pdf` === name,
    );
    if (note) {
      report(`Not added: the note “${note.name}” will be saved as ${nameOf(path)}.`);
    } else if (!to.items.some((item) => item.kind === "file" && item.path === path)) {
      to.items.push({ kind: "file", name: nameOf(path), path });
      to.selected = to.items.length - 1;
    }
  }
}

function addPicture(editor: Editor, src: string) {
  editor.chain().focus().setImage({ src }).createParagraphNear().run();
}

async function addPictureFiles(editor: Editor, paths: string[]) {
  for (const path of paths) {
    try {
      addPicture(editor, await invoke<string>("read_image", { path }));
    } catch (error) {
      report(String(error));
    }
  }
}

/** Files dropped on the plico: pictures go into the open note, if there is one. */
export async function drop(paths: string[]) {
  if (!draft || draft.stamped) return;
  const note = currentNote();
  if (note && paths.every((path) => PICTURES.includes(extensionOf(path)))) {
    await addPictureFiles(note.editor, paths);
  } else {
    addFiles(draft, paths);
    showDraft(draft);
  }
}

async function showItem() {
  const area = $("note-area");
  const item = current();
  const note = currentNote();
  $("toolbar").hidden = !note;
  const title = $<HTMLInputElement>("note-name");
  title.hidden = item?.kind !== "note";
  title.value = item?.kind === "note" ? shownName(item) : "";
  title.readOnly = !!draft!.stamped;
  area.classList.toggle("sealed", !!draft!.stamped && item?.kind === "note");
  if (!item) {
    const empty = document.createElement("div");
    empty.className = "empty";
    const text = document.createElement("p");
    text.textContent = "Write a note, or drag files here.";
    const buttons = document.createElement("p");
    buttons.className = "row";
    for (const [label, id] of [["New note", "add-note"], ["Add files…", "add-files"]]) {
      const button = document.createElement("button");
      button.textContent = label;
      button.onclick = () => $(id).click();
      buttons.append(button);
    }
    empty.append(text, buttons);
    area.replaceChildren(empty);
  } else if (item.kind === "note") {
    item.editor.setEditable(!draft!.stamped);
    area.replaceChildren(item.element);
    showStyles();
  } else {
    const message = document.createElement("p");
    message.className = "empty";
    message.textContent = "No preview for this kind of file.";
    area.replaceChildren(message);
    if (PICTURES.includes(extensionOf(item.path))) {
      try {
        const picture = document.createElement("img");
        picture.src = await invoke<string>("read_image", { path: item.path });
        picture.alt = item.name;
        if (current() === item) area.replaceChildren(picture);
      } catch (error) {
        report(String(error));
      }
    }
  }
}

function rename(note: Note, value: string) {
  // A note is stored as a file, so its name follows the same rules.
  const name = value.trim().replace(/[\\/:]/g, "-");
  if (clashes(draft!, name, note)) report("Something in this plico already has that name.");
  else if (name) {
    note.name = name;
    report("");
  }
  showDraft(draft!);
}

/** Turns a note's name in the list into a text field. */
function renameInList(row: HTMLElement, note: Note) {
  const field = document.createElement("input");
  field.type = "text";
  field.value = note.name;
  field.setAttribute("aria-label", "Name of this note");
  let done = false;
  const finish = (keep: boolean) => {
    if (done) return;
    done = true;
    rename(note, keep ? field.value : note.name);
  };
  field.onblur = () => finish(true);
  field.onclick = (event) => event.stopPropagation();
  field.onkeydown = (event) => {
    event.stopPropagation();
    if (event.key === "Enter") finish(true);
    if (event.key === "Escape") finish(false);
  };
  row.querySelector(".name")!.replaceWith(field);
  field.focus();
  field.select();
}

/** A sealed note is the PDF made from it. */
const shownName = (item: Note | File) =>
  item.kind === "note" && draft!.stamped ? `${item.name}.pdf` : item.name;

export function showDraft(next: Draft) {
  draft = next;
  $<HTMLInputElement>("draft-name").value = next.name.replace(/\.plico$/, "");
  $("draft-warning").textContent = next.stamped
    ? "Mock-up: a pretend stamp. Nothing was sent or saved, and no PDF was really made."
    : "Not saved until you stamp it. Closing Plico before that loses it.";
  $("add-note").hidden = next.stamped;
  $("add-files").hidden = next.stamped;
  $("items").replaceChildren(
    ...next.items.map((item, index) => {
      const row = document.createElement("li");
      row.tabIndex = 0;
      row.setAttribute("role", "option");
      if (index === next.selected) row.setAttribute("aria-selected", "true");
      const name = document.createElement("span");
      name.className = "name";
      name.textContent = shownName(item);
      const kind = item.kind === "file" ? "page" : next.stamped ? "documentPdf" : "noteEdit";
      row.append(icon(kind), name);
      const renamable = item.kind === "note" && !next.stamped;
      // A click selects; another click on the selected note renames it.
      row.onclick = () => {
        if (next.selected !== index) {
          next.selected = index;
          showDraft(next);
        } else if (renamable) {
          renameInList(row, item);
        }
      };
      row.onkeydown = (event) => {
        if (event.key === "F2" && renamable) renameInList(row, item);
      };
      if (!next.stamped) {
        const ask = () =>
          confirmDelete(
            item.name,
            item.kind === "note"
              ? "The note is gone for good."
              : "It leaves this plico. The file on your disk stays.",
            () => {
              next.items.splice(index, 1);
              next.selected = Math.max(0, Math.min(next.selected, next.items.length - 1));
              showDraft(next);
            },
          );
        const remove = document.createElement("button");
        remove.textContent = "✖";
        remove.title = "Delete";
        remove.onclick = (event) => {
          event.stopPropagation();
          ask();
        };
        row.append(remove);
        row.oncontextmenu = (event) => {
          const actions: [string, () => void][] = [["Delete", ask]];
          if (item.kind === "note") actions.unshift(["Rename", () => renameInList(row, item)]);
          showMenu(event, actions);
        };
      }
      return row;
    }),
  );
  void showItem();
}

/** Which styles apply where the cursor is, shown on the toolbar. */
const styles: Record<string, string> = {
  bold: "bold",
  italic: "italic",
  heading: "heading",
  bullets: "bulletList",
  numbers: "orderedList",
  quote: "blockquote",
};
function showStyles() {
  const note = currentNote();
  if (!note) return;
  for (const [action, style] of Object.entries(styles)) {
    document
      .querySelector(`#toolbar [data-do="${action}"]`)!
      .classList.toggle("active", note.editor.isActive(style));
  }
}

export function setUpDraft(notice: (text: string) => void) {
  report = notice;
  const commands: Record<string, (editor: Editor) => unknown> = {
    bold: (e) => e.chain().focus().toggleBold().run(),
    italic: (e) => e.chain().focus().toggleItalic().run(),
    heading: (e) => e.chain().focus().toggleHeading({ level: 2 }).run(),
    bullets: (e) => e.chain().focus().toggleBulletList().run(),
    numbers: (e) => e.chain().focus().toggleOrderedList().run(),
    quote: (e) => e.chain().focus().toggleBlockquote().run(),
    undo: (e) => e.chain().focus().undo().run(),
    redo: (e) => e.chain().focus().redo().run(),
    image: async (e) => {
      await addPictureFiles(e, await invoke<string[]>("pick_files", { pictures: true }));
    },
  };
  for (const button of document.querySelectorAll<HTMLButtonElement>("#toolbar button")) {
    button.onclick = () => {
      const note = currentNote();
      if (note) commands[button.dataset.do!](note.editor);
    };
  }
  // The plico's name is not covered by the stamp, unlike the names inside it,
  // so it can change at any time.
  const title = $<HTMLInputElement>("draft-name");
  title.onchange = () => {
    const name = title.value.trim().replace(/[\\/:]/g, "-");
    if (name) draft!.name = `${name}.plico`;
    title.value = draft!.name.replace(/\.plico$/, "");
  };
  title.onkeydown = (event) => {
    if (event.key === "Enter") title.blur();
  };
  const noteName = $<HTMLInputElement>("note-name");
  noteName.onchange = () => {
    const note = currentNote();
    if (note) rename(note, noteName.value);
  };
  noteName.onkeydown = (event) => {
    if (event.key === "Enter") note()?.editor.commands.focus();
  };
  const note = currentNote;
  $("add-note").onclick = () => {
    addNote(draft!);
    showDraft(draft!);
    currentNote()?.editor.commands.focus();
  };
  $("add-files").onclick = async () => {
    const chosen = await invoke<string[]>("pick_files", { pictures: false });
    if (chosen.length) {
      addFiles(draft!, chosen);
      showDraft(draft!);
    }
  };
}
