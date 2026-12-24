// Fluent UI System Icons (MIT, Microsoft), and Plico's own shields.

import arrowLeft from "@fluentui/svg-icons/icons/arrow_left_20_regular.svg?raw";
import folderAdd from "@fluentui/svg-icons/icons/folder_add_20_regular.svg?raw";
import lockOpen from "@fluentui/svg-icons/icons/lock_open_20_regular.svg?raw";
import share from "@fluentui/svg-icons/icons/share_20_regular.svg?raw";
import verify from "@fluentui/svg-icons/icons/shield_checkmark_20_regular.svg?raw";
import documentAdd from "@fluentui/svg-icons/icons/document_add_20_regular.svg?raw";
import noteEdit from "@fluentui/svg-icons/icons/note_edit_20_regular.svg?raw";
import folderOpen from "@fluentui/svg-icons/icons/folder_open_20_regular.svg?raw";
import textBold from "@fluentui/svg-icons/icons/text_bold_20_regular.svg?raw";
import textItalic from "@fluentui/svg-icons/icons/text_italic_20_regular.svg?raw";
import textHeader2 from "@fluentui/svg-icons/icons/text_header_2_20_regular.svg?raw";
import textBulletListLtr from "@fluentui/svg-icons/icons/text_bullet_list_ltr_20_regular.svg?raw";
import textNumberListLtr from "@fluentui/svg-icons/icons/text_number_list_ltr_20_regular.svg?raw";
import textQuote from "@fluentui/svg-icons/icons/text_quote_20_regular.svg?raw";
import imageAdd from "@fluentui/svg-icons/icons/image_add_20_regular.svg?raw";
import arrowUndo from "@fluentui/svg-icons/icons/arrow_undo_20_regular.svg?raw";
import arrowRedo from "@fluentui/svg-icons/icons/arrow_redo_20_regular.svg?raw";
import add from "@fluentui/svg-icons/icons/add_20_regular.svg?raw";
import open from "@fluentui/svg-icons/icons/open_20_regular.svg?raw";
import sparkle from "@fluentui/svg-icons/icons/sparkle_20_regular.svg?raw";
import arrowDownload from "@fluentui/svg-icons/icons/arrow_download_20_regular.svg?raw";
import arrowSync from "@fluentui/svg-icons/icons/arrow_sync_20_regular.svg?raw";
import documentPdf from "@fluentui/svg-icons/icons/document_pdf_20_regular.svg?raw";
import image from "@fluentui/svg-icons/icons/image_20_regular.svg?raw";
import documentText from "@fluentui/svg-icons/icons/document_text_20_regular.svg?raw";
import page from "@fluentui/svg-icons/icons/document_20_regular.svg?raw";
import lockClosed from "@fluentui/svg-icons/icons/lock_closed_20_regular.svg?raw";
import rename from "@fluentui/svg-icons/icons/rename_20_regular.svg?raw";
import remove from "@fluentui/svg-icons/icons/delete_20_regular.svg?raw";
import eyeOff from "@fluentui/svg-icons/icons/eye_off_20_regular.svg?raw";
import copy from "@fluentui/svg-icons/icons/copy_20_regular.svg?raw";
import settings from "@fluentui/svg-icons/icons/settings_20_regular.svg?raw";
import dismiss from "@fluentui/svg-icons/icons/dismiss_20_regular.svg?raw";
import tick from "@fluentui/svg-icons/icons/checkmark_20_filled.svg?raw";
import lock from "@fluentui/svg-icons/icons/lock_closed_20_filled.svg?raw";
import pen from "@fluentui/svg-icons/icons/edit_20_filled.svg?raw";
import query from "@fluentui/svg-icons/icons/question_20_filled.svg?raw";
import cross from "@fluentui/svg-icons/icons/dismiss_20_filled.svg?raw";

const icons = {
  verify,
  share,
  lockOpen,
  folderAdd,
  arrowLeft,
  documentAdd,
  noteEdit,
  folderOpen,
  textBold,
  textItalic,
  textHeader2,
  textBulletListLtr,
  textNumberListLtr,
  textQuote,
  imageAdd,
  arrowUndo,
  arrowRedo,
  add,
  open,
  sparkle,
  arrowDownload,
  arrowSync,
  documentPdf,
  image,
  documentText,
  page,
  lockClosed,
  rename,
  remove,
  eyeOff,
  dismiss,
  copy,
  settings,
};
export type IconName = keyof typeof icons;

/** An icon to put beside a label. */
export function icon(name: IconName): HTMLElement {
  const span = document.createElement("span");
  span.className = "icon";
  span.setAttribute("aria-hidden", "true");
  // Only the files bundled above ever go in here.
  span.innerHTML = icons[name];
  return span;
}

/** Puts an icon into every element that names one with `data-icon`. */
export function decorate() {
  for (const element of document.querySelectorAll<HTMLElement>("[data-icon]")) {
    element.prepend(icon(element.dataset.icon as IconName));
  }
}

/** The initial in its square: a serifed P, smaller here than in the app icon so
 * that the badge does not cover it. */
const initial = (accent: string) =>
  `<g transform="translate(11 32.5) scale(.72) translate(-11 -32.5)">` +
  `<rect x="11" y="24" width="17" height="17" rx="2.5" fill="${accent}" stroke="${accent}" stroke-width="2"/>` +
  `<path transform="translate(19.5 32.5) scale(1.25) translate(-21.2 -32.75)" fill="#fbfaf6" fill-rule="evenodd" d="M15.5 26.5H22Q27 26.5 27 30.3Q27 34.2 22 34.2H20.8V37.5H22.5V39H16V37.5H17.6V28H15.5ZM20.8 28V32.7H21.5Q23.7 32.7 23.7 30.3Q23.7 28 21.5 28Z"/></g>`;

/** A plico: a plain cover with a thread down it and its initial. */
const body = (paper: string, accent: string) =>
  `<rect x="8" y="2" width="32" height="44" rx="4" fill="${paper}" stroke="#8d8a83" stroke-width="2"/>` +
  `<path d="M15.5 2.5v43" stroke="${accent}" stroke-width="2"/>` +
  initial(accent);
/** A Fluent glyph in white on a coloured disc. */
const badge = (colour: string, glyph: string) =>
  `<circle cx="35" cy="36" r="11" fill="${colour}" stroke="#fff" stroke-width="2"/>` +
  `<svg x="27.5" y="28.5" width="15" height="15" viewBox="0 0 20 20" fill="#fff" stroke="#fff" stroke-width=".8" stroke-linejoin="round">${glyph}</svg>`;

const cover = body("#fbfaf6", "#d5331f");

/** What the badge on a plico says. A green tick is only for a bundle checked in full. */
export const shields = {
  verified: cover + badge("#107c10", tick),
  locked: cover + badge("#5c5c5c", lock),
  draft:
    '<g fill="none" stroke="#8a8a8a" stroke-width="2" stroke-linecap="round" stroke-dasharray="4 4"><rect x="8" y="2" width="32" height="44" rx="4"/><path d="M15.5 3v42"/></g>' +
    badge("#b86e00", pen),
  unknown: body("#e4e4e4", "#7a7a7a") + badge("#5c5c5c", query),
  bad: body("#f7d9d9", "#b3261e") + badge("#7a1712", cross),
};
