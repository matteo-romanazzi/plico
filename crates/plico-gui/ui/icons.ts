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

/** The wax over the flap, and the ring pressed into it. */
const seal = (wax: string, ring: string) =>
  `<path fill="${wax}" d="M30.5 20.0Q30.9 21.7 29.8 23.0Q29.4 24.7 27.7 25.3Q26.5 26.7 24.8 26.5Q23.1 27.1 21.7 26.1Q19.9 25.9 19.1 24.3Q17.7 23.3 17.7 21.6Q16.9 20.0 17.7 18.4Q17.7 16.7 19.1 15.7Q19.9 14.1 21.7 13.9Q23.1 12.9 24.8 13.5Q26.5 13.3 27.7 14.7Q29.4 15.3 29.8 17.0Q30.9 18.3 30.5 20.0z"/>` +
  `<circle cx="24" cy="20" r="3" fill="none" stroke="${ring}" stroke-width="1.4"/>`;

/** A plico: a tall envelope, for sheets kept flat, with its flap sealed. */
const body = (paper: string, flap: string, wax = "#e0a526", ring = "#9a6a08") =>
  `<rect x="9" y="2" width="30" height="44" rx="2.500" fill="${paper}" stroke="${flap}" stroke-width="1.500"/>` +
  `<path fill="${flap}" stroke="${flap}" stroke-width="1.500" stroke-linejoin="round" d="M9 3h30L24 20z"/>` +
  seal(wax, ring);
const badge = (colour: string, mark: string) =>
  `<circle cx="35" cy="36" r="11" fill="${colour}" stroke="#fff" stroke-width="2"/>` +
  `<g fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">${mark}</g>`;

const tick = '<path d="M29.5 36.5l4 4 7-8"/>';
const lock = '<path d="M31 36h8v5h-8zM32.5 36v-2.5a2.5 2.5 0 015 0V36" stroke-width="2"/>';
const blue = body("#f6ecd0", "#0f62c4");

/** What the badge on a plico says. A green tick is only for a bundle checked in full. */
export const shields = {
  verified: blue + badge("#107c10", tick),
  locked: blue + badge("#5c5c5c", lock),
  draft:
    '<g fill="none" stroke="#8a8a8a" stroke-width="2.5" stroke-dasharray="5 3" stroke-linejoin="round"><rect x="9" y="2" width="30" height="44" rx="2.500"/><path d="M9 3l15 17 15-17"/></g>' +
    badge("#b86e00", '<path d="M30.500 40.500l1-4 7-7 3 3-7 7z" stroke-width="2"/>'),
  unknown:
    body("#e4e4e4", "#7a7a7a", "#c4c4c4", "#6a6a6a") +
    badge("#5c5c5c", '<path d="M31.5 32.5c0-5 8-5 7 0-.5 2.5-3.500 2.5-3.500 5.500M35 41.500v.1"/>'),
  bad: body("#f7d9d9", "#b3261e") + badge("#7a1712", '<path d="M31 32l8 8M39 32l-8 8"/>'),
};
