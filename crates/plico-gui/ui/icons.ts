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

const body = (left: string, right: string) =>
  `<path fill="${left}" d="M24 3C18 8 12 10 5 10v13c0 11 8 19 19 23z"/>` +
  `<path fill="${right}" d="M24 3c6 5 12 7 19 7v13c0 11-8 19-19 23z"/>`;
const badge = (colour: string, mark: string) =>
  `<circle cx="35" cy="36" r="11" fill="${colour}" stroke="#fff" stroke-width="2"/>` +
  `<g fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">${mark}</g>`;

const tick = '<path d="M29.5 36.5l4 4 7-8"/>';
const lock = '<path d="M31 36h8v5h-8zM32.5 36v-2.5a2.5 2.5 0 015 0V36" stroke-width="2"/>';
const blue = body("#2b88d8", "#0f62c4");

/** What the shield says. A green tick is only for a bundle checked in full. */
export const shields = {
  verified: blue + badge("#107c10", tick),
  locked: blue + badge("#5c5c5c", lock),
  draft:
    '<path fill="none" stroke="#8a8a8a" stroke-width="2.5" stroke-dasharray="5 3" d="M24 3C18 8 12 10 5 10v13c0 11 8 19 19 23 11-4 19-12 19-23V10c-7 0-13-2-19-7z"/>' +
    badge("#b86e00", '<path d="M30.500 40.500l1-4 7-7 3 3-7 7z" stroke-width="2"/>'),
  unknown:
    body("#9a9a9a", "#7a7a7a") +
    badge("#5c5c5c", '<path d="M31.5 32.5c0-5 8-5 7 0-.5 2.5-3.500 2.5-3.500 5.500M35 41.500v.1"/>'),
  bad: body("#d83b3b", "#b3261e") + badge("#7a1712", '<path d="M31 32l8 8M39 32l-8 8"/>'),
};
