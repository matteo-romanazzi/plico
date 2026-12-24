// A note as a PDF, made in memory: a note is never written to disk unencrypted.

import type { JSONContent } from "@tiptap/core";
import pdfMake from "pdfmake/build/pdfmake";
import fonts from "pdfmake/build/vfs_fonts";

pdfMake.addVirtualFileSystem(fonts);

/** The printable area of an A4 page with the margins below, in points. */
const WIDTH = 515;
const HEIGHT = 760;

/** What the font cannot draw. It would be left out of the PDF without a word. */
const UNDRAWABLE =
  /\p{Extended_Pictographic}|[^\p{Script=Latin}\p{Script=Greek}\p{Script=Cyrillic}\p{Script=Common}\p{Script=Inherited}]/u;

const load = (src: string) =>
  new Promise<HTMLImageElement>((done, failed) => {
    const image = new Image();
    image.onload = () => done(image);
    image.onerror = () => failed(new Error("A picture in a note cannot be read."));
    image.src = src;
  });

/** pdfmake takes PNG and JPEG only, so other pictures are redrawn as PNG. */
async function picture(src: string) {
  const image = await load(src);
  let data = src;
  if (!/^data:image\/(png|jpeg);/.test(src)) {
    const canvas = document.createElement("canvas");
    canvas.width = image.naturalWidth;
    canvas.height = image.naturalHeight;
    canvas.getContext("2d")!.drawImage(image, 0, 0);
    data = canvas.toDataURL("image/png");
  }
  // A pixel is three quarters of a point. Small pictures are not enlarged.
  const fit = [
    Math.min(WIDTH, image.naturalWidth * 0.75),
    Math.min(HEIGHT, image.naturalHeight * 0.75),
  ];
  return { image: data, fit, margin: [0, 0, 0, 8] };
}

function words(node: JSONContent) {
  if (node.type === "hardBreak") return { text: "\n" };
  const text = node.text ?? "";
  const missing = text.match(UNDRAWABLE)?.[0];
  if (missing) {
    throw new Error(`A note has a character that cannot go into the PDF yet: ${missing}`);
  }
  const run: Record<string, unknown> = { text };
  const lines: string[] = [];
  for (const mark of node.marks ?? []) {
    if (mark.type === "bold") run.bold = true;
    if (mark.type === "italic") run.italics = true;
    if (mark.type === "underline") lines.push("underline");
    if (mark.type === "strike") lines.push("lineThrough");
    // The address is printed too, so that it survives on paper.
    if (mark.type === "link" && mark.attrs?.href !== text) run.text = `${text} (${mark.attrs?.href})`;
  }
  if (lines.length) run.decoration = lines;
  return run;
}

async function block(node: JSONContent): Promise<unknown> {
  const inside = node.content ?? [];
  const blocks = () => Promise.all(inside.map(block));
  switch (node.type) {
    case "paragraph":
    case "codeBlock":
      // An empty line still takes its height.
      return { text: inside.length ? inside.map(words) : " ", margin: [0, 0, 0, 8] };
    case "heading":
      return {
        text: inside.map(words),
        bold: true,
        fontSize: [20, 16, 13][(node.attrs?.level ?? 1) - 1] ?? 12,
        margin: [0, 6, 0, 8],
      };
    case "bulletList":
      return { ul: await blocks() };
    case "orderedList":
      return { ol: await blocks(), start: node.attrs?.start ?? 1 };
    case "blockquote":
      return { stack: await blocks(), margin: [18, 0, 0, 0], color: "#555555" };
    case "horizontalRule":
      return {
        canvas: [{ type: "line", x1: 0, y1: 0, x2: WIDTH, y2: 0, lineWidth: 0.5 }],
        margin: [0, 4, 0, 12],
      };
    case "image":
      return picture(node.attrs!.src);
    case "listItem":
      return { stack: await blocks() };
    default:
      // Better no PDF than one with something missing.
      throw new Error(`A note has something that cannot go into the PDF: ${node.type}`);
  }
}

/** The PDF of a note, in base64. */
export async function notePdf(title: string, note: JSONContent): Promise<string> {
  const content = await Promise.all((note.content ?? []).map(block));
  return pdfMake
    .createPdf({
      info: { title },
      pageSize: "A4",
      pageMargins: [40, 40, 40, 40],
      defaultStyle: { fontSize: 11 },
      content,
    })
    .getBase64();
}
