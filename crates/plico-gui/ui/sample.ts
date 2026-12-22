// Made-up data for trying the bundle browser. Nothing here comes from a real
// bundle: delete this file once the window reads them.

export type SampleFile =
  | { name: string; size: string; kind: "pdf"; data: () => Uint8Array }
  | { name: string; size: string; kind: "picture"; data: () => string }
  | { name: string; size: string; kind: "text"; data: () => string }
  | { name: string; size: string; kind: "other" };

/** A small PDF with one page for each list of lines. */
function pdf(pages: string[][]): Uint8Array {
  const kids = pages.map((_, i) => `${4 + i * 2} 0 R`).join(" ");
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    `<< /Type /Pages /Kids [${kids}] /Count ${pages.length} >>`,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  ];
  pages.forEach((lines, i) => {
    const text = lines
      .map((line, n) => `BT /F1 ${n ? 12 : 20} Tf 60 ${770 - n * 26} Td (${line}) Tj ET`)
      .join("\n");
    objects.push(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents ${5 + i * 2} 0 R /Resources << /Font << /F1 3 0 R >> >> >>`,
      `<< /Length ${text.length} >>\nstream\n${text}\nendstream`,
    );
  });

  let file = "%PDF-1.4\n";
  const offsets = objects.map((object, i) => {
    const offset = file.length;
    file += `${i + 1} 0 obj\n${object}\nendobj\n`;
    return offset;
  });
  const table = file.length;
  file += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  file += offsets.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("");
  file += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${table}\n%%EOF`;
  return new TextEncoder().encode(file);
}

function picture(colour: string, label: string): string {
  const canvas = document.createElement("canvas");
  canvas.width = 900;
  canvas.height = 600;
  const paint = canvas.getContext("2d")!;
  paint.fillStyle = colour;
  paint.fillRect(0, 0, 900, 600);
  paint.fillStyle = "white";
  paint.font = "48px sans-serif";
  paint.fillText(label, 60, 320);
  return canvas.toDataURL();
}

const filler = Array.from({ length: 24 }, (_, i) => `${i + 1}. Sample clause, only here to fill the page.`);

export const files: SampleFile[] = [
  {
    name: "Rental agreement.pdf",
    size: "184 KB",
    kind: "pdf",
    data: () =>
      pdf([
        ["Rental agreement (sample)", ...filler],
        ["Rental agreement, page 2", ...filler],
        ["Signatures", "This is made-up text."],
      ]),
  },
  { name: "Holiday idea.pdf", size: "42 KB", kind: "pdf", data: () => pdf([["Holiday idea (sample)", "Remember the tickets."]]) },
  { name: "Front door.png", size: "1.2 MB", kind: "picture", data: () => picture("#3b6fd4", "Front door (sample)") },
  { name: "Kitchen.png", size: "980 KB", kind: "picture", data: () => picture("#4b8b5a", "Kitchen (sample)") },
  { name: "Meter readings.txt", size: "1 KB", kind: "text", data: () => "Sample text\n\nElectricity  10452\nGas           3318\n" },
  { name: "Inventory.xlsx", size: "22 KB", kind: "other" },
  ...Array.from({ length: 14 }, (_, i): SampleFile => ({
    name: `Photo ${String(i + 1).padStart(2, "0")}.png`,
    size: "1.0 MB",
    kind: "picture",
    data: () => picture(`hsl(${i * 25} 45% 40%)`, `Photo ${i + 1} (sample)`),
  })),
];

export type Verdict = {
  good: boolean;
  headline: string;
  details: [string, string][];
};

export const verdicts: Record<"good" | "bad", Verdict> = {
  good: {
    good: true,
    headline: "Timestamp verified: these files existed on 3 November 2026 at 14:07 UTC",
    details: [
      ["Time", "2026-11-03 14:07:52 UTC (the authority's claim)"],
      ["Authority", "Example Timestamp Authority"],
      ["Signature", "Verified, chain trusted at that time"],
      ["Revocation", "Good; the answer is from after the stamp"],
      ["SHA-256", "4f1c9a0e7b2d5c8833a6e1f09b7d2c4a5e8f1036c9bd7a2e40f5816d3c2b9a71"],
    ],
  },
  bad: {
    good: false,
    headline: "Do not rely on this timestamp: the authority is not trusted",
    details: [
      ["Time", "2026-11-03 14:07:52 UTC (unproven)"],
      ["Signature", "NOT verified: the certificate chain does not reach a trusted root"],
      ["SHA-256", "4f1c9a0e7b2d5c8833a6e1f09b7d2c4a5e8f1036c9bd7a2e40f5816d3c2b9a71"],
    ],
  },
};
