declare module "pdfmake/build/pdfmake" {
  const pdfMake: {
    addVirtualFileSystem(files: unknown): void;
    createPdf(definition: unknown): { getBase64(): Promise<string> };
  };
  export default pdfMake;
}
declare module "pdfmake/build/vfs_fonts" {
  const files: unknown;
  export default files;
}
