// Minimal type declaration for the untyped `seek-bzip` package.
declare module "seek-bzip" {
  /** Decodes a complete bzip2-compressed buffer and returns the raw bytes. */
  export function decode(
    data: Uint8Array | ArrayBuffer,
    expectedLength?: number,
  ): Uint8Array;

  const Bzip2: { decode: typeof decode };
  export default Bzip2;
}
