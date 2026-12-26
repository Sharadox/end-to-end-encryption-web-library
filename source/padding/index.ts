const MINIMUM = 256;
const PREFIX = 4;

/**
 * Pads bytes before encryption so their size leaks only its bucket: a 4-byte length, the bytes, then zeros up to
 * 256 bytes or the next power of two.
 *
 * @example
 * pad(textBytes(json)); // 256, 512, 1024… bytes
 */
export function pad(bytes: Uint8Array): Uint8Array {
  let size = MINIMUM;
  while (size < bytes.length + PREFIX) size *= 2;
  const padded = new Uint8Array(size);
  new DataView(padded.buffer).setUint32(0, bytes.length);
  padded.set(bytes, PREFIX);
  return padded;
}

/**
 * The bytes `pad` padded; throws for a length that doesn't fit or padding that isn't zeros.
 *
 * @example
 * unpad(pad(bytes)); // bytes
 */
export function unpad(padded: Uint8Array): Uint8Array {
  if (padded.length < PREFIX) throw new Error("bad padding");
  const length = new DataView(padded.buffer, padded.byteOffset, padded.byteLength).getUint32(0);
  if (PREFIX + length > padded.length || padded.subarray(PREFIX + length).some((byte) => byte !== 0)) {
    throw new Error("bad padding");
  }
  return padded.slice(PREFIX, PREFIX + length);
}
