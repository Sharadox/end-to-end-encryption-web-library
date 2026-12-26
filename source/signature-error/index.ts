/**
 * Thrown when something signed (a folder key's wrap, an item version, a folder's metadata) isn't signed by the
 * expected, trusted key: forged, changed or moved. Nothing signed this way is ever used.
 *
 * @example
 * try { await openFolderKey(input); } catch (error) { if (error instanceof SignatureError) warnPerson(); }
 */
export class SignatureError extends Error {
  constructor() {
    super("the signature doesn't match a trusted signer");
    this.name = "SignatureError";
  }
}
