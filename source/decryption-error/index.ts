/**
 * Thrown when a ciphertext doesn't open: the wrong key, a changed byte, or a ciphertext moved to another place (its
 * associated data differs). It never says which, and never carries any of the data.
 *
 * @example
 * try { await decryptItem(input); } catch (error) { if (error instanceof DecryptionError) showLocked(); }
 */
export class DecryptionError extends Error {
  constructor() {
    super("could not decrypt: a wrong key, changed data, or data moved from another place");
    this.name = "DecryptionError";
  }
}
