/**
 * Thrown by the folder client when the folder API refuses a request: its HTTP status and the server's reason
 * (`forbidden`, `not-found`, `conflict`, `default-exists`, `invalid`, `unauthorized`).
 *
 * @example
 * try { await client.itemCreate(input); } catch (error) { if (error instanceof FolderApiError && error.status === 403) showReadOnly(); }
 */
export class FolderApiError extends Error {
  readonly status: number;
  readonly reason: string;

  constructor(status: number, reason: string) {
    super(`the folder API refused: ${status} ${reason}`);
    this.name = "FolderApiError";
    this.status = status;
    this.reason = reason;
  }
}
