/**
 * Thrown by the folder client when the folder API refuses a request: its HTTP status and the server's reason
 * (`forbidden`, `not-found`, `conflict`, `default-exists`, `rotation` (a write while the folder waits for its next key: run `folderRotate` or wait), `invalid`, `unauthorized`), and, when the account system
 * refused (403 `forbidden`), its own reason as `refusal`: `prohibition` (a Ban), `authorization` (an Access narrowed
 * to other ways), `authentication` (sign in again) or `closed` (not open yet to this account).
 *
 * @example
 * try { await client.itemCreate(input); } catch (error) { if (error instanceof FolderApiError && error.refusal === "prohibition") showBanned(); }
 */
export class FolderApiError extends Error {
  readonly status: number;
  readonly reason: string;
  readonly refusal?: string;

  constructor(status: number, reason: string, refusal?: string) {
    super(`the folder API refused: ${status} ${reason}`);
    this.name = "FolderApiError";
    this.status = status;
    this.reason = reason;
    if (refusal !== undefined) this.refusal = refusal;
  }
}
