/** A passkey's wrap of the account key, as the server keeps it (base64url). */
export type PasskeyWrap = { salt: string; wrappedKey: string };

/** Which account and which passkey a wrap belongs to. */
export type PasskeyPlace = { accountId: string; passkeyId: string };
