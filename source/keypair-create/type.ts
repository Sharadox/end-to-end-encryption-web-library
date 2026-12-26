/** A keypair as bytes: the public key raw (32 bytes), the private key as PKCS #8. */
export type Keypair = { publicKey: Uint8Array; privateKey: Uint8Array };

/** An account's (or an agent's) two keypairs: X25519 to receive wrapped keys, Ed25519 to sign. */
export type Keypairs = { encryption: Keypair; signing: Keypair };

/** Which of the two keypairs. */
export type KeypairUse = "encryption" | "signing";
