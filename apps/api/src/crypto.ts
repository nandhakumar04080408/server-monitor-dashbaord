import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { config } from "./config.js";

const key = createHash("sha256").update(config.encryptionKey).digest();

/** AES-256-GCM. Output: base64(iv | tag | ciphertext) */
export function encrypt(plain: string | null | undefined): string | null {
  if (plain === null || plain === undefined || plain === "") return null;
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), enc]).toString("base64");
}

export function decrypt(blob: string | null | undefined): string | null {
  if (!blob) return null;
  try {
    const b = Buffer.from(blob, "base64");
    const d = createDecipheriv("aes-256-gcm", key, b.subarray(0, 12));
    d.setAuthTag(b.subarray(12, 28));
    return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8");
  } catch {
    throw new CredentialError();
  }
}

export class CredentialError extends Error {
  constructor() { super("Stored password/key cannot be decrypted — ENCRYPTION_KEY was changed. Edit the server and enter the password / PEM key again."); }
}
