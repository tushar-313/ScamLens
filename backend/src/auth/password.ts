import { randomBytes } from "node:crypto";
import argon2 from "argon2";

export const passwordHashParameters = {
  type: argon2.argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
} as const;

export function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, passwordHashParameters);
}

export async function verifyPassword(
  hash: string,
  password: string,
): Promise<boolean> {
  try {
    return await argon2.verify(hash, password);
  } catch {
    return false;
  }
}

// A process-local verifier gives unknown-email login the same Argon2id work path.
let dummyVerifier: Promise<string> | undefined;
export function getDummyVerifier(): Promise<string> {
  dummyVerifier ??= hashPassword(randomBytes(32).toString("base64url"));
  return dummyVerifier;
}
