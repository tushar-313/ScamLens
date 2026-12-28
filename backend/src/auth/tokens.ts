import { createHash, randomBytes } from "node:crypto";

const tokenPattern = /^[A-Za-z0-9_-]{43}$/;

export function newOpaqueToken(): string {
  return randomBytes(32).toString("base64url");
}

export function isCanonicalToken(value: unknown): value is string {
  if (typeof value !== "string" || !tokenPattern.test(value)) return false;
  return Buffer.from(value, "base64url").toString("base64url") === value;
}

export function tokenHash(token: string): Buffer {
  return createHash("sha256").update(token, "ascii").digest();
}
