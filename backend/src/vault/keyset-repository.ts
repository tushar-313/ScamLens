import type { Pool } from "pg";
import type { ValidatedKeySet } from "./keyset-format.js";

export class KeySetConflictError extends Error {
  constructor() {
    super("Initial key set cannot be registered");
  }
}

export interface StoredKeySet extends ValidatedKeySet {
  createdAt: Date;
}

interface KeySetRow {
  key_set_id: string;
  schema_version: 1;
  kem_public_key: Buffer;
  dsa_public_key: Buffer;
  fingerprint: Buffer;
  recovery_salt: Buffer;
  recovery_nonce: Buffer;
  recovery_ciphertext: Buffer;
  created_at: Date;
}

export class VaultKeySetRepository {
  constructor(private readonly pool: Pool) {}

  async registerInitialKeySet(
    userId: string,
    keySet: ValidatedKeySet,
  ): Promise<void> {
    const client = await this.pool.connect();
    let started = false;
    try {
      await client.query("BEGIN");
      started = true;
      const account = await client.query<{ state: string }>(
        "SELECT state FROM users WHERE id = $1 FOR UPDATE",
        [userId],
      );
      if (account.rows[0]?.state !== "registered")
        throw new KeySetConflictError();

      await client.query(
        `INSERT INTO vault_keysets (
           user_id, key_set_id, schema_version, kem_public_key, dsa_public_key,
           fingerprint, recovery_salt, recovery_nonce, recovery_ciphertext
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [
          userId,
          keySet.keySetId,
          keySet.schemaVersion,
          keySet.kemPublicKey,
          keySet.dsaPublicKey,
          keySet.fingerprint,
          keySet.recoverySalt,
          keySet.recoveryNonce,
          keySet.recoveryCiphertext,
        ],
      );
      const updated = await client.query(
        `UPDATE users SET state = 'key-setup-complete', updated_at = now()
         WHERE id = $1 AND state = 'registered'`,
        [userId],
      );
      if (updated.rowCount !== 1)
        throw new Error("Account state update failed");
      await client.query("COMMIT");
      started = false;
    } catch (error) {
      if (started) await client.query("ROLLBACK");
      if (error instanceof KeySetConflictError) throw error;
      if (
        typeof error === "object" &&
        error !== null &&
        "code" in error &&
        error.code === "23505"
      )
        throw new KeySetConflictError();
      throw error;
    } finally {
      client.release();
    }
  }

  async findKeySetByUserId(userId: string): Promise<StoredKeySet | undefined> {
    const result = await this.pool.query<KeySetRow>(
      `SELECT key_set_id, schema_version, kem_public_key, dsa_public_key,
              fingerprint, recovery_salt, recovery_nonce, recovery_ciphertext,
              created_at
       FROM vault_keysets WHERE user_id = $1`,
      [userId],
    );
    const row = result.rows[0];
    if (!row) return undefined;
    return {
      keySetId: row.key_set_id,
      schemaVersion: row.schema_version,
      kemPublicKey: row.kem_public_key,
      dsaPublicKey: row.dsa_public_key,
      fingerprint: row.fingerprint,
      recoverySalt: row.recovery_salt,
      recoveryNonce: row.recovery_nonce,
      recoveryCiphertext: row.recovery_ciphertext,
      createdAt: row.created_at,
    };
  }
}
