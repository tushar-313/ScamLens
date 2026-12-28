import { randomUUID } from "node:crypto";
import type { Pool, PoolClient } from "pg";

export type AccountState = "pending" | "verified" | "key-setup-complete";

export interface Account {
  id: string;
  emailNormalized: string;
  passwordHash: string;
  state: AccountState;
}

export interface ActiveSession {
  userId: string;
  state: AccountState;
  expiresAt: Date;
}

interface AccountRow {
  id: string;
  email_normalized: string;
  password_hash: string;
  state: AccountState;
}

function accountFromRow(row: AccountRow): Account {
  return {
    id: row.id,
    emailNormalized: row.email_normalized,
    passwordHash: row.password_hash,
    state: row.state,
  };
}

async function inTransaction<T>(
  pool: Pool,
  operation: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    try {
      const result = await operation(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    }
  } finally {
    client.release();
  }
}

export class AuthRepository {
  constructor(private readonly pool: Pool) {}

  async createPendingAccount(
    email: string,
    passwordHash: string,
    verificationHash: Buffer,
    expiresAt: Date,
  ): Promise<boolean> {
    return inTransaction(this.pool, async (client) => {
      const inserted = await client.query<{ id: string }>(
        `INSERT INTO users (id, email_normalized, password_hash)
         VALUES ($1, $2, $3)
         ON CONFLICT (email_normalized) DO NOTHING RETURNING id`,
        [randomUUID(), email, passwordHash],
      );
      const user = inserted.rows[0];
      if (!user) return false;
      await client.query(
        `INSERT INTO email_verification_tokens
           (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)`,
        [randomUUID(), user.id, verificationHash, expiresAt],
      );
      return true;
    });
  }

  async findAccountByEmail(email: string): Promise<Account | undefined> {
    const result = await this.pool.query<AccountRow>(
      `SELECT id, email_normalized, password_hash, state
       FROM users WHERE email_normalized = $1`,
      [email],
    );
    return result.rows[0] ? accountFromRow(result.rows[0]) : undefined;
  }

  async replacePendingVerificationToken(
    email: string,
    verificationHash: Buffer,
    expiresAt: Date,
  ): Promise<boolean> {
    return inTransaction(this.pool, async (client) => {
      const result = await client.query<{ id: string; state: AccountState }>(
        "SELECT id, state FROM users WHERE email_normalized = $1 FOR UPDATE",
        [email],
      );
      const account = result.rows[0];
      if (!account || account.state !== "pending") return false;
      await client.query(
        `UPDATE email_verification_tokens SET consumed_at = now()
         WHERE user_id = $1 AND consumed_at IS NULL`,
        [account.id],
      );
      await client.query(
        `INSERT INTO email_verification_tokens
           (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)`,
        [randomUUID(), account.id, verificationHash, expiresAt],
      );
      return true;
    });
  }

  async consumeVerificationToken(verificationHash: Buffer): Promise<boolean> {
    return inTransaction(this.pool, async (client) => {
      const lookup = await client.query<{ id: string; user_id: string }>(
        `SELECT id, user_id FROM email_verification_tokens WHERE token_hash = $1`,
        [verificationHash],
      );
      const found = lookup.rows[0];
      if (!found) return false;
      // Resend locks the account first. Use the same lock order to avoid deadlocks.
      const account = await client.query<{ state: AccountState }>(
        "SELECT state FROM users WHERE id = $1 FOR UPDATE",
        [found.user_id],
      );
      const token = await client.query<{
        unexpired: boolean;
        consumed_at: Date | null;
      }>(
        `SELECT expires_at > now() AS unexpired, consumed_at
         FROM email_verification_tokens WHERE id = $1 FOR UPDATE`,
        [found.id],
      );
      const row = token.rows[0];
      if (
        !row ||
        account.rows[0]?.state !== "pending" ||
        !row.unexpired ||
        row.consumed_at
      )
        return false;
      await client.query(
        "UPDATE email_verification_tokens SET consumed_at = now() WHERE id = $1",
        [found.id],
      );
      await client.query(
        "UPDATE users SET state = 'verified', updated_at = now() WHERE id = $1",
        [found.user_id],
      );
      return true;
    });
  }

  async createSession(
    userId: string,
    sessionHash: Buffer,
    expiresAt: Date,
  ): Promise<void> {
    await this.pool.query(
      `INSERT INTO sessions (id, user_id, token_hash, expires_at)
       VALUES ($1, $2, $3, $4)`,
      [randomUUID(), userId, sessionHash, expiresAt],
    );
  }

  async findActiveSession(
    sessionHash: Buffer,
  ): Promise<ActiveSession | undefined> {
    const result = await this.pool.query<{
      user_id: string;
      state: AccountState;
      expires_at: Date;
    }>(
      `SELECT s.user_id, u.state, s.expires_at
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1 AND s.revoked_at IS NULL
         AND s.expires_at > now()`,
      [sessionHash],
    );
    const row = result.rows[0];
    return row
      ? { userId: row.user_id, state: row.state, expiresAt: row.expires_at }
      : undefined;
  }

  async revokeSession(sessionHash: Buffer): Promise<void> {
    await this.pool.query(
      `UPDATE sessions SET revoked_at = now()
       WHERE token_hash = $1 AND revoked_at IS NULL`,
      [sessionHash],
    );
  }
}
