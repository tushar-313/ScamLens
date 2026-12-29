import { randomUUID } from "node:crypto";
import type { Pool } from "pg";

export type AccountState = "registered" | "key-setup-complete";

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

export class AuthRepository {
  constructor(private readonly pool: Pool) {}

  async createAccount(email: string, passwordHash: string): Promise<boolean> {
    const inserted = await this.pool.query<{ id: string }>(
      `INSERT INTO users (id, email_normalized, password_hash)
       VALUES ($1, $2, $3)
       ON CONFLICT (email_normalized) DO NOTHING RETURNING id`,
      [randomUUID(), email, passwordHash],
    );
    return inserted.rowCount === 1;
  }

  async findAccountByEmail(email: string): Promise<Account | undefined> {
    const result = await this.pool.query<AccountRow>(
      `SELECT id, email_normalized, password_hash, state
       FROM users WHERE email_normalized = $1`,
      [email],
    );
    return result.rows[0] ? accountFromRow(result.rows[0]) : undefined;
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
