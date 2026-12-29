import type { Pool } from "pg";

export class RecordConflictError extends Error {
  constructor() {
    super("Record conflict");
  }
}

export interface StoredRecord {
  recordId: string;
  revision: number;
  envelope: Buffer;
  createdAt: Date;
  updatedAt: Date;
}

interface RecordRow {
  record_id: string;
  revision: string;
  envelope: Buffer;
  created_at: Date;
  updated_at: Date;
}

function fromRow(row: RecordRow): StoredRecord {
  const revision = Number(row.revision);
  if (!Number.isSafeInteger(revision))
    throw new Error("Invalid stored revision");
  return {
    recordId: row.record_id,
    revision,
    envelope: row.envelope,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function metadataFromRow(row: RecordRow): Omit<StoredRecord, "envelope"> {
  const revision = Number(row.revision);
  if (!Number.isSafeInteger(revision))
    throw new Error("Invalid stored revision");
  return {
    recordId: row.record_id,
    revision,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class VaultRecordRepository {
  constructor(private readonly pool: Pool) {}

  async create(
    userId: string,
    recordId: string,
    envelope: Buffer,
  ): Promise<void> {
    try {
      await this.pool.query(
        `INSERT INTO vault_records (user_id, record_id, revision, envelope)
         VALUES ($1, $2, 1, $3)`,
        [userId, recordId, envelope],
      );
    } catch (error) {
      if (
        typeof error === "object" &&
        error !== null &&
        "code" in error &&
        error.code === "23505"
      )
        throw new RecordConflictError();
      throw error;
    }
  }

  async list(userId: string): Promise<Omit<StoredRecord, "envelope">[]> {
    const result = await this.pool.query<RecordRow>(
      `SELECT record_id, revision, created_at, updated_at
       FROM vault_records WHERE user_id = $1
       ORDER BY updated_at DESC, record_id DESC`,
      [userId],
    );
    return result.rows.map(metadataFromRow);
  }

  async find(
    userId: string,
    recordId: string,
  ): Promise<StoredRecord | undefined> {
    const result = await this.pool.query<RecordRow>(
      `SELECT record_id, revision, envelope, created_at, updated_at
       FROM vault_records WHERE user_id = $1 AND record_id = $2`,
      [userId, recordId],
    );
    return result.rows[0] ? fromRow(result.rows[0]) : undefined;
  }

  async update(
    userId: string,
    recordId: string,
    expectedRevision: number,
    nextRevision: number,
    envelope: Buffer,
  ): Promise<"updated" | "missing" | "conflict"> {
    const updated = await this.pool.query(
      `UPDATE vault_records SET revision = $4, envelope = $5, updated_at = now()
       WHERE user_id = $1 AND record_id = $2 AND revision = $3`,
      [userId, recordId, expectedRevision, nextRevision, envelope],
    );
    if (updated.rowCount === 1) return "updated";
    const existing = await this.pool.query(
      "SELECT 1 FROM vault_records WHERE user_id = $1 AND record_id = $2",
      [userId, recordId],
    );
    return existing.rowCount ? "conflict" : "missing";
  }

  async delete(
    userId: string,
    recordId: string,
    expectedRevision: number,
  ): Promise<"deleted" | "missing" | "conflict"> {
    const deleted = await this.pool.query(
      `DELETE FROM vault_records
       WHERE user_id = $1 AND record_id = $2 AND revision = $3`,
      [userId, recordId, expectedRevision],
    );
    if (deleted.rowCount === 1) return "deleted";
    const existing = await this.pool.query(
      "SELECT 1 FROM vault_records WHERE user_id = $1 AND record_id = $2",
      [userId, recordId],
    );
    return existing.rowCount ? "conflict" : "missing";
  }
}
