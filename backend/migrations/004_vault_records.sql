CREATE TABLE vault_records (
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  record_id uuid NOT NULL,
  revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
  envelope bytea NOT NULL CHECK (octet_length(envelope) BETWEEN 1 AND 24576),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, record_id)
);

CREATE INDEX vault_records_user_updated_idx
  ON vault_records (user_id, updated_at DESC, record_id);
