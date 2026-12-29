CREATE TABLE vault_keysets (
  user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  key_set_id uuid NOT NULL UNIQUE,
  schema_version smallint NOT NULL CHECK (schema_version = 1),
  kem_public_key bytea NOT NULL CHECK (octet_length(kem_public_key) = 1184),
  dsa_public_key bytea NOT NULL CHECK (octet_length(dsa_public_key) = 1952),
  fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
  recovery_salt bytea NOT NULL CHECK (octet_length(recovery_salt) = 32),
  recovery_nonce bytea NOT NULL CHECK (octet_length(recovery_nonce) = 12),
  recovery_ciphertext bytea NOT NULL
    CHECK (octet_length(recovery_ciphertext) BETWEEN 16 AND 12288),
  created_at timestamptz NOT NULL DEFAULT now()
);
