CREATE TABLE users (
  id uuid PRIMARY KEY,
  email_normalized text NOT NULL UNIQUE,
  password_hash text NOT NULL,
  state text NOT NULL DEFAULT 'pending'
    CHECK (state IN ('pending', 'verified', 'key-setup-complete')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT users_email_normalized CHECK (email_normalized = lower(email_normalized)),
  CONSTRAINT users_password_argon2id CHECK (password_hash LIKE '$argon2id$%')
);

CREATE FUNCTION enforce_user_state_transition() RETURNS trigger AS $$
BEGIN
  IF NEW.state = OLD.state OR
     (OLD.state = 'pending' AND NEW.state = 'verified') OR
     (OLD.state = 'verified' AND NEW.state = 'key-setup-complete') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'invalid account state transition' USING ERRCODE = '23514';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER users_state_transition
  BEFORE UPDATE OF state ON users
  FOR EACH ROW EXECUTE FUNCTION enforce_user_state_transition();

CREATE TABLE email_verification_tokens (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT verification_expiry CHECK (expires_at > created_at)
);
CREATE UNIQUE INDEX one_live_verification_token_per_user
  ON email_verification_tokens(user_id) WHERE consumed_at IS NULL;

CREATE TABLE sessions (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT session_expiry CHECK (expires_at > created_at)
);
CREATE INDEX sessions_user_id_idx ON sessions(user_id);
CREATE INDEX sessions_expires_at_idx ON sessions(expires_at);
