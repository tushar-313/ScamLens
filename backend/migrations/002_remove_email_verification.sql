-- Preserve existing users and sessions while removing the email-verification gate.
DROP TRIGGER users_state_transition ON users;
DROP FUNCTION enforce_user_state_transition();

ALTER TABLE users DROP CONSTRAINT users_state_check;
ALTER TABLE users ALTER COLUMN state SET DEFAULT 'registered';
UPDATE users
SET state = 'registered', updated_at = now()
WHERE state IN ('pending', 'verified');
ALTER TABLE users ADD CONSTRAINT users_state_check
  CHECK (state IN ('registered', 'key-setup-complete'));

CREATE FUNCTION enforce_user_state_transition() RETURNS trigger AS $$
BEGIN
  IF NEW.state = OLD.state OR
     (OLD.state = 'registered' AND NEW.state = 'key-setup-complete') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'invalid account state transition' USING ERRCODE = '23514';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER users_state_transition
  BEFORE UPDATE OF state ON users
  FOR EACH ROW EXECUTE FUNCTION enforce_user_state_transition();

DROP TABLE email_verification_tokens;
