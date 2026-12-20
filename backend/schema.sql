-- ============================================================================
-- CrypShare database schema (Supabase / Postgres)
--
-- Run the whole file in the Supabase SQL Editor. It can be re-run safely on an
-- existing database, which is how to apply updates.
--
-- Every table has row-level security with no policies, so only the server's
-- service role key can use them. The functions below are the only way to look
-- up a single file or recipient key, and only the service role can call them.
-- ============================================================================


-- ============================================================================
-- Tables
-- ============================================================================

-- One row per uploaded file. The ciphertext is in R2 under the same ID.
CREATE TABLE IF NOT EXISTS files (
  id TEXT PRIMARY KEY,
  size BIGINT NOT NULL,
  content_hash TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  metadata JSONB NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_files_expires_at ON files(expires_at);
ALTER TABLE files ENABLE ROW LEVEL SECURITY;

-- File keys wrapped for each recipient. Kept out of the file's metadata so a
-- recipient can fetch their own key without seeing who else received the file.
CREATE TABLE IF NOT EXISTS file_recipients (
  file_id TEXT REFERENCES files(id) ON DELETE CASCADE,
  recipient_fingerprint TEXT NOT NULL,
  encrypted_key JSONB NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  PRIMARY KEY (file_id, recipient_fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_file_recipients_fingerprint ON file_recipients(recipient_fingerprint);
ALTER TABLE file_recipients ENABLE ROW LEVEL SECURITY;

-- The public key directory. Lookups go through the rate-limited server, so the
-- directory can't be dumped in one request.
CREATE TABLE IF NOT EXISTS public_keys (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  fingerprint TEXT UNIQUE NOT NULL,
  encryption_public_key JSONB NOT NULL,
  signing_public_key JSONB,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW(),

  CONSTRAINT valid_enc_key CHECK (jsonb_typeof(encryption_public_key) = 'object'),
  CONSTRAINT valid_sign_key CHECK (signing_public_key IS NULL OR jsonb_typeof(signing_public_key) = 'object'),
  CONSTRAINT username_length CHECK (char_length(username) >= 3 AND char_length(username) <= 50)
);

CREATE INDEX IF NOT EXISTS idx_public_keys_username ON public_keys(username);
CREATE INDEX IF NOT EXISTS idx_public_keys_fingerprint ON public_keys(fingerprint);
ALTER TABLE public_keys ENABLE ROW LEVEL SECURITY;

-- One-time tokens that let an uploader save metadata for, or delete, their
-- upload. Stored as SHA-256 hashes.
CREATE TABLE IF NOT EXISTS upload_tokens (
  file_id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_upload_tokens_expires_at ON upload_tokens(expires_at);
ALTER TABLE upload_tokens ENABLE ROW LEVEL SECURITY;

-- Nonces from key registration proofs, kept briefly so a proof can't be replayed.
-- The server deletes old ones.
CREATE TABLE IF NOT EXISTS ownership_nonces (
  nonce TEXT PRIMARY KEY,
  used_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ownership_nonces_used_at ON ownership_nonces(used_at);
ALTER TABLE ownership_nonces ENABLE ROW LEVEL SECURITY;


-- ============================================================================
-- Functions
-- ============================================================================
-- Functions are executable by PUBLIC unless revoked, so each one is limited to
-- the service role.

-- A file's metadata, if the file exists and hasn't expired
DROP FUNCTION IF EXISTS get_file_metadata(TEXT);
CREATE OR REPLACE FUNCTION get_file_metadata(lookup_id TEXT)
RETURNS TABLE (
  id TEXT,
  size BIGINT,
  content_hash TEXT,
  created_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ,
  metadata JSONB
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
SET statement_timeout = '500ms'
AS $$
BEGIN
  IF lookup_id IS NULL OR lookup_id !~ '^file-[a-f0-9]{64}\.bin$' THEN
    RETURN;
  END IF;

  RETURN QUERY
  SELECT f.id, f.size, f.content_hash, f.created_at, f.expires_at, f.metadata
  FROM files f
  WHERE f.id = lookup_id
    AND f.expires_at > NOW()
  LIMIT 1;
END;
$$;

REVOKE ALL ON FUNCTION get_file_metadata(TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION get_file_metadata(TEXT) TO service_role;

-- The wrapped file key for one recipient, or NULL if they aren't one
DROP FUNCTION IF EXISTS get_encrypted_key_for_recipient(TEXT, TEXT);
CREATE OR REPLACE FUNCTION get_encrypted_key_for_recipient(
  lookup_file_id TEXT,
  lookup_fingerprint TEXT
)
RETURNS JSONB
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
SET statement_timeout = '500ms'
AS $$
  SELECT encrypted_key
  FROM file_recipients
  WHERE file_id = lookup_file_id
    AND recipient_fingerprint = lookup_fingerprint;
$$;

REVOKE ALL ON FUNCTION get_encrypted_key_for_recipient(TEXT, TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION get_encrypted_key_for_recipient(TEXT, TEXT) TO service_role;

-- Check an upload token and delete it in one step. Returns TRUE only once.
CREATE OR REPLACE FUNCTION consume_upload_token(p_file_id TEXT, p_token_hash TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_found BOOLEAN := FALSE;
BEGIN
  DELETE FROM upload_tokens
  WHERE file_id = p_file_id
    AND token_hash = p_token_hash
    AND expires_at > NOW()
  RETURNING TRUE INTO v_found;

  RETURN COALESCE(v_found, FALSE);
END;
$$;

REVOKE ALL ON FUNCTION consume_upload_token(TEXT, TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION consume_upload_token(TEXT, TEXT) TO service_role;

-- Record a nonce as used. Returns FALSE if it was used before.
CREATE OR REPLACE FUNCTION consume_ownership_nonce(p_nonce TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  INSERT INTO ownership_nonces (nonce, used_at) VALUES (p_nonce, NOW());
  RETURN TRUE;
EXCEPTION WHEN unique_violation THEN
  RETURN FALSE;
END;
$$;

REVOKE ALL ON FUNCTION consume_ownership_nonce(TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION consume_ownership_nonce(TEXT) TO service_role;


-- ============================================================================
-- Triggers
-- ============================================================================

-- Stop the fields that integrity checks rely on from being changed after upload,
-- both as columns and inside the metadata the browser reads. Someone with full
-- database access could still drop the trigger.
CREATE OR REPLACE FUNCTION prevent_file_tampering()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  IF NEW.content_hash IS DISTINCT FROM OLD.content_hash THEN
    RAISE EXCEPTION 'Security Violation: content_hash is immutable.';
  END IF;

  IF NEW.size IS DISTINCT FROM OLD.size THEN
    RAISE EXCEPTION 'Security Violation: File size is immutable.';
  END IF;

  IF NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
    RAISE EXCEPTION 'Security Violation: File expiry is immutable.';
  END IF;

  IF (NEW.metadata->>'contentHash') IS DISTINCT FROM (OLD.metadata->>'contentHash') THEN
    RAISE EXCEPTION 'Security Violation: metadata.contentHash is immutable.';
  END IF;

  IF (NEW.metadata->>'size')::BIGINT IS DISTINCT FROM (OLD.metadata->>'size')::BIGINT THEN
    RAISE EXCEPTION 'Security Violation: metadata.size is immutable.';
  END IF;

  IF (NEW.metadata->>'version')::INT IS DISTINCT FROM (OLD.metadata->>'version')::INT THEN
    RAISE EXCEPTION 'Security Violation: metadata.version is immutable.';
  END IF;

  IF (OLD.metadata->'signature') IS NOT NULL
     AND (NEW.metadata->'signature') IS DISTINCT FROM (OLD.metadata->'signature') THEN
    RAISE EXCEPTION 'Security Violation: metadata.signature is immutable once set.';
  END IF;

  IF (OLD.metadata->'encryptedKeys') IS NOT NULL
     AND (NEW.metadata->'encryptedKeys') IS DISTINCT FROM (OLD.metadata->'encryptedKeys') THEN
    RAISE EXCEPTION 'Security Violation: metadata.encryptedKeys is immutable once set.';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_prevent_file_tampering ON files;
CREATE TRIGGER trg_prevent_file_tampering
  BEFORE UPDATE ON files
  FOR EACH ROW
  EXECUTE FUNCTION prevent_file_tampering();

CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS update_public_keys_updated_at ON public_keys;
CREATE TRIGGER update_public_keys_updated_at
  BEFORE UPDATE ON public_keys
  FOR EACH ROW
  EXECUTE FUNCTION update_updated_at_column();


-- ============================================================================
-- Upgrades from earlier versions
-- ============================================================================
-- Removes things older versions of this schema created. Each statement does
-- nothing on a database that never had them.

-- Filenames are encrypted inside the file, never stored in plain text
ALTER TABLE files DROP COLUMN IF EXISTS filename;

-- Supabase Auth ownership, which CrypShare never used: the server never set
-- owner_id, and the browser never talks to Supabase
DROP POLICY IF EXISTS "Owner Delete" ON files;
DROP POLICY IF EXISTS "Owner List Own Files" ON files;
DROP POLICY IF EXISTS "Public Read" ON public_keys;
DROP POLICY IF EXISTS "Owner Insert" ON public_keys;
DROP POLICY IF EXISTS "Owner Update" ON public_keys;
DROP POLICY IF EXISTS "Owner Delete" ON public_keys;
ALTER TABLE files DROP COLUMN IF EXISTS owner_id;
ALTER TABLE public_keys DROP COLUMN IF EXISTS owner_id;

-- The server deletes used nonces itself
DROP FUNCTION IF EXISTS cleanup_expired_nonces();
