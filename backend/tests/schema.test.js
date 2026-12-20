// Runs schema.sql on a real Postgres engine (PGlite) and checks its security rules.
import { beforeAll, describe, expect, it } from "vitest";
import { PGlite } from "@electric-sql/pglite";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const schemaPath = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "../schema.sql",
);
const schema = fs.readFileSync(schemaPath, "utf8");

// The parts of a Supabase project that schema.sql relies on
const SUPABASE_STUB = `
  CREATE ROLE anon;
  CREATE ROLE authenticated;
  CREATE ROLE service_role;
  CREATE SCHEMA auth;
  CREATE TABLE auth.users (id UUID PRIMARY KEY);
  CREATE FUNCTION auth.uid() RETURNS UUID LANGUAGE sql AS 'SELECT NULL::UUID';
  GRANT USAGE ON SCHEMA auth TO anon, authenticated, service_role;
  GRANT EXECUTE ON FUNCTION auth.uid() TO anon, authenticated, service_role;
  GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;
`;

// The parts of earlier schema versions that the current one removes
const LEGACY_SCHEMA = `
  CREATE TABLE files (
    id TEXT PRIMARY KEY,
    owner_id UUID REFERENCES auth.users(id),
    filename TEXT,
    size BIGINT NOT NULL,
    content_hash TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    metadata JSONB NOT NULL
  );
  CREATE INDEX idx_files_owner_id ON files(owner_id);
  ALTER TABLE files ENABLE ROW LEVEL SECURITY;
  CREATE POLICY "Owner Delete" ON files
    FOR DELETE USING ((select auth.uid()) = owner_id);
  CREATE POLICY "Owner List Own Files" ON files
    FOR SELECT USING ((select auth.uid()) = owner_id);

  CREATE TABLE public_keys (
    id TEXT PRIMARY KEY,
    owner_id UUID REFERENCES auth.users(id),
    username TEXT UNIQUE NOT NULL,
    fingerprint TEXT UNIQUE NOT NULL,
    encryption_public_key JSONB NOT NULL,
    signing_public_key JSONB,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    CONSTRAINT unique_owner UNIQUE (owner_id)
  );
  ALTER TABLE public_keys ENABLE ROW LEVEL SECURITY;
  CREATE POLICY "Owner Insert" ON public_keys
    FOR INSERT WITH CHECK ((select auth.uid()) = owner_id);
  CREATE POLICY "Owner Update" ON public_keys
    FOR UPDATE USING ((select auth.uid()) = owner_id);
  CREATE POLICY "Owner Delete" ON public_keys
    FOR DELETE USING ((select auth.uid()) = owner_id);

  CREATE FUNCTION cleanup_expired_nonces() RETURNS void LANGUAGE sql AS 'SELECT';

  CREATE FUNCTION prevent_file_tampering() RETURNS TRIGGER AS $$
  BEGIN
    IF NEW.owner_id IS DISTINCT FROM OLD.owner_id THEN
      RAISE EXCEPTION 'Security Violation: File ownership cannot be transferred.';
    END IF;
    RETURN NEW;
  END;
  $$ LANGUAGE plpgsql;
  CREATE TRIGGER trg_prevent_file_tampering
    BEFORE UPDATE ON files FOR EACH ROW EXECUTE PROCEDURE prevent_file_tampering();
`;

const FILE_ID = `file-${"a".repeat(64)}.bin`;
let db;

async function asRole(role, query) {
  await db.exec(`SET ROLE ${role}`);
  try {
    return await db.query(query);
  } finally {
    await db.exec("RESET ROLE");
  }
}

beforeAll(async () => {
  db = new PGlite();
  await db.exec(SUPABASE_STUB);
  await db.exec(schema);
  await db.query(
    `INSERT INTO files (id, size, content_hash, expires_at, metadata)
     VALUES ($1, 10, 'hash', NOW() + INTERVAL '1 day',
             '{"contentHash":"hash","size":10,"version":2}')`,
    [FILE_ID],
  );
}, 60000);

describe("schema.sql", () => {
  it("can be re-run on an existing database", async () => {
    await expect(db.exec(schema)).resolves.toBeDefined();
  });

  it("upgrades a database made by an earlier version", async () => {
    const old = new PGlite();
    await old.exec(SUPABASE_STUB);
    await old.exec(LEGACY_SCHEMA);
    await old.query(
      `INSERT INTO files (id, size, content_hash, expires_at, metadata)
       VALUES ($1, 10, 'hash', NOW() + INTERVAL '1 day', '{"size":10}')`,
      [FILE_ID],
    );

    await old.exec(schema);

    const columns = await old.query(
      `SELECT table_name, column_name FROM information_schema.columns
       WHERE column_name IN ('owner_id', 'filename')`,
    );
    expect(columns.rows).toEqual([]);
    expect((await old.query("SELECT * FROM pg_policies")).rows).toEqual([]);
    const cleanup = await old.query(
      "SELECT 1 FROM pg_proc WHERE proname = 'cleanup_expired_nonces'",
    );
    expect(cleanup.rows).toEqual([]);

    // The data is kept, and the replaced trigger still protects it
    await old.query(
      `UPDATE files SET metadata = metadata || '{"note":1}' WHERE id = $1`,
      [FILE_ID],
    );
    await expect(
      old.query("UPDATE files SET size = 11 WHERE id = $1", [FILE_ID]),
    ).rejects.toThrow("File size is immutable");
    await old.close();
  });

  it.each([
    [
      "expiry",
      "expires_at = NOW() + INTERVAL '10 years'",
      "File expiry is immutable",
    ],
    ["content hash", "content_hash = 'other'", "content_hash is immutable"],
    ["size", "size = 11", "File size is immutable"],
    [
      "metadata hash",
      `metadata = metadata || '{"contentHash":"other"}'`,
      "metadata.contentHash is immutable",
    ],
  ])("blocks changes to the %s", async (_name, assignment, message) => {
    await expect(
      db.query(`UPDATE files SET ${assignment} WHERE id = $1`, [FILE_ID]),
    ).rejects.toThrow(message);
  });

  it("hides expired files from get_file_metadata", async () => {
    const expiredId = `file-${"b".repeat(64)}.bin`;
    await db.query(
      `INSERT INTO files (id, size, expires_at, metadata)
       VALUES ($1, 1, NOW() - INTERVAL '1 hour', '{}')`,
      [expiredId],
    );
    const expired = await db.query("SELECT * FROM get_file_metadata($1)", [
      expiredId,
    ]);
    expect(expired.rows).toHaveLength(0);

    const active = await db.query("SELECT * FROM get_file_metadata($1)", [
      FILE_ID,
    ]);
    expect(active.rows).toHaveLength(1);
  });

  it("consumes upload tokens exactly once", async () => {
    await db.query(
      `INSERT INTO upload_tokens (file_id, token_hash, expires_at)
       VALUES ('f1', 'tok', NOW() + INTERVAL '1 hour')`,
    );
    const consume = (hash) =>
      db.query("SELECT consume_upload_token('f1', $1) AS ok", [hash]);

    expect((await consume("wrong")).rows[0].ok).toBe(false);
    expect((await consume("tok")).rows[0].ok).toBe(true);
    expect((await consume("tok")).rows[0].ok).toBe(false);
  });

  it("consumes ownership nonces exactly once", async () => {
    const consume = () =>
      db.query("SELECT consume_ownership_nonce('n1') AS ok");
    expect((await consume()).rows[0].ok).toBe(true);
    expect((await consume()).rows[0].ok).toBe(false);
  });

  it("removes recipient keys along with their file", async () => {
    const id = `file-${"c".repeat(64)}.bin`;
    await db.query(
      `INSERT INTO files (id, size, expires_at, metadata)
       VALUES ($1, 1, NOW() + INTERVAL '1 hour', '{}')`,
      [id],
    );
    await db.query(
      `INSERT INTO file_recipients (file_id, recipient_fingerprint, encrypted_key)
       VALUES ($1, 'fp', '{}')`,
      [id],
    );
    await db.query("DELETE FROM files WHERE id = $1", [id]);
    const left = await db.query(
      "SELECT * FROM file_recipients WHERE file_id = $1",
      [id],
    );
    expect(left.rows).toHaveLength(0);
  });

  describe.each(["anon", "authenticated"])("the %s role", (role) => {
    it.each([
      ["get_file_metadata('x')"],
      ["get_encrypted_key_for_recipient('x', 'y')"],
      ["consume_upload_token('x', 'y')"],
      ["consume_ownership_nonce('x')"],
    ])("can't call %s", async (call) => {
      await expect(asRole(role, `SELECT ${call}`)).rejects.toThrow(
        "permission denied",
      );
    });

    it.each([
      ["public_keys"],
      ["files"],
      ["file_recipients"],
      ["upload_tokens"],
      ["ownership_nonces"],
    ])("can't read %s", async (table) => {
      await db.exec(`GRANT SELECT ON ${table} TO ${role}`); // Supabase's default
      const result = await asRole(role, `SELECT * FROM ${table}`);
      expect(result.rows).toHaveLength(0);
    });
  });

  it("the service role can call the functions the backend needs", async () => {
    for (const call of [
      `get_file_metadata('${FILE_ID}')`,
      "get_encrypted_key_for_recipient('x', 'y')",
      "consume_upload_token('x', 'y')",
      "consume_ownership_nonce('service-role-check')",
    ]) {
      await expect(
        asRole("service_role", `SELECT ${call}`),
      ).resolves.toBeDefined();
    }
  });
});
