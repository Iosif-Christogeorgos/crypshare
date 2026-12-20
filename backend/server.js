// CrypShare server: stores and serves ciphertext, metadata and public keys.
//
// Files are encrypted in the browser, so the server never sees file contents,
// file keys or private keys. It stores ciphertext in Cloudflare R2, and metadata,
// wrapped file keys and the public key directory in Supabase (Postgres).

import "dotenv/config";
import crypto, { webcrypto } from "node:crypto";
import path from "node:path";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import multer from "multer";
import rateLimit from "express-rate-limit";
import { createClient } from "@supabase/supabase-js";
import {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  DeleteObjectCommand,
  HeadObjectCommand,
} from "@aws-sdk/client-s3";
import { Upload } from "@aws-sdk/lib-storage";

// =============================================================================
// Configuration
// =============================================================================

const PORT = process.env.PORT || 3000;
const FRONTEND_DIR = path.join(import.meta.dirname, "../frontend");

const MB = 1024 * 1024;
const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;

// Expiry options in hours, and the largest file each allows. Must match
// EXPIRY_SIZE_LIMITS in frontend/file-handler.js. The longest expiry also sets the
// R2 lifecycle rule (delete objects after 8 days), which backs up the cleanup jobs.
const EXPIRY_SIZE_LIMITS = {
  1: 375 * MB,
  6: 250 * MB,
  24: 125 * MB,
  72: 50 * MB,
  168: 25 * MB,
};
const ALLOWED_EXPIRY_HOURS = Object.keys(EXPIRY_SIZE_LIMITS).map(Number);
const DEFAULT_EXPIRY_HOURS = 24;
const MAX_FILE_SIZE = 375 * MB;

// Uploads are ciphertext, which is slightly larger than the file: a header holding
// the encrypted filename (at most 64KB) plus 32 bytes (IV, length and GCM tag) per
// 64KB chunk. Mirrors the format in frontend/crypto.js.
const ENCRYPTION_CHUNK_SIZE = 64 * 1024;
const MAX_HEADER_SIZE = 1 + 2 + 12 + 4 + (0xffff + 16) + 4;

function maxCiphertextSize(fileSize) {
  return (
    fileSize +
    Math.ceil(fileSize / ENCRYPTION_CHUNK_SIZE) * 32 +
    MAX_HEADER_SIZE
  );
}

const MAX_UPLOAD_SIZE = maxCiphertextSize(MAX_FILE_SIZE);

const UPLOAD_TOKEN_TTL_MS = HOUR_MS;
const CLEANUP_INTERVAL_MS = 15 * MINUTE_MS;
const NONCE_CLEANUP_INTERVAL_MS = 5 * MINUTE_MS;
const NONCE_RETENTION_MS = 10 * MINUTE_MS;
const OWNERSHIP_PROOF_MAX_AGE_MS = 5 * MINUTE_MS;
// Directory lookups take at least this long, so response times don't reveal
// whether a username or fingerprint exists
const MIN_LOOKUP_TIME_MS = 150;

const FILE_ID_PATTERN = /^file-[a-f0-9]{64}\.bin$/;
const SHA256_HEX_PATTERN = /^[a-fA-F0-9]{64}$/;
const IDENTITY_ID_PATTERN = /^[a-f0-9]{32}$/;
const USERNAME_PATTERN = /^[a-z0-9_]{3,20}$/;
const NONCE_PATTERN = /^[a-f0-9]{32,64}$/;

const DEFAULT_ORIGINS = [
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  "https://crypshare.app",
  "https://www.crypshare.app",
];

// =============================================================================
// Storage clients
// =============================================================================

const {
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY,
  R2_ENDPOINT,
  R2_ACCESS_KEY_ID,
  R2_SECRET_ACCESS_KEY,
  R2_BUCKET_NAME,
} = process.env;

if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
  console.error("Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY");
  process.exit(1);
}

if (
  !R2_ENDPOINT ||
  !R2_ACCESS_KEY_ID ||
  !R2_SECRET_ACCESS_KEY ||
  !R2_BUCKET_NAME
) {
  console.error(
    "Missing R2 configuration (R2_ENDPOINT, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET_NAME)",
  );
  process.exit(1);
}

const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false },
});

const s3Client = new S3Client({
  region: "auto",
  endpoint: R2_ENDPOINT,
  credentials: {
    accessKeyId: R2_ACCESS_KEY_ID,
    secretAccessKey: R2_SECRET_ACCESS_KEY,
  },
});

function isNotFound(error) {
  return (
    error.name === "NotFound" ||
    error.name === "NoSuchKey" ||
    error.$metadata?.httpStatusCode === 404
  );
}

async function deleteObject(fileId) {
  await s3Client.send(
    new DeleteObjectCommand({ Bucket: R2_BUCKET_NAME, Key: fileId }),
  );
}

// =============================================================================
// Helpers
// =============================================================================

function sendError(res, status, error) {
  return res.status(status).json({ success: false, error });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitUntilElapsed(startTime, ms) {
  const remaining = ms - (Date.now() - startTime);
  if (remaining > 0) await sleep(remaining);
}

function generateFileId() {
  // Random only, with no timestamp, so IDs can't be guessed or enumerated
  return `file-${crypto.randomBytes(32).toString("hex")}.bin`;
}

function generateUploadToken() {
  return crypto.randomBytes(32).toString("hex");
}

function hashUploadToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

// Same calculation as the browser: SHA-256 of the JWK with its keys sorted
function computeFingerprint(publicKeyJwk) {
  const canonical = JSON.stringify(
    publicKeyJwk,
    Object.keys(publicKeyJwk).sort(),
  );
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

function isValidEncryptedKey(key) {
  return (
    typeof key?.recipientFingerprint === "string" &&
    SHA256_HEX_PATTERN.test(key.recipientFingerprint) &&
    typeof key.encryptedKey === "string" &&
    typeof key.iv === "string" &&
    typeof key.ephemeralPublicKey === "object" &&
    key.ephemeralPublicKey !== null
  );
}

/**
 * Check uploader-supplied metadata, which is later shown to whoever opens the link.
 * @returns {string|null} An error message, or null if the metadata is valid
 */
function validateMetadata(metadata) {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) {
    return "Invalid metadata format.";
  }

  if (metadata.plaintextKey || metadata.rawKey || metadata.aesKey) {
    console.warn("Rejected metadata containing a plaintext key");
    return "Invalid metadata: plaintext keys are not allowed.";
  }

  if (
    metadata.expiryHours !== undefined &&
    !ALLOWED_EXPIRY_HOURS.includes(Number(metadata.expiryHours))
  ) {
    return `Invalid expiry time. Allowed values: ${ALLOWED_EXPIRY_HOURS.join(", ")} hours.`;
  }

  if (
    metadata.size !== undefined &&
    (!Number.isSafeInteger(metadata.size) || metadata.size < 0)
  ) {
    return "Invalid file size.";
  }

  if (
    metadata.contentHash !== undefined &&
    metadata.contentHash !== null &&
    !SHA256_HEX_PATTERN.test(metadata.contentHash)
  ) {
    return "Invalid content hash.";
  }

  if (metadata.encryptedKeys !== undefined) {
    if (
      !Array.isArray(metadata.encryptedKeys) ||
      !metadata.encryptedKeys.every(isValidEncryptedKey)
    ) {
      return "Invalid recipient keys.";
    }
    // Each recipient has one row per file, so a repeat would fail the insert
    const fingerprints = metadata.encryptedKeys.map((key) =>
      key.recipientFingerprint.toLowerCase(),
    );
    if (new Set(fingerprints).size !== fingerprints.length) {
      return "Duplicate recipient keys.";
    }
  }

  return null;
}

// =============================================================================
// Upload tokens and ownership nonces
// =============================================================================

// Upload tokens are stored hashed, so a database leak can't be used to finish or
// delete someone else's upload
async function storeUploadToken(fileId, token) {
  const { error } = await supabase.from("upload_tokens").upsert({
    file_id: fileId,
    token_hash: hashUploadToken(token),
    expires_at: new Date(Date.now() + UPLOAD_TOKEN_TTL_MS).toISOString(),
  });
  if (error) {
    console.error("Failed to store upload token:", error.message);
    throw new Error("Failed to store upload token");
  }
}

/** Check an upload token and spend it, atomically. Each token works once. */
async function consumeUploadToken(fileId, token) {
  const { data, error } = await supabase.rpc("consume_upload_token", {
    p_file_id: fileId,
    p_token_hash: hashUploadToken(token),
  });
  if (error) {
    console.error("Upload token check failed:", error.message);
    return false;
  }
  return data === true;
}

/** Record a nonce as used, atomically. Returns false if it was already used. */
async function consumeOwnershipNonce(nonce) {
  const { data, error } = await supabase.rpc("consume_ownership_nonce", {
    p_nonce: nonce,
  });
  if (error) {
    console.error("Nonce check failed:", error.message);
    return false;
  }
  return data === true;
}

// =============================================================================
// Cleanup jobs
// =============================================================================

/**
 * Delete an upload and any metadata it has. Used when an upload can't be completed
 * after its one-time token is spent, since nothing else would remove it before the
 * R2 lifecycle rule.
 */
async function discardUpload(fileId) {
  try {
    await deleteObject(fileId);
    const { error } = await supabase.from("files").delete().eq("id", fileId);
    if (error) throw new Error(error.message);
    console.log(`Discarded incomplete upload: ${fileId}`);
  } catch (error) {
    console.error(`Failed to discard upload ${fileId}:`, error.message);
  }
}

async function cleanupExpiredFiles() {
  try {
    const { data: expiredFiles, error } = await supabase
      .from("files")
      .select("id")
      .lt("expires_at", new Date().toISOString());

    if (error) {
      console.error("Expired file query failed:", error.message);
      return;
    }

    for (const { id } of expiredFiles ?? []) {
      try {
        await deleteObject(id);
        const { error: deleteError } = await supabase
          .from("files")
          .delete()
          .eq("id", id);
        if (deleteError) throw new Error(deleteError.message);
        console.log(`Deleted expired file: ${id}`);
      } catch (deleteError) {
        console.error(
          `Failed to delete expired file ${id}:`,
          deleteError.message,
        );
      }
    }
  } catch (error) {
    console.error("Expired file cleanup failed:", error);
  }
}

/**
 * Delete uploads whose metadata never arrived, such as when the browser closed or
 * saving the metadata failed. Saving metadata or deleting the file spends the
 * token, so a token that expired unused means nothing else will delete the file.
 */
async function cleanupAbandonedUploads() {
  try {
    const { data: abandoned, error } = await supabase
      .from("upload_tokens")
      .select("file_id")
      .lt("expires_at", new Date().toISOString());

    if (error) {
      console.error("Abandoned upload query failed:", error.message);
      return;
    }

    for (const { file_id: fileId } of abandoned ?? []) {
      try {
        await deleteObject(fileId);
        // Remove the token only once the file is gone, so a failure is retried
        const { error: tokenError } = await supabase
          .from("upload_tokens")
          .delete()
          .eq("file_id", fileId);
        if (tokenError) throw new Error(tokenError.message);
        console.log(`Deleted abandoned upload: ${fileId}`);
      } catch (deleteError) {
        console.error(
          `Failed to delete abandoned upload ${fileId}:`,
          deleteError.message,
        );
      }
    }
  } catch (error) {
    console.error("Abandoned upload cleanup failed:", error.message);
  }
}

async function cleanupUsedNonces() {
  try {
    const cutoff = new Date(Date.now() - NONCE_RETENTION_MS).toISOString();
    const { error } = await supabase
      .from("ownership_nonces")
      .delete()
      .lt("used_at", cutoff);
    if (error) console.error("Nonce cleanup failed:", error.message);
  } catch (error) {
    console.error("Nonce cleanup failed:", error.message);
  }
}

// =============================================================================
// App and middleware
// =============================================================================

const app = express();

// Rate limits key on req.ip. Render's proxy adds the real client address as the
// last X-Forwarded-For entry, so trusting one hop gives that address and ignores
// any value a client forges. A host with a different number of proxies in front
// needs a different value, or users end up sharing limits (or can forge them).
app.set("trust proxy", 1);

const allowedOrigins = process.env.ALLOWED_ORIGINS
  ? process.env.ALLOWED_ORIGINS.split(",").map((origin) => origin.trim())
  : DEFAULT_ORIGINS;

app.use(
  cors({
    origin: (origin, callback) => {
      // Same-origin GET requests and non-browser clients send no Origin header.
      // Browsers do send one with POST and DELETE, even to the same origin.
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      console.warn(`CORS: blocked request from ${origin}`);
      const corsError = new Error("Not allowed by CORS");
      corsError.status = 403;
      callback(corsError);
    },
    methods: ["GET", "HEAD", "POST", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "X-Upload-Token"],
    credentials: false,
  }),
);

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        // GSAP animates by setting inline styles
        styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        fontSrc: [
          "'self'",
          "https://fonts.gstatic.com",
          "https://cdn.jsdelivr.net",
        ],
        imgSrc: ["'self'", "data:", "blob:"],
        connectSrc: ["'self'"],
      },
    },
    crossOriginEmbedderPolicy: false,
  }),
);

app.use(express.json({ limit: "100kb" }));

function createLimiter(max, error) {
  return rateLimit({
    windowMs: 15 * MINUTE_MS,
    max,
    message: { success: false, error },
    standardHeaders: true,
    legacyHeaders: false,
  });
}

const TOO_MANY_REQUESTS = "Too many requests. Please try again later.";
const uploadLimiter = createLimiter(
  20,
  "Too many uploads. Please try again later.",
);
const downloadLimiter = createLimiter(
  100,
  "Too many downloads. Please try again later.",
);
const metadataLimiter = createLimiter(50, TOO_MANY_REQUESTS);
// Finishing or deleting an upload has its own budget (3 per allowed upload), so
// opening download pages can't use up the requests needed to complete one
const metadataWriteLimiter = createLimiter(60, TOO_MANY_REQUESTS);
const pubkeyLimiter = createLimiter(30, TOO_MANY_REQUESTS);

// Redirect www to the bare domain
app.use((req, res, next) => {
  const host = req.headers.host || "";
  if (host.startsWith("www.")) {
    return res.redirect(
      301,
      `${req.protocol}://${host.slice(4)}${req.originalUrl}`,
    );
  }
  next();
});

// =============================================================================
// Pages and static files
// =============================================================================

const PAGES = {
  "/": "index.html",
  "/download": "download.html",
  "/quick": "quick.html",
  "/secure": "secure.html",
};

for (const [route, file] of Object.entries(PAGES)) {
  app.get(route, (req, res) => res.sendFile(path.join(FRONTEND_DIR, file)));
}

app.get("/favicon.ico", (req, res) => res.redirect(301, "/favicon.svg"));

app.use(express.static(FRONTEND_DIR));

// =============================================================================
// Uploads
// =============================================================================

// Buffers the whole file in memory, so the pages only use it when the browser
// can't stream a request body
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_SIZE },
});

// POST /upload - upload ciphertext as a multipart form
app.post(
  "/upload",
  uploadLimiter,
  upload.single("encryptedFile"),
  async (req, res) => {
    try {
      if (!req.file) {
        return sendError(res, 400, "No file uploaded.");
      }

      const fileId = generateFileId();
      const uploadToken = generateUploadToken();

      await s3Client.send(
        new PutObjectCommand({
          Bucket: R2_BUCKET_NAME,
          Key: fileId,
          Body: req.file.buffer,
          ContentType: "application/octet-stream",
        }),
      );
      await storeUploadToken(fileId, uploadToken);

      res.status(201).json({
        success: true,
        fileId,
        size: req.file.size,
        uploadToken,
      });
    } catch (error) {
      console.error("Upload failed:", error);
      sendError(res, 500, "Internal server error during upload.");
    }
  },
);

// POST /upload-stream - upload ciphertext as a raw request body, streamed to R2
app.post("/upload-stream", uploadLimiter, async (req, res) => {
  const tooLarge = "File too large. Maximum size is 375MB.";

  try {
    const contentLength = parseInt(req.headers["content-length"] || "0", 10);
    if (contentLength > MAX_UPLOAD_SIZE) {
      return sendError(res, 413, tooLarge);
    }

    const fileId = generateFileId();
    const uploadToken = generateUploadToken();

    // Enforce the size limit even without Content-Length. req.pipe() applies
    // backpressure, so a slow R2 connection pauses the client instead of
    // buffering in memory.
    let bytesReceived = 0;
    const sizeLimit = new Transform({
      transform(chunk, _encoding, callback) {
        bytesReceived += chunk.length;
        if (bytesReceived > MAX_UPLOAD_SIZE) {
          callback(new Error("File too large"));
        } else {
          callback(null, chunk);
        }
      },
    });
    req.on("error", (error) => sizeLimit.destroy(error));
    req.pipe(sizeLimit);

    // Upload switches to a multipart upload for large bodies
    await new Upload({
      client: s3Client,
      params: {
        Bucket: R2_BUCKET_NAME,
        Key: fileId,
        Body: sizeLimit,
        ContentType: "application/octet-stream",
      },
      queueSize: 4,
      partSize: 5 * MB,
    }).done();

    await storeUploadToken(fileId, uploadToken);

    res.status(201).json({
      success: true,
      fileId,
      size: bytesReceived,
      uploadToken,
    });
  } catch (error) {
    if (error.message === "File too large") {
      // The rest of the body is never read, so the connection can't be reused
      res.set("Connection", "close");
      return sendError(res, 413, tooLarge);
    }
    console.error("Streaming upload failed:", error);
    sendError(res, 500, "Internal server error during upload.");
  }
});

// =============================================================================
// Downloads
// =============================================================================

// HEAD /download/:fileId - check a file exists and get its size
app.head("/download/:fileId", downloadLimiter, async (req, res) => {
  const { fileId } = req.params;
  if (!FILE_ID_PATTERN.test(fileId)) {
    return res.status(400).end();
  }

  try {
    const object = await s3Client.send(
      new HeadObjectCommand({ Bucket: R2_BUCKET_NAME, Key: fileId }),
    );
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("Content-Length", object.ContentLength);
    res.status(200).end();
  } catch (error) {
    if (isNotFound(error)) {
      return res.status(404).end();
    }
    console.error("HEAD request failed:", error);
    res.status(500).end();
  }
});

// GET /download/:fileId - stream the ciphertext from R2
app.get("/download/:fileId", downloadLimiter, async (req, res) => {
  const { fileId } = req.params;
  if (!FILE_ID_PATTERN.test(fileId)) {
    return sendError(res, 400, "Invalid file ID format.");
  }

  let object;
  try {
    object = await s3Client.send(
      new GetObjectCommand({ Bucket: R2_BUCKET_NAME, Key: fileId }),
    );
  } catch (error) {
    if (isNotFound(error)) {
      return sendError(res, 404, "File not found.");
    }
    console.error("Download failed:", error);
    return sendError(res, 500, "Internal server error during download.");
  }

  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader("Content-Disposition", `attachment; filename="${fileId}"`);
  if (object.ContentLength) {
    res.setHeader("Content-Length", object.ContentLength);
  }

  try {
    await pipeline(object.Body, res);
  } catch (error) {
    // The response has already started, so there's nothing left to send. A
    // premature close just means the client went away.
    if (error.code !== "ERR_STREAM_PREMATURE_CLOSE") {
      console.error("Download stream failed:", error.message);
    }
  }
});

// =============================================================================
// Metadata and recipient keys
// =============================================================================

// POST /metadata/:fileId - store a file's metadata and recipient keys
app.post("/metadata/:fileId", metadataWriteLimiter, async (req, res) => {
  const { fileId } = req.params;
  // The upload token is single-use. Once it's spent the uploader can neither retry
  // nor delete the file, so any later failure discards the upload here.
  let tokenSpent = false;
  let stored = false;

  try {
    if (!FILE_ID_PATTERN.test(fileId)) {
      return sendError(res, 400, "Invalid file ID format.");
    }

    const uploadToken = req.headers["x-upload-token"];
    if (!uploadToken) {
      return sendError(
        res,
        401,
        "Missing upload token. Metadata can only be set by the original uploader.",
      );
    }

    // Check everything that doesn't need storage before spending the token
    const metadata = req.body;
    const validationError = validateMetadata(metadata);
    if (validationError) {
      return sendError(res, 400, validationError);
    }

    if (!(await consumeUploadToken(fileId, uploadToken))) {
      return sendError(res, 401, "Invalid or expired upload token.");
    }
    tokenSpent = true;

    let storedSize;
    try {
      const object = await s3Client.send(
        new HeadObjectCommand({ Bucket: R2_BUCKET_NAME, Key: fileId }),
      );
      storedSize = object.ContentLength;
    } catch (error) {
      if (isNotFound(error)) {
        return sendError(res, 404, "File not found.");
      }
      throw error;
    }

    const expiryHours =
      metadata.expiryHours === undefined
        ? DEFAULT_EXPIRY_HOURS
        : Number(metadata.expiryHours);
    const expiresAt = new Date(Date.now() + expiryHours * HOUR_MS);

    // The pages enforce the same limits, but uploads can come from any client
    const sizeLimit = EXPIRY_SIZE_LIMITS[expiryHours];
    if (storedSize > maxCiphertextSize(sizeLimit)) {
      await discardUpload(fileId);
      return sendError(
        res,
        413,
        `Files kept for ${expiryHours} hours can be at most ${sizeLimit / MB}MB.`,
      );
    }

    // Recipient keys go in their own table, where each recipient can only look up
    // their own. The stored metadata keeps an empty list, which older clients
    // expect, and the validated expiry rather than what the uploader sent.
    const { encryptedKeys = [], ...rest } = metadata;
    const storedMetadata = {
      ...rest,
      encryptedKeys: [],
      expiresAt: expiresAt.getTime(),
      expiryHours,
    };

    // Insert, not upsert, so existing metadata can't be overwritten
    const { error } = await supabase.from("files").insert({
      id: fileId,
      size: metadata.size || 0,
      content_hash: metadata.contentHash || null,
      expires_at: expiresAt.toISOString(),
      metadata: storedMetadata,
    });

    if (error) {
      if (error.code === "23505") {
        return sendError(res, 409, "Metadata already set for this file.");
      }
      console.error(
        "Failed to store metadata:",
        error.message,
        error.details,
        error.hint,
      );
      await discardUpload(fileId);
      return sendError(res, 500, "Failed to store metadata.");
    }

    if (encryptedKeys.length > 0) {
      const { error: recipientError } = await supabase
        .from("file_recipients")
        .insert(
          encryptedKeys.map((key) => ({
            file_id: fileId,
            recipient_fingerprint: key.recipientFingerprint.toLowerCase(),
            encrypted_key: {
              ephemeralPublicKey: key.ephemeralPublicKey,
              encryptedKey: key.encryptedKey,
              iv: key.iv,
            },
          })),
        );

      if (recipientError) {
        console.error(
          "Failed to store recipient keys:",
          recipientError.message,
        );
        // Recipients can't open the file without their keys, so don't report a
        // share that only half worked as a success
        await discardUpload(fileId);
        return sendError(res, 500, "Failed to store recipient keys.");
      }
    }

    stored = true;
    res.status(201).json({
      success: true,
      message: "Metadata stored successfully.",
    });
  } catch (error) {
    console.error("Failed to store metadata:", error);
    if (tokenSpent && !stored) await discardUpload(fileId);
    sendError(res, 500, "Internal server error storing metadata.");
  }
});

// GET /metadata/:fileId - a file's metadata, or null if it has none
app.get("/metadata/:fileId", metadataLimiter, async (req, res) => {
  const { fileId } = req.params;
  if (!FILE_ID_PATTERN.test(fileId)) {
    return sendError(res, 400, "Invalid file ID format.");
  }

  try {
    // The RPC returns one file by ID, so the table can't be listed
    const { data, error } = await supabase.rpc("get_file_metadata", {
      lookup_id: fileId,
    });

    if (error) {
      console.error("Metadata lookup failed:", error.message);
      // Not null: that means the file has no metadata, so a signed file would
      // show as unsigned and skip its integrity check
      return sendError(res, 500, "Internal server error retrieving metadata.");
    }

    res.json(data?.[0]?.metadata ?? null);
  } catch (error) {
    console.error("Metadata lookup failed:", error);
    sendError(res, 500, "Internal server error retrieving metadata.");
  }
});

// GET /recipient-key/:fileId/:fingerprint - the wrapped file key for one recipient
//
// Fingerprints are public, like usernames. Asking with someone else's fingerprint
// only returns a key that their private key is needed to unwrap, and nobody can
// list who else a file was shared with.
app.get(
  "/recipient-key/:fileId/:fingerprint",
  metadataLimiter,
  async (req, res) => {
    const { fileId, fingerprint } = req.params;
    if (!FILE_ID_PATTERN.test(fileId)) {
      return sendError(res, 400, "Invalid file ID format.");
    }
    if (!SHA256_HEX_PATTERN.test(fingerprint)) {
      return sendError(res, 400, "Invalid fingerprint format.");
    }

    try {
      const { data, error } = await supabase.rpc(
        "get_encrypted_key_for_recipient",
        {
          lookup_file_id: fileId,
          lookup_fingerprint: fingerprint.toLowerCase(),
        },
      );

      if (error) {
        console.error("Recipient key lookup failed:", error.message);
        // Not null: that tells the recipient they aren't allowed to open the file
        return sendError(res, 500, "Internal server error retrieving key.");
      }

      // null when the fingerprint isn't a recipient
      res.json(data);
    } catch (error) {
      console.error("Recipient key lookup failed:", error);
      sendError(res, 500, "Internal server error retrieving key.");
    }
  },
);

// DELETE /file/:fileId - delete an upload before its metadata is saved
app.delete("/file/:fileId", metadataWriteLimiter, async (req, res) => {
  const { fileId } = req.params;

  try {
    if (!FILE_ID_PATTERN.test(fileId)) {
      return sendError(res, 400, "Invalid file ID format.");
    }

    const uploadToken = req.headers["x-upload-token"];
    if (!uploadToken) {
      return sendError(
        res,
        401,
        "Missing upload token. Files can only be deleted by the original uploader.",
      );
    }

    if (!(await consumeUploadToken(fileId, uploadToken))) {
      return sendError(res, 401, "Invalid or expired upload token.");
    }

    try {
      await deleteObject(fileId);
    } catch (error) {
      if (!isNotFound(error)) {
        console.error(`Failed to delete ${fileId} from R2:`, error.message);
        return sendError(res, 500, "Failed to delete file from storage.");
      }
    }

    // The file is gone, so a leftover row only lasts until the expiry cleanup
    const { error: dbError } = await supabase
      .from("files")
      .delete()
      .eq("id", fileId);
    if (dbError) {
      console.warn(`Failed to delete metadata for ${fileId}:`, dbError.message);
    }

    console.log(`Deleted by uploader: ${fileId}`);
    res.json({ success: true, message: "File deleted successfully." });
  } catch (error) {
    console.error("File deletion failed:", error);
    sendError(res, 500, "Internal server error during file deletion.");
  }
});

// =============================================================================
// Public key directory
// =============================================================================
// Usernames make people easy to find. Fingerprints are what users compare to
// check they have the right key.

const PUBLIC_KEY_COLUMNS =
  "id, username, fingerprint, encryption_public_key, signing_public_key";

function toPublicIdentity(row) {
  return {
    id: row.id,
    username: row.username,
    displayName: `@${row.username}`,
    fingerprint: row.fingerprint,
    encryptionPublicKey: row.encryption_public_key,
    signingPublicKey: row.signing_public_key,
  };
}

/** Find an identity by id, username or fingerprint. Returns null if not found. */
async function findIdentity(column, value) {
  const { data, error } = await supabase
    .from("public_keys")
    .select(PUBLIC_KEY_COLUMNS)
    .eq(column, value)
    .single();
  return error || !data ? null : toPublicIdentity(data);
}

/**
 * Check a registration's ownership proof: an ECDSA signature over
 * "id:username:timestamp:nonce", made within the last few minutes with a nonce
 * that hasn't been used before.
 * @returns {[number, string]|null} An HTTP status and error, or null if valid
 */
async function checkOwnershipProof({ id, username, proof, signingKey }) {
  const { signature, timestamp, nonce } = proof;

  if (!signature || !timestamp || !nonce) {
    return [
      400,
      "Invalid ownership proof format. Required: signature, timestamp, nonce.",
    ];
  }

  if (!NONCE_PATTERN.test(nonce)) {
    return [400, "Invalid nonce format."];
  }

  const proofTime = new Date(timestamp).getTime();
  if (
    Number.isNaN(proofTime) ||
    Math.abs(Date.now() - proofTime) > OWNERSHIP_PROOF_MAX_AGE_MS
  ) {
    return [400, "Ownership proof expired. Please try again."];
  }

  if (!(await consumeOwnershipNonce(nonce))) {
    console.warn(`Rejected a reused ownership proof for @${username}`);
    return [400, "Ownership proof already used. Please generate a new one."];
  }

  const publicKey = await webcrypto.subtle.importKey(
    "jwk",
    signingKey,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
  const isValid = await webcrypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    Buffer.from(signature, "base64"),
    Buffer.from(`${id}:${username}:${timestamp}:${nonce}`, "utf-8"),
  );

  if (!isValid) {
    console.warn(`Rejected an invalid ownership proof for @${username}`);
    return [401, "Invalid ownership proof signature."];
  }

  return null;
}

// POST /pubkey - register or update a public key (requires an ownership proof)
app.post("/pubkey", pubkeyLimiter, async (req, res) => {
  try {
    const {
      id,
      username,
      encryptionPublicKey,
      signingPublicKey,
      fingerprint,
      ownershipProof,
    } = req.body;

    if (!id || !encryptionPublicKey || !fingerprint || !username) {
      return sendError(
        res,
        400,
        "Missing required fields: id, username, encryptionPublicKey, fingerprint",
      );
    }

    if (
      typeof username !== "string" ||
      typeof fingerprint !== "string" ||
      typeof encryptionPublicKey !== "object"
    ) {
      return sendError(res, 400, "Invalid field types.");
    }

    if (!IDENTITY_ID_PATTERN.test(id)) {
      return sendError(res, 400, "Invalid ID format.");
    }

    const cleanUsername = username.toLowerCase().trim();
    if (!USERNAME_PATTERN.test(cleanUsername)) {
      return sendError(
        res,
        400,
        "Username must be 3-20 characters, lowercase letters, numbers, and underscores only.",
      );
    }

    if (!SHA256_HEX_PATTERN.test(fingerprint)) {
      return sendError(res, 400, "Invalid fingerprint format.");
    }

    const computedFingerprint = computeFingerprint(encryptionPublicKey);
    if (computedFingerprint !== fingerprint.toLowerCase()) {
      return sendError(res, 400, "Fingerprint does not match public key.");
    }

    // The ID is the start of the fingerprint, which ties it to the encryption key,
    // so nobody can register an ID that isn't theirs
    if (id !== computedFingerprint.slice(0, 32)) {
      return sendError(
        res,
        400,
        "ID must be derived from encryption public key.",
      );
    }

    if (!signingPublicKey || !ownershipProof) {
      return sendError(
        res,
        400,
        "Ownership proof required. Please provide signingPublicKey and ownershipProof.",
      );
    }

    // Anyone can compute an ID from the public encryption key, so an existing
    // identity can only be updated with a proof from its registered signing key.
    // Otherwise anyone could replace its signing key or username.
    const { data: existingIdentity, error: lookupError } = await supabase
      .from("public_keys")
      .select("signing_public_key")
      .eq("id", id)
      .maybeSingle();

    if (lookupError) {
      console.error("Public key lookup failed:", lookupError.message);
      return sendError(res, 500, "Failed to register public key.");
    }

    const trustedSigningKey =
      existingIdentity?.signing_public_key ?? signingPublicKey;

    let proofError;
    try {
      proofError = await checkOwnershipProof({
        id,
        username: cleanUsername,
        proof: ownershipProof,
        signingKey: trustedSigningKey,
      });
    } catch (error) {
      console.error(
        `Ownership proof check failed for @${cleanUsername}:`,
        error.message,
      );
      return sendError(res, 400, "Failed to verify ownership proof.");
    }
    if (proofError) {
      return sendError(res, ...proofError);
    }

    const { data: usernameOwner } = await supabase
      .from("public_keys")
      .select("id")
      .eq("username", cleanUsername)
      .neq("id", id)
      .single();

    if (usernameOwner) {
      return sendError(
        res,
        409,
        "Username already taken. Please choose another.",
      );
    }

    const { error } = await supabase.from("public_keys").upsert({
      id,
      username: cleanUsername,
      fingerprint: computedFingerprint,
      encryption_public_key: encryptionPublicKey,
      signing_public_key: trustedSigningKey,
      updated_at: new Date().toISOString(),
    });

    if (error) {
      // Unique violation: another request claimed this username first
      if (error.code === "23505") {
        return sendError(
          res,
          409,
          "Username already taken. Please choose another.",
        );
      }
      console.error("Public key registration failed:", error.message);
      return sendError(res, 500, "Failed to register public key.");
    }

    console.log(
      `Registered @${cleanUsername} (${computedFingerprint.slice(0, 8)}...)`,
    );
    res.status(201).json({
      success: true,
      message: "Public key registered successfully.",
      username: cleanUsername,
      fingerprint: computedFingerprint,
    });
  } catch (error) {
    console.error("Public key registration failed:", error);
    sendError(res, 500, "Internal server error.");
  }
});

// GET /pubkey/username/:username - look up a user by username
app.get("/pubkey/username/:username", pubkeyLimiter, async (req, res) => {
  const startTime = Date.now();
  try {
    const username = req.params.username.toLowerCase().trim();
    if (!USERNAME_PATTERN.test(username)) {
      await waitUntilElapsed(startTime, MIN_LOOKUP_TIME_MS);
      return sendError(res, 400, "Invalid username format.");
    }

    const identity = await findIdentity("username", username);
    await waitUntilElapsed(startTime, MIN_LOOKUP_TIME_MS);
    if (!identity) {
      return sendError(res, 404, "User not found.");
    }
    res.json(identity);
  } catch (error) {
    await waitUntilElapsed(startTime, MIN_LOOKUP_TIME_MS);
    console.error("Username lookup failed:", error);
    sendError(res, 500, "Internal server error.");
  }
});

// GET /pubkey/fingerprint/:fingerprint - look up a user by fingerprint
app.get("/pubkey/fingerprint/:fingerprint", pubkeyLimiter, async (req, res) => {
  const startTime = Date.now();
  try {
    const fingerprint = req.params.fingerprint.toLowerCase();
    if (!SHA256_HEX_PATTERN.test(fingerprint)) {
      await waitUntilElapsed(startTime, MIN_LOOKUP_TIME_MS);
      return sendError(res, 400, "Invalid fingerprint format.");
    }

    const identity = await findIdentity("fingerprint", fingerprint);
    await waitUntilElapsed(startTime, MIN_LOOKUP_TIME_MS);
    if (!identity) {
      return sendError(res, 404, "Public key not found.");
    }
    res.json(identity);
  } catch (error) {
    await waitUntilElapsed(startTime, MIN_LOOKUP_TIME_MS);
    console.error("Fingerprint lookup failed:", error);
    sendError(res, 500, "Internal server error.");
  }
});

// GET /pubkey/:id - look up a user by ID
app.get("/pubkey/:id", pubkeyLimiter, async (req, res) => {
  try {
    const { id } = req.params;
    if (!IDENTITY_ID_PATTERN.test(id)) {
      return sendError(res, 400, "Invalid ID format.");
    }

    const identity = await findIdentity("id", id);
    if (!identity) {
      return sendError(res, 404, "Public key not found.");
    }
    res.json(identity);
  } catch (error) {
    console.error("Public key lookup failed:", error);
    sendError(res, 500, "Internal server error.");
  }
});

// GET /pubkey/check/:username - check whether a username is available
app.get("/pubkey/check/:username", pubkeyLimiter, async (req, res) => {
  try {
    const username = req.params.username.toLowerCase().trim();
    if (!USERNAME_PATTERN.test(username)) {
      return res.json({ available: false, reason: "Invalid format" });
    }

    const { data } = await supabase
      .from("public_keys")
      .select("id")
      .eq("username", username)
      .single();

    res.json({ available: !data });
  } catch (error) {
    console.error("Username check failed:", error);
    res.json({ available: false, reason: "Error checking availability" });
  }
});

// =============================================================================
// Error handling
// =============================================================================

const CLIENT_ERROR_MESSAGES = {
  400: "Invalid request.",
  403: "Request not allowed.",
  404: "Not found.",
  413: "Request too large.",
};

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);

  // Malformed JSON, oversized bodies, blocked origins and bad uploads are client
  // errors, not server faults
  let status = error.status || error.statusCode || 500;
  if (error instanceof multer.MulterError) {
    status = error.code === "LIMIT_FILE_SIZE" ? 413 : 400;
  }

  const message = CLIENT_ERROR_MESSAGES[status];
  if (!message) {
    console.error("Unhandled error:", error);
    return sendError(res, 500, "Internal server error.");
  }
  sendError(res, status, message);
});

// =============================================================================
// Startup and shutdown
// =============================================================================

const server = app.listen(PORT, () => {
  console.log(`CrypShare server running on port ${PORT}`);
});

cleanupExpiredFiles();
cleanupAbandonedUploads();
setInterval(cleanupExpiredFiles, CLEANUP_INTERVAL_MS);
setInterval(cleanupAbandonedUploads, CLEANUP_INTERVAL_MS);
setInterval(cleanupUsedNonces, NONCE_CLEANUP_INTERVAL_MS);

function shutdown(signal) {
  console.log(`${signal} received, shutting down`);
  server.close(() => process.exit(0));
  setTimeout(() => {
    console.error("Forced shutdown after 10s");
    process.exit(1);
  }, 10000);
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
