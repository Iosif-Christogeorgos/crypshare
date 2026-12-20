<p align="center">
  <img src="frontend/favicon.svg" width="80" alt="CrypShare logo"/>
</p>

<h1 align="center">CrypShare</h1>

<p align="center">
  <strong>Zero-knowledge, end-to-end encrypted file sharing</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://github.com/Iosif-Christogeorgos/crypshare/actions/workflows/ci.yml"><img src="https://github.com/Iosif-Christogeorgos/crypshare/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Encryption-AES--256--GCM-00d4ff.svg" alt="Encryption: AES-256-GCM">
  <img src="https://img.shields.io/badge/Node.js-22.13+-339933.svg" alt="Node.js 22.13+">
</p>

<p align="center">
  Files are encrypted in the browser, so <strong>the server only stores ciphertext</strong>.<br/>
  No accounts or passwords. Files expire automatically.
</p>

---

## Overview

CrypShare encrypts files in the browser with AES-256-GCM before they are uploaded, so the server never sees their contents, names or keys. A recipient decrypts the file in their own browser, using either the key in the share link or, for files sent to specific people, a key wrapped for them with ECDH.

A stolen database or storage bucket doesn't expose any files, and a file altered in storage fails to decrypt. [SECURITY.md](SECURITY.md) sets out exactly what CrypShare does and doesn't protect against, including the limits of trusting the server that delivers the code.

## Features

### Two ways to share

| Mode             | How it works                                                             | Best for                             |
| ---------------- | ------------------------------------------------------------------------ | ------------------------------------ |
| **Quick Share**  | The file key travels in the link's `#` fragment, which is never uploaded | One-off transfers with no setup      |
| **Secure Share** | The file key is wrapped for each chosen contact, and the file is signed  | Sending to people you know, verified |

### Security

| Feature           | Protects against             | How                                                      |
| ----------------- | ---------------------------- | -------------------------------------------------------- |
| File integrity    | Stored files being altered   | Each chunk authenticated with its position (AES-GCM AAD) |
| Sender signatures | Impersonation                | ECDSA signatures checked against your saved contacts     |
| Key verification  | Swapped public keys          | Fingerprints computed locally, to compare out of band    |
| Recipient privacy | Recipients seeing each other | Separate recipient table, looked up per fingerprint      |
| Abuse limits      | Resource exhaustion          | Rate limits, size limits, statement timeouts, validation |
| Identity backups  | Losing your keys or device   | Password-encrypted backups (PBKDF2 and AES-GCM)          |
| Cleanup           | Files outliving their expiry | Scheduled cleanup plus R2 lifecycle rules                |

## Architecture

```mermaid
flowchart LR
    subgraph Browser ["Browser"]
        UI[Web UI]
        WC[WebCrypto<br/>encrypt · sign · decrypt]
        IDB[(IndexedDB<br/>your keys + contacts)]
    end

    API[Express API<br/>validation · rate limits<br/>upload tokens]

    R2[(Cloudflare R2<br/>encrypted files)]

    subgraph DB ["Supabase"]
        FILES[files<br/>metadata + expiry]
        RECIP[file_recipients<br/>wrapped file keys]
        PUBKEYS[public_keys<br/>username directory]
        TOKENS[upload_tokens<br/>hashed tokens]
    end

    UI --- WC
    IDB --- WC
    WC <-->|ciphertext, wrapped keys,<br/>public keys only| API
    API <--> R2
    API <--> FILES
    API <--> RECIP
    API <--> PUBKEYS
    API <--> TOKENS

    style RECIP fill:#1a1a2e,stroke:#00ff41,stroke-width:2px
    style WC fill:#1a1a2e,stroke:#00d4ff,stroke-width:2px
    style IDB fill:#1a1a2e,stroke:#8b5cf6,stroke-width:2px
```

Private keys and file keys stay in the browser. The server only handles ciphertext, wrapped keys and public keys.

### Data flow

A Secure Share upload and download:

```mermaid
sequenceDiagram
    autonumber
    participant S as Sender's browser
    participant API as Express API
    participant R2 as Cloudflare R2
    participant DB as Supabase
    participant R as Recipient's browser

    Note over S,DB: Earlier, the sender added the recipient by username.<br/>Their public key was fetched once and saved as a contact in IndexedDB.
    S->>S: Generate a file key, hash and sign the file,<br/>wrap the file key for each recipient (ECDH)
    S->>API: POST /upload-stream (encrypted chunks)
    API->>R2: Store ciphertext
    API->>DB: Store hashed upload token
    API-->>S: File ID + one-time upload token
    S->>API: POST /metadata (token, metadata, wrapped keys)
    API->>DB: Spend token, insert files + file_recipients
    S-->>R: Share the link
    R->>API: GET /metadata, GET /recipient-key for its own fingerprint
    API->>DB: Look up metadata and that one wrapped key
    R->>API: GET /download
    API->>R2: Fetch ciphertext
    R->>R: Unwrap the file key, decrypt,<br/>check the signature against contacts
```

Quick Share skips the recipients and the signature: the file key goes in the link's `#` fragment, which browsers never send to the server.

## Security model

### What the server can see

| Data            | Stored on the server                                                                     |
| --------------- | ---------------------------------------------------------------------------------------- |
| File content    | Ciphertext only                                                                          |
| File name       | Encrypted. Signed files also store a hash of it                                          |
| File key        | Never. Link keys stay in the `#` fragment; recipient keys are encrypted to the recipient |
| Recipients      | Their key fingerprints, which map to usernames in the directory                          |
| Sender          | Name and public key, for signed files                                                    |
| Plaintext hash  | SHA-256 for Secure Share files, which can confirm a guessed file                         |
| Access patterns | File sizes, timestamps and IP addresses                                                  |

### File integrity

Files use a chunked AES-256-GCM format. Each chunk's position and the total chunk count are authenticated as additional data, so reordering, removing, duplicating or appending chunks makes decryption fail. Database triggers also stop metadata such as a file's hash, size and expiry being changed through normal queries, though someone with full database access could remove them.

### Sender signatures

A signature's name and key come from the uploader, so a valid signature alone doesn't prove who sent a file. CrypShare checks that the signature covers the decrypted file, then shows the sender as confirmed only if the signing key belongs to one of your contacts.

### Client-side fingerprints

Fingerprints are computed in the browser, as the SHA-256 of the key in canonical JSON, never taken from the server. This proves a fingerprint matches the key you received. To rule out a swapped key, compare the fingerprint with the other person over another channel.

### Separate recipient table

Wrapped file keys are kept in their own `file_recipients` table rather than in the file's metadata:

| Table             | Holds                                                                     |
| ----------------- | ------------------------------------------------------------------------- |
| `files`           | Size, content hash, expiry and metadata such as the signature             |
| `file_recipients` | One row per recipient: the file ID, their fingerprint and the wrapped key |

A recipient asks for the key matching their own fingerprint, so recipients can't list each other. The server does hold the full list, because it stores the rows.

## Getting started

### Prerequisites

- **Node.js** 22.13 or later
- A **Supabase** project (the free tier works)
- A **Cloudflare R2** bucket (the free tier includes 10 GB)

### Installation

```bash
git clone https://github.com/Iosif-Christogeorgos/crypshare.git
cd crypshare/backend
npm install
cp .env.example .env   # then fill in your values
npm start              # serves the app on http://localhost:3000
```

### Environment variables

Set these in `backend/.env`:

| Variable                    | Required | Description                                                                                                                                                                                  |
| --------------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SUPABASE_URL`              | Yes      | Your Supabase project URL                                                                                                                                                                    |
| `SUPABASE_SERVICE_ROLE_KEY` | Yes      | The service role key. It's only used by the server                                                                                                                                           |
| `R2_ENDPOINT`               | Yes      | `https://<account-id>.r2.cloudflarestorage.com`                                                                                                                                              |
| `R2_ACCESS_KEY_ID`          | Yes      | R2 API token access key                                                                                                                                                                      |
| `R2_SECRET_ACCESS_KEY`      | Yes      | R2 API token secret                                                                                                                                                                          |
| `R2_BUCKET_NAME`            | Yes      | The bucket that stores encrypted files                                                                                                                                                       |
| `PORT`                      | No       | Defaults to 3000                                                                                                                                                                             |
| `ALLOWED_ORIGINS`           | No       | Comma-separated origins the app is served from. Browsers send an `Origin` header with uploads, so set this when hosting on your own domain. Defaults to `crypshare.app` and `localhost:3000` |

### Database setup

Open the SQL Editor in your Supabase project, paste in the contents of `backend/schema.sql` and run it. It creates:

- **Tables:** `files`, `file_recipients`, `public_keys`, `upload_tokens` and `ownership_nonces`
- **Row-level security** on every table, with no policies. Only the server reaches the database, using the service role key
- **Triggers** that stop a file's hash, size, expiry and signature being changed
- **Functions** for looking up metadata and recipient keys, and for spending upload tokens and nonces

The schema can be re-run safely on an existing database, which is how to apply updates. It also removes columns, policies and functions left over from earlier versions.

### R2 lifecycle rules

The server deletes expired files and abandoned uploads itself. As a backstop, add these rules to the bucket in the Cloudflare dashboard:

| Rule                     | Action | Condition                                   |
| ------------------------ | ------ | ------------------------------------------- |
| Abort incomplete uploads | Delete | After 1 day                                 |
| Delete expired files     | Delete | After 8 days (the 7-day maximum plus a day) |

### Development

Run these from `backend/`. No cloud accounts are needed: the tests run the real server against an in-memory stand-in for Supabase and R2, and run the schema on a real Postgres engine.

```bash
npm run dev            # Start the server and restart it on changes
npm test               # Run all tests
npm run test:watch     # Re-run tests on changes
npm run lint           # Lint the backend and frontend
npm run format         # Format the repository with Prettier
npm run format:check   # Check formatting, as CI does
```

## Usage

### Quick Share

1. Open **Quick Share**.
2. Choose how long the file lasts, from 1 hour to 7 days.
3. Drop in or select a file.
4. Select **Encrypt & Upload**.
5. Send the link. Anyone with it can download the file until it expires.

> The key after the `#` stays in the browser and is never sent to the server.

### Secure Share

1. Open **Secure Share**.
2. The first time, choose a username. Your key pairs are generated in the browser and only the public keys are published.
3. Add recipients by searching for their username.
4. Select the recipients, then upload the file.
5. Send the link. Only the selected recipients can decrypt it.

### Identity backup

Your keys live only in this browser. To keep them safe:

1. Select **Export Backup** in the Identity Vault.
2. Choose a strong password of at least 8 characters.
3. Store the downloaded `.json` file somewhere safe. **Restore from Backup** brings the identity back on any browser.

> [!WARNING]
> If you lose both your browser data and your backup, the identity can't be recovered.

## API reference

### Files

| Endpoint                              | Method   | Description                                                           |
| ------------------------------------- | -------- | --------------------------------------------------------------------- |
| `/upload`                             | `POST`   | Upload ciphertext as a multipart form                                 |
| `/upload-stream`                      | `POST`   | Upload ciphertext as a raw stream (large files)                       |
| `/download/:fileId`                   | `GET`    | Download ciphertext                                                   |
| `/download/:fileId`                   | `HEAD`   | Check a file exists and get its size                                  |
| `/file/:fileId`                       | `DELETE` | Delete an upload before its metadata is saved (requires upload token) |
| `/metadata/:fileId`                   | `POST`   | Store file metadata (requires upload token)                           |
| `/metadata/:fileId`                   | `GET`    | Retrieve file metadata                                                |
| `/recipient-key/:fileId/:fingerprint` | `GET`    | Get the encrypted key for a recipient                                 |

Files are limited to 375 MB, and longer expiry times allow smaller files:

| Expiry   | 1 hour | 6 hours | 24 hours | 3 days | 7 days |
| -------- | ------ | ------- | -------- | ------ | ------ |
| Max size | 375 MB | 250 MB  | 125 MB   | 50 MB  | 25 MB  |

The server checks the stored size against the expiry when metadata is saved.

Each upload returns a one-time upload token, used either to save its metadata or to delete the upload. Malformed metadata is rejected without using up the token. If saving fails after the token is used, or the file is too large for its expiry, the upload is deleted. An upload whose metadata isn't saved within an hour is also deleted.

### Identities

| Endpoint                           | Method | Description                                        |
| ---------------------------------- | ------ | -------------------------------------------------- |
| `/pubkey`                          | `POST` | Register or update a public key (requires a proof) |
| `/pubkey/:id`                      | `GET`  | Look up a user by ID                               |
| `/pubkey/username/:username`       | `GET`  | Look up a user by username                         |
| `/pubkey/fingerprint/:fingerprint` | `GET`  | Look up a user by fingerprint                      |
| `/pubkey/check/:username`          | `GET`  | Check whether a username is available              |

## Cryptography

| Purpose           | Algorithm        | Parameters                                                  |
| ----------------- | ---------------- | ----------------------------------------------------------- |
| File encryption   | AES-256-GCM      | 256-bit key, 96-bit IV, 64 KB chunks, position bound as AAD |
| Key exchange      | ECDH             | P-256 (secp256r1)                                           |
| Signatures        | ECDSA            | P-256 with SHA-256                                          |
| Fingerprints      | SHA-256          | Canonical JSON of the JWK                                   |
| Backup encryption | PBKDF2 + AES-GCM | 600,000 iterations, 256-bit key                             |

## Project structure

```
├── .github/                        CI workflow and Dependabot config
├── backend/
│   ├── server.js                   Express API and static file server
│   ├── schema.sql                  Database schema, safe to re-run
│   ├── .env.example                Environment variable template
│   ├── eslint.config.js
│   └── tests/                      API, crypto, schema and UI tests
├── frontend/
│   ├── index.html                  Landing page
│   ├── quick.html, quick.js        Quick Share
│   ├── secure.html, secure.js      Secure Share
│   ├── download.html, download.js  Download and decrypt
│   ├── crypto.js                   File format and WebCrypto operations
│   ├── identity.js                 Identity keys, contacts and backups (IndexedDB)
│   ├── recipients.js               Contact list and recipient selection
│   ├── file-handler.js             File selection and size limits
│   ├── expiry.js                   Expiry selection and countdown
│   ├── ui-utils.js                 Alerts, toasts and progress
│   ├── encryption-animation.js     Upload overlay animation
│   └── styles.css                  Styles for every page
├── Dockerfile
├── LICENSE
├── README.md
└── SECURITY.md                     Threat model and how to report vulnerabilities
```

## Security considerations

**CrypShare protects against:**

- Theft of the database or storage bucket, as files are encrypted in the browser
- Stored files being altered, reordered or cut short
- Uploaders impersonating your contacts
- Identity takeover and replayed registration requests
- Recipients discovering each other

**CrypShare does not protect against:**

- A server that delivers modified code, which applies to all browser-based encryption
- Key substitution, unless you compare fingerprints over another channel
- A compromised device or browser
- Weak identity backup passwords
- Being forced to hand over your keys
- Traffic analysis, such as timing and file sizes

See [SECURITY.md](SECURITY.md) for the full threat model and how to report a vulnerability.

## License

Released under the [MIT License](LICENSE).

## Acknowledgments

- [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API): browser-native cryptography
- [Supabase](https://supabase.com): hosted Postgres
- [Cloudflare R2](https://www.cloudflare.com/r2/): S3-compatible object storage
- [Lucide](https://lucide.dev): icons
- [GSAP](https://gsap.com): animations
