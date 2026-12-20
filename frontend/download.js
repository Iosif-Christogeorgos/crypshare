// =============================================================================
// CrypShare - Download & Decryption Module (ES Module - Hybrid E2EE)
// =============================================================================
// Supports both:
// 1. Link-based access - AES key from URL fragment
// 2. Identity-based access - Decrypt AES key using user's private key
// =============================================================================

import * as CryptoModule from "./crypto.js";
import * as IdentityManager from "./identity.js";
import {
  showAlert,
  hideAlert,
  escapeHtml,
  updateStep,
  formatExpiryDuration,
} from "./ui-utils.js";
import {
  hapticSuccess,
  hapticHeavy,
  hapticError,
} from "./haptics.js";

// Security: Enable post-decryption integrity verification
const ENABLE_INTEGRITY_CHECK = true;

let currentIdentity = null;
let fileMetadata = null;

// Threshold for streaming download (100MB)
const STREAMING_DOWNLOAD_THRESHOLD = 100 * 1024 * 1024;

// Check if File System Access API is available for true streaming downloads
function supportsFileSystemAccess() {
  return typeof window.showSaveFilePicker === "function";
}

/**
 * Update the expiry notice on the download page based on metadata.
 * Falls back to generic message if expiry info is not available.
 */
function updateExpiryNotice() {
  const expiryNoticeText = document.getElementById("expiryNoticeText");
  if (!expiryNoticeText) return;

  if (fileMetadata?.expiryHours) {
    // Use expiryHours from metadata for exact duration
    const duration = escapeHtml(formatExpiryDuration(fileMetadata.expiryHours));
    expiryNoticeText.innerHTML = `This link expires <strong>${duration}</strong> after upload`;
  } else if (fileMetadata?.expiresAt) {
    // Calculate remaining time from expiresAt timestamp
    const now = Date.now();
    const remaining = fileMetadata.expiresAt - now;
    if (remaining > 0) {
      const hoursRemaining = Math.ceil(remaining / (1000 * 60 * 60));
      if (hoursRemaining < 1) {
        expiryNoticeText.innerHTML = `This link expires in <strong>less than 1 hour</strong>`;
      } else if (hoursRemaining < 24) {
        expiryNoticeText.innerHTML = `This link expires in <strong>${hoursRemaining} hour${
          hoursRemaining !== 1 ? "s" : ""
        }</strong>`;
      } else {
        const daysRemaining = Math.ceil(hoursRemaining / 24);
        expiryNoticeText.innerHTML = `This link expires in <strong>${daysRemaining} day${
          daysRemaining !== 1 ? "s" : ""
        }</strong>`;
      }
    } else {
      expiryNoticeText.innerHTML = `This link may have <strong>expired</strong>`;
    }
  } else {
    // Default fallback - most files use 24 hour default
    expiryNoticeText.innerHTML = `This link expires <strong>24 hours</strong> after upload`;
  }
}

// =============================================================================
// Link Validation on Page Load
// =============================================================================

async function validateDownloadLink() {
  const urlParams = new URLSearchParams(window.location.search);
  const fileId = urlParams.get("id");
  const keyString = window.location.hash.substring(1);

  // Check if file ID is present
  if (!fileId) {
    showInvalidLinkPage(
      "Invalid Link",
      "This download link is invalid or incomplete. Please make sure you have the complete URL.",
    );
    return;
  }

  // Validate fileId format (new format: 64 hex chars, no timestamp)
  if (!/^file-[a-f0-9]{64}\.bin$/.test(fileId)) {
    showInvalidLinkPage(
      "Invalid Link",
      "This download link appears to be malformed. Please check the URL and try again.",
    );
    return;
  }

  // Check if file exists on server
  try {
    const response = await fetch(`/download/${encodeURIComponent(fileId)}`, {
      method: "HEAD",
    });

    if (response.status === 404) {
      showInvalidLinkPage(
        "File Not Found",
        "This file has expired or been deleted. Files are automatically removed after their expiry period.",
      );
      return;
    }

    if (!response.ok) {
      showInvalidLinkPage(
        "File Unavailable",
        "Unable to access this file. Please try again later or request a new link.",
      );
      return;
    }

    // Try to fetch metadata
    await fetchMetadata(fileId);

    // Load user identity
    await loadUserIdentity();

    // Update expiry notice with actual metadata
    updateExpiryNotice();

    // Determine access mode
    if (keyString) {
      // Link-based access available
      showDownloadReady("link");
    } else if (fileMetadata && (await canDecryptWithIdentity())) {
      // Identity-based access available (checked both new table and legacy metadata)
      showDownloadReady("identity");
    } else if (fileMetadata && fileMetadata.accessModes?.includes("identity")) {
      // File has identity-based access but user doesn't have matching identity
      // This replaces the old check for encryptedKeys.length > 0
      showIdentityRequiredPage();
    } else {
      // No key in URL and no identity access
      showInvalidLinkPage(
        "Missing Decryption Key",
        "This link does not contain the decryption key. You may need to use identity-based access or request a new link.",
      );
    }
  } catch (error) {
    console.error("Validation error:", error);
    if (error instanceof DetailsUnavailableError) {
      showInvalidLinkPage(
        "File Details Unavailable",
        error.status === 429
          ? "Too many requests from your network. Please wait a few minutes, then reload this page."
          : "This file's details, such as its signature, couldn't be loaded. Please try again in a few minutes.",
      );
      return;
    }
    showInvalidLinkPage(
      "Connection Error",
      "Unable to verify file availability. Please check your connection and try again.",
    );
    return;
  }
}

/**
 * A file's details (metadata or recipient key) couldn't be loaded. Not the same as
 * the file having none: treating it that way would show a signed file as unsigned,
 * skip its integrity check, or tell a recipient they can't open it.
 */
class DetailsUnavailableError extends Error {
  constructor(status) {
    super(`File details request failed: ${status}`);
    this.status = status;
  }
}

async function fetchMetadata(fileId) {
  const response = await fetch(`/metadata/${encodeURIComponent(fileId)}`);
  if (!response.ok) throw new DetailsUnavailableError(response.status);
  // null when the file has no metadata (expired, or a legacy link-only upload)
  fileMetadata = await response.json();
}

async function loadUserIdentity(retryCount = 0) {
  const MAX_RETRIES = 2;

  try {
    const hasIdentity = await IdentityManager.hasIdentity();

    if (hasIdentity) {
      currentIdentity = await IdentityManager.getLoadedIdentity();
    } else {
      currentIdentity = null;
    }
  } catch (error) {
    console.error("Failed to load identity:", error);

    // Retry on failure (IndexedDB can be flaky on some browsers)
    if (retryCount < MAX_RETRIES) {
      await new Promise((resolve) =>
        setTimeout(resolve, 100 * (retryCount + 1)),
      );
      return loadUserIdentity(retryCount + 1);
    }

    currentIdentity = null;
  }
}

// Cache for encrypted key fetched from segregated storage
let cachedEncryptedKey = null;

/**
 * Check if current identity can decrypt this file.
 * Checks both: 1) New segregated file_recipients table, 2) Legacy metadata.encryptedKeys
 * @returns {Promise<boolean>} True if identity can decrypt
 */
async function canDecryptWithIdentity() {
  if (!currentIdentity) {
    return false;
  }

  // Try to fetch encrypted key from new segregated storage first
  cachedEncryptedKey = await fetchEncryptedKeyForRecipient();
  if (cachedEncryptedKey) {
    return true;
  }

  // Fallback: Check legacy metadata.encryptedKeys (for files uploaded before migration)
  if (fileMetadata?.encryptedKeys?.length > 0) {
    const legacyKey = fileMetadata.encryptedKeys.find(
      (ek) => ek.recipientFingerprint === currentIdentity.fingerprint,
    );
    if (legacyKey) {
      cachedEncryptedKey = legacyKey;
      return true;
    }
  }

  return false;
}

/**
 * Fetch encrypted key from segregated file_recipients table.
 * SECURITY: Uses fingerprint-based lookup - only the private key holder can decrypt.
 * @returns {Promise<Object|null>} The encrypted key bundle or null
 */
async function fetchEncryptedKeyForRecipient() {
  if (!currentIdentity || !fileMetadata) {
    return null;
  }

  // Extract file ID from URL
  const urlParams = new URLSearchParams(window.location.search);
  const fileId = urlParams.get("id");
  if (!fileId) {
    return null;
  }

  // SECURITY: Normalize fingerprint to lowercase for consistent lookup
  const normalizedFingerprint = currentIdentity.fingerprint.toLowerCase();
  const response = await fetch(
    `/recipient-key/${encodeURIComponent(fileId)}/${encodeURIComponent(normalizedFingerprint)}`,
  );
  if (!response.ok) throw new DetailsUnavailableError(response.status);
  return await response.json(); // The encrypted key, or null if not a recipient
}

/**
 * Get the matching encrypted key for current identity.
 * Uses cached value from canDecryptWithIdentity() check.
 * @returns {Object|null} The encrypted key bundle or null
 */
function getMatchingEncryptedKey() {
  // Return cached key from canDecryptWithIdentity() check
  return cachedEncryptedKey;
}

// =============================================================================
// Page Display Functions
// =============================================================================

function showInvalidLinkPage(title, message) {
  const card = document.querySelector(".card");
  card.innerHTML = `
    <div class="logo justify-center">
      <img src="logo.svg" alt="CrypShare" class="logo-icon" />
      <div class="logo-text">Cryp<span>Share</span></div>
    </div>

    <span class="download-icon"><svg class="lucide-icon" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/></svg></span>

    <h2 class="justify-center">${title}</h2>
    <p>${message}</p>

    <a href="/" class="btn btn-primary text-decoration-none d-inline-flex items-center justify-center gap-2">
      <span><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg></span> Upload a New File
    </a>

    <div class="security-badge">
      <span class="security-badge-icon"><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5"/><path d="M9 18h6"/><path d="M10 22h4"/></svg></span>
      <span>Need help? Make sure you have the complete share link</span>
    </div>
  `;
}

function showIdentityRequiredPage() {
  const card = document.querySelector(".card");
  // Note: With segregated storage, we can't show recipient count (that's the point - privacy!)
  // For legacy files with encryptedKeys in metadata, we could show count but choose not to for consistency
  const recipientInfo = "This file is encrypted for specific recipients.";

  card.innerHTML = `
    <div class="logo justify-center">
      <img src="logo.svg" alt="CrypShare" class="logo-icon" />
      <div class="logo-text">Cryp<span>Share</span></div>
    </div>

    <span class="download-icon"><svg class="lucide-icon" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/></svg></span>

    <h2 class="justify-center">Identity Required</h2>
    <p>
      This file requires identity-based decryption. ${recipientInfo}
    </p>

    ${
      currentIdentity
        ? `
      <div class="identity-info">
        <span class="identity-badge"><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 10h2"/><path d="M16 14h2"/><path d="M6.17 15a3 3 0 0 1 5.66 0"/><circle cx="9" cy="11" r="2"/><rect x="2" y="5" width="20" height="14" rx="2"/></svg></span>
        <span>Your identity: <strong>${escapeHtml(
          currentIdentity.displayName,
        )}</strong></span>
        <span class="fingerprint">${currentIdentity.fingerprint
          .substring(0, 16)
          .toUpperCase()}</span>
      </div>
      <p class="error-text">Your identity does not match any authorized recipient.</p>
    `
        : `
      <p>You need to set up your cryptographic identity to decrypt this file.</p>
      <a href="/" class="btn btn-secondary text-decoration-none d-inline-flex items-center justify-center gap-2 mb-4">
        <span><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 10h2"/><path d="M16 14h2"/><path d="M6.17 15a3 3 0 0 1 5.66 0"/><circle cx="9" cy="11" r="2"/><rect x="2" y="5" width="20" height="14" rx="2"/></svg></span> Set Up Identity
      </a>
    `
    }

    <a href="/" class="btn btn-primary text-decoration-none d-inline-flex items-center justify-center gap-2">
      <span><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg></span> Upload a New File
    </a>
  `;
}

function showDownloadReady(accessMode) {
  const accessModeEl = document.getElementById("accessMode");
  const signatureInfo = document.getElementById("signatureInfo");

  // Update access mode indicator
  if (accessModeEl) {
    if (accessMode === "identity") {
      accessModeEl.innerHTML = `
        <div class="access-mode-card access-identity">
          <div class="access-icon-badge identity">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>
            </svg>
          </div>
          <div class="access-details">
            <span class="access-label">Identity-Based Access</span>
            <span class="access-user">Decrypting as: ${escapeHtml(
              currentIdentity?.displayName || "Unknown",
            )}</span>
          </div>
        </div>
      `;
      accessModeEl.classList.add("show");
    } else {
      accessModeEl.innerHTML = `
        <div class="access-mode-card access-link">
          <div class="access-icon-badge link">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>
              <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>
            </svg>
          </div>
          <div class="access-details">
            <span class="access-label">Link-Based Access</span>
            <span class="access-user">Decryption key included in URL</span>
          </div>
        </div>
      `;
      accessModeEl.classList.add("show");
    }
  }

  // Show signature info if available
  if (signatureInfo && fileMetadata?.signature) {
    const signerName = fileMetadata.signature.signerDisplayName || "Unknown";
    const signerFingerprint =
      fileMetadata.signature.signerFingerprint
        ?.substring(0, 16)
        .toUpperCase() || "";

    signatureInfo.innerHTML = `
      <div class="signature-card-v2 signed">
        <div class="sig-header">
          <div class="sig-verified-icon">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
              <path d="M9 12l2 2 4-4"/>
              <path d="M12 3l1.5 1.5a2 2 0 002.5.25l1.5-.75a2 2 0 012.45.65l.75 1.5a2 2 0 002.1.85L24 6.5v11a2 2 0 01-2 2H2a2 2 0 01-2-2v-11l1.25.5a2 2 0 002.1-.85l.75-1.5a2 2 0 012.45-.65l1.5.75a2 2 0 002.5-.25L12 3z"/>
            </svg>
          </div>
          <div class="sig-status-text">
            <span class="sig-status-label">Signature Attached</span>
            <span class="sig-status-badge">NOT YET CHECKED</span>
          </div>
        </div>
        <div class="sig-body">
          <div class="sig-signer-row">
            <span class="sig-signer-label">Claims to be</span>
            <span class="sig-signer-name">${escapeHtml(signerName)}</span>
          </div>
          <button type="button" class="sig-fingerprint-toggle" aria-expanded="false">
            <svg class="sig-key-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>
            </svg>
            <span>View Fingerprint</span>
            <svg class="sig-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <path d="M6 9l6 6 6-6"/>
            </svg>
          </button>
          <div class="sig-fingerprint-panel" hidden>
            <div class="sig-fingerprint-content">
              <code class="sig-fingerprint-code">${
                escapeHtml(signerFingerprint) || "Not available"
              }</code>
              <button type="button" class="sig-copy-btn" title="Copy fingerprint">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                  <rect x="9" y="9" width="13" height="13" rx="2"/>
                  <path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/>
                </svg>
              </button>
            </div>
            <span class="sig-fingerprint-hint">Claimed by the uploader. The sender is only confirmed if they are in your contacts</span>
          </div>
        </div>
      </div>
    `;
    signatureInfo.classList.add("show");

    // Set up interactive fingerprint toggle
    const toggle = signatureInfo.querySelector(".sig-fingerprint-toggle");
    const panel = signatureInfo.querySelector(".sig-fingerprint-panel");
    const copyBtn = signatureInfo.querySelector(".sig-copy-btn");

    toggle?.addEventListener("click", () => {
      const expanded = toggle.getAttribute("aria-expanded") === "true";
      toggle.setAttribute("aria-expanded", !expanded);
      panel.hidden = expanded;
    });

    copyBtn?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(signerFingerprint || "");
        hapticSuccess(); // Feedback for successful copy
        copyBtn.classList.add("copied");
        setTimeout(() => copyBtn.classList.remove("copied"), 1500);
      } catch (e) {
        console.error("Copy failed:", e);
      }
    });
  } else if (signatureInfo) {
    signatureInfo.innerHTML = `
      <div class="signature-info-card unsigned">
        <div class="sig-icon-badge unsigned">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M12 19l7-7 3 3-7 7-3-3z"/>
            <path d="M18 13l-1.5-7.5L2 2l3.5 14.5L13 18l5-5z"/>
            <path d="M2 2l7.586 7.586"/>
          </svg>
        </div>
        <div class="sig-details">
          <span class="sig-label">Not Signed</span>
          <span class="sig-signer">Uploader identity not verified</span>
        </div>
      </div>
    `;
    signatureInfo.classList.add("show");
  }
}

/**
 * Show the signature verification step in the UI.
 */
function showSignatureStep() {
  const step5 = document.getElementById("step5");
  if (step5) {
    step5.style.display = "flex";
  }
}

// Run validation when page loads
// Use a more robust initialization that ensures all modules are ready
async function initializeDownloadPage() {
  await validateDownloadLink();

  // ==========================================================================
  // Event Listeners (replaces inline onclick handlers for strict CSP)
  // ==========================================================================
  document
    .getElementById("alertCloseBtn")
    ?.addEventListener("click", hideAlert);
  document
    .getElementById("downloadBtn")
    ?.addEventListener("click", startDownload);
}

document.addEventListener("DOMContentLoaded", initializeDownloadPage);

// =============================================================================
// Main Download & Decryption Process
// =============================================================================

// Icon SVGs for button states
const ICON_SPINNER =
  '<svg class="lucide-icon animate-spin" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>';
const ICON_DOWNLOAD =
  '<svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>';
const ICON_LOCK =
  '<svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>';
const ICON_SHIELD =
  '<svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/><path d="m9 12 2 2 4-4"/></svg>';
const ICON_CHECK =
  '<svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>';
const ICON_RETRY =
  '<svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>';

/**
 * Update the download button with current progress state.
 * @param {HTMLElement} btn - The button element
 * @param {string} phase - Current phase: 'downloading', 'decrypting', 'verifying', 'complete', 'error'
 * @param {number} progress - Progress percentage (0-100), optional for some phases
 */
function updateButtonProgress(btn, phase, progress = null) {
  switch (phase) {
    case "downloading":
      btn.innerHTML = `<span>${ICON_DOWNLOAD}</span> Downloading... ${progress !== null ? progress + "%" : ""}`;
      break;
    case "decrypting":
      btn.innerHTML = `<span>${ICON_LOCK}</span> Decrypting... ${progress !== null ? progress + "%" : ""}`;
      break;
    case "verifying":
      btn.innerHTML = `<span>${ICON_SHIELD}</span> Verifying integrity...`;
      break;
    case "preparing":
      btn.innerHTML = `<span>${ICON_SPINNER}</span> Preparing download...`;
      break;
    case "complete":
      btn.innerHTML = `<span>${ICON_CHECK}</span> Download Complete`;
      break;
    case "error":
      btn.innerHTML = `<span>${ICON_RETRY}</span> Retry Download`;
      break;
    default:
      btn.innerHTML = `<span>${ICON_SPINNER}</span> Processing...`;
  }
}

async function startDownload() {
  const btn = document.getElementById("downloadBtn");

  hideAlert();
  showStatus();

  btn.disabled = true;
  updateButtonProgress(btn, "preparing");

  try {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error(
        "Web Crypto API not available. Please use HTTPS or localhost.",
      );
    }

    // Get parameters from URL
    const urlParams = new URLSearchParams(window.location.search);
    const fileId = urlParams.get("id");
    const keyString = window.location.hash.substring(1);

    if (!fileId) {
      throw new Error("Invalid download link. Missing file ID.");
    }

    // Validate fileId format (new format: 64 hex chars, no timestamp)
    if (!/^file-[a-f0-9]{64}\.bin$/.test(fileId)) {
      throw new Error("Invalid file ID format.");
    }

    // Step 1: Check file size to decide streaming vs buffered
    const headResponse = await fetch(
      `/download/${encodeURIComponent(fileId)}`,
      {
        method: "HEAD",
      },
    );

    if (!headResponse.ok) {
      if (headResponse.status === 404) {
        throw new Error(
          "File not found. It may have been deleted or the link is invalid.",
        );
      }
      throw new Error(`Failed to fetch file: ${headResponse.status}`);
    }

    const contentLength = parseInt(
      headResponse.headers.get("Content-Length") || "0",
      10,
    );
    const useStreaming = contentLength > STREAMING_DOWNLOAD_THRESHOLD;

    updateStep("step1", "pending");

    // Step 2: Get decryption key (link-based or identity-based)
    let key;

    if (keyString) {
      // Link-based access: import key from URL fragment
      const jwk = {
        kty: "oct",
        k: keyString,
        alg: "A256GCM",
        ext: true,
      };

      try {
        key = await CryptoModule.importAESKeyFromJWK(jwk);
      } catch {
        throw new Error("Invalid decryption key. The link may be corrupted.");
      }
    } else {
      // Identity-based access: decrypt key using private key
      if (!currentIdentity) {
        throw new Error(
          "No identity available. Please set up your identity first.",
        );
      }

      const encryptedKeyBundle = getMatchingEncryptedKey();
      if (!encryptedKeyBundle) {
        throw new Error(
          "Your identity is not authorized to decrypt this file.",
        );
      }

      try {
        key = await CryptoModule.decryptKeyWithPrivateKey(
          encryptedKeyBundle,
          currentIdentity.encryption.privateKey,
        );
      } catch (keyError) {
        console.error("Key decryption error:", keyError);
        throw new Error("Failed to decrypt file key with your identity.");
      }
    }
    updateStep("step2", "complete");

    // Step 3: Download and decrypt
    let decryptedResult;
    let streamingSucceeded = false;

    if (useStreaming && supportsFileSystemAccess()) {
      // TRUE STREAMING: Use File System Access API to write directly to disk
      // This avoids loading the entire decrypted file into memory
      try {
        updateButtonProgress(btn, "preparing");

        // Read the real filename from the encrypted header
        let suggestedName = "download";
        try {
          suggestedName = sanitizeFilename(
            await CryptoModule.fetchEncryptedFilename(
              `/download/${encodeURIComponent(fileId)}`,
              key,
            ),
          );
        } catch (headerError) {
          console.warn("Could not read filename:", headerError.message);
        }

        // Get file handle from user - they pick where to save
        const fileHandle = await window.showSaveFilePicker({
          suggestedName: suggestedName,
          types: [
            {
              description: "All Files",
              accept: { "application/octet-stream": [] },
            },
          ],
        });

        const writableStream = await fileHandle.createWritable();

        updateButtonProgress(btn, "downloading", 0);

        // Use the new streaming decryption function
        const result = await CryptoModule.downloadAndDecryptToStream(
          `/download/${encodeURIComponent(fileId)}`,
          key,
          writableStream,
          (downloadProgress) => {
            updateButtonProgress(btn, "downloading", downloadProgress);
            if (downloadProgress >= 100) {
              updateStep("step1", "complete");
            }
          },
          (decryptProgress) => {
            updateButtonProgress(btn, "decrypting", decryptProgress);
          },
          ENABLE_INTEGRITY_CHECK ? fileMetadata?.contentHash : null,
        );

        updateStep("step1", "complete");
        updateStep("step3", "complete");

        // File was written directly to disk - create a minimal result object
        decryptedResult = {
          filename: result.filename,
          data: null, // Data was streamed to disk, not held in memory
          streamedToDisk: true,
          bytesWritten: result.bytesWritten,
          contentHash: result.contentHash,
        };

        streamingSucceeded = true;
      } catch (streamError) {
        // User cancelled the save dialog or streaming failed
        if (streamError.name === "AbortError") {
          throw new Error("Download cancelled.");
        }
        console.warn(
          "Streaming download failed, falling back to buffered:",
          streamError.message,
        );
        // Fall through to buffered approach
      }
    }

    if (!streamingSucceeded && useStreaming) {
      // Fallback: Memory-based streaming for browsers without File System Access API
      decryptedResult = await CryptoModule.downloadAndDecryptStreaming(
        `/download/${encodeURIComponent(fileId)}`,
        key,
        (downloadProgress) => {
          // Download progress (step 1)
          updateButtonProgress(btn, "downloading", downloadProgress);
          if (downloadProgress >= 100) {
            updateStep("step1", "complete");
          }
        },
        (decryptProgress) => {
          // Decryption progress (step 3)
          updateButtonProgress(btn, "decrypting", decryptProgress);
        },
      );
      updateStep("step1", "complete");
      updateStep("step3", "complete");
    } else if (!useStreaming) {
      // Buffered download for small files (original approach)
      updateButtonProgress(btn, "downloading", 0);

      const response = await fetch(`/download/${encodeURIComponent(fileId)}`);

      if (!response.ok) {
        if (response.status === 404) {
          throw new Error(
            "File not found. It may have been deleted or the link is invalid.",
          );
        }
        throw new Error(`Failed to fetch file: ${response.status}`);
      }

      // Read with progress for small files too
      const contentLength = parseInt(
        response.headers.get("Content-Length") || "0",
        10,
      );
      const reader = response.body.getReader();
      const chunks = [];
      let receivedLength = 0;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        receivedLength += value.length;
        if (contentLength > 0) {
          const progress = Math.round((receivedLength / contentLength) * 100);
          updateButtonProgress(btn, "downloading", progress);
        }
      }

      // Combine chunks into single buffer
      const encryptedBlob = new Uint8Array(receivedLength);
      let position = 0;
      for (const chunk of chunks) {
        encryptedBlob.set(chunk, position);
        position += chunk.length;
      }

      updateButtonProgress(btn, "downloading", 100);
      updateStep("step1", "complete");

      // Verify format and decrypt
      try {
        decryptedResult = await CryptoModule.decryptFileChunked(
          encryptedBlob.buffer,
          key,
          (progress) => {
            updateButtonProgress(btn, "decrypting", progress);
            if (progress < 100) {
              updateStep("step3", "pending");
            }
          },
        );
      } catch (decryptError) {
        throw new Error(
          "Decryption failed: " +
            (decryptError.message ||
              "The file may be corrupted or the key is incorrect."),
        );
      }
      updateStep("step3", "complete");
    }

    // Step 5: Prepare download
    updateStep("step4", "complete");

    // Handle streaming-to-disk case (File System Access API)
    if (decryptedResult.streamedToDisk) {
      // File was already written directly to disk by the streaming decryptor
      // No need to create a blob or trigger download - it's already saved!
      await verifyFileSignature({
        filename: decryptedResult.filename,
        size: decryptedResult.bytesWritten,
        contentHash: decryptedResult.contentHash,
      });

      // Success state
      hapticHeavy();
      btn.disabled = false;
      updateButtonProgress(btn, "complete");
      btn.classList.add("btn-secondary");
      btn.classList.remove("btn-primary");
      return; // Exit early - file is already saved
    }

    // Standard (non-streaming) path: create blob and trigger download
    const { filename: originalFilename, data: fileContentBuffer } =
      decryptedResult;
    const fileContent = new Uint8Array(fileContentBuffer);

    // Step 4a: SECURITY - Verify file integrity (content hash)
    // This detects if a malicious admin swapped the file in storage
    const decryptedHash = await CryptoModule.hashArrayBuffer(fileContentBuffer);
    if (ENABLE_INTEGRITY_CHECK && fileMetadata?.contentHash) {
      updateButtonProgress(btn, "verifying");
      updateStep("step4", "pending");

      if (decryptedHash !== fileMetadata.contentHash) {
        hapticError();
        throw new Error(
          "SECURITY ALERT: File integrity check failed. " +
            "The file may have been tampered with. Do not trust this file.",
        );
      }
      // Hash verified - file is authentic
      console.log("✅ File integrity verified: hash matches");
    }

    // Step 4b: Verify signature if present
    await verifyFileSignature({
      filename: originalFilename,
      size: fileContent.length,
      contentHash: decryptedHash,
    });

    const sanitizedFilename = sanitizeFilename(originalFilename);

    // Note: Hash verification is now performed in Step 4a above.
    // This provides defense-in-depth against malicious admin attacks.

    // Create download
    const blob = new Blob([fileContent]);
    const blobUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = blobUrl;
    a.download = sanitizedFilename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(blobUrl);

    // Success state
    hapticHeavy(); // Strong feedback for successful download
    btn.disabled = false;
    updateButtonProgress(btn, "complete");
    btn.classList.add("btn-secondary");
    btn.classList.remove("btn-primary");
  } catch (error) {
    // Mark remaining steps as error
    ["step1", "step2", "step3", "step4", "step5"].forEach((step) => {
      const el = document.getElementById(step);
      if (el && el.classList.contains("pending")) {
        updateStep(step, "error");
      }
    });

    showAlert(
      "Decryption Failed",
      error.message || "An unexpected error occurred.",
      "error",
    );

    btn.disabled = false;
    updateButtonProgress(btn, "error");
  }
}

function sanitizeFilename(filename) {
  return (
    filename.replace(/[/\\]/g, "_").replaceAll("\0", "").trim() || "download"
  );
}

/**
 * Verify the signature attached to a decrypted file and report who signed it.
 * The signer's name and key come from the uploader's metadata, so a valid signature
 * only identifies the sender if that key belongs to one of the user's contacts.
 * @param {{filename: string, size: number, contentHash: string}} file - The decrypted file
 */
async function verifyFileSignature(file) {
  const signature = fileMetadata?.signature;
  if (!signature) return;

  showSignatureStep(); // Make signature step visible
  updateStep("step5", "pending"); // Optional signature step

  try {
    const signerPublicKey = await CryptoModule.importSigningPublicKey(
      signature.signerPublicKey,
    );
    const verification = await CryptoModule.verifyFileMetadataSignature(
      signature,
      signerPublicKey,
    );
    const coversThisFile =
      verification.valid &&
      (await CryptoModule.signedMetadataMatchesFile(
        verification.metadata,
        file,
      ));

    if (!coversThisFile) {
      updateStep("step5", "error");
      showSignatureWarning();
      return;
    }

    const isSignerKey = (key) =>
      key?.x === signature.signerPublicKey.x &&
      key?.y === signature.signerPublicKey.y;
    const contacts = await IdentityManager.getContacts();
    const contact = contacts.find((c) => isSignerKey(c.signingPublicKey));

    updateStep("step5", "complete");
    if (isSignerKey(currentIdentity?.signing?.publicKeyJWK)) {
      showSignatureVerified("you");
    } else if (contact) {
      showSignatureVerified(`your contact ${contact.displayName}`);
    } else {
      showSignatureUnknownSender();
    }
  } catch (sigError) {
    console.error("Signature verification error:", sigError);
    updateStep("step5", "error");
    showSignatureWarning();
  }
}

function showStatus() {
  const container = document.getElementById("statusContainer");
  if (container) {
    container.style.display = "block";
  }
}

// =============================================================================
// Signature Verification UI
// =============================================================================

function showSignatureVerified(signerLabel) {
  hapticSuccess(); // Positive feedback for verified signature
  const infoEl = document.getElementById("signatureVerification");
  if (!infoEl) return;

  infoEl.innerHTML = `
    <div class="signature-verified">
      <span class="sig-icon"><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="m9 11 3 3L22 4"/></svg></span>
      <span>Signature verified - Signed by ${escapeHtml(signerLabel)}</span>
    </div>
  `;
  infoEl.classList.add("show");
}

function showSignatureUnknownSender() {
  const infoEl = document.getElementById("signatureVerification");
  if (!infoEl) return;

  infoEl.innerHTML = `
    <div class="signature-warning">
      <span class="sig-icon"><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg></span>
      <span>Sender not confirmed - The signature is valid, but its key isn't in your contacts, so the name shown can't be trusted</span>
    </div>
  `;
  infoEl.classList.add("show", "warning");
}

function showSignatureWarning() {
  hapticError(); // Warning feedback for failed signature
  const infoEl = document.getElementById("signatureVerification");
  if (!infoEl) return;

  infoEl.innerHTML = `
    <div class="signature-warning">
      <span class="sig-icon"><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg></span>
      <span>Signature verification failed - File may have been tampered with</span>
    </div>
  `;
  infoEl.classList.add("show", "warning");
}
