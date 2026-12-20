// =============================================================================
// CrypShare Secure Share page
// =============================================================================
// Encrypts a file for chosen contacts and signs it, and manages the user's
// identity and contacts. Uses:
// - expiry.js: Countdown timer and expiry selection
// - recipients.js: Contact list and recipient selection
// - file-handler.js: File selection and drag/drop
// =============================================================================

import * as CryptoModule from "./crypto.js";
import * as IdentityManager from "./identity.js";
import {
  showAlert,
  hideAlert,
  showToast,
  escapeHtml,
  updateProgress,
  hideProgress,
} from "./ui-utils.js";
import {
  getSelectedExpiryHours,
  updateExpiryNotice,
  startCountdownTimer,
  initializeExpiryDropdown,
} from "./expiry.js";
import { getSelectedRecipients, loadContacts } from "./recipients.js";
import {
  initializeFileHandler,
  clearFile,
  getSelectedFile,
  validateFileForExpiry,
  getMaxFileSizeForExpiry,
} from "./file-handler.js";
import { formatFileSize } from "./ui-utils.js";
import { hapticSuccess, hapticSelection, hapticHeavy } from "./haptics.js";

// State
let hasActiveLink = false;
let overwriteWarningShown = false;
let linkCopied = false;
let currentIdentity = null;
// Keys saved by a publish that failed, such as when the username was taken.
// A retry reuses them, so a publish that reached the server isn't lost.
let pendingIdentity = null;
let isUploading = false; // Prevents checkbox changes from re-enabling button during upload
let uploadAbortController = null; // AbortController for cancelling in-progress uploads

// =============================================================================
// Access Configuration Validation
// =============================================================================

/**
 * Validate access configuration (recipients selected)
 * @param {Object} options - Configuration options
 * @param {boolean} options.showWarning - Whether to show the warning UI (default: true)
 * @param {boolean} options.triggerWobble - Whether to trigger wobble animation (default: false)
 * @returns {{ valid: boolean, canUpload: boolean }}
 */
function validateAccessConfig(options = {}) {
  const { showWarning = true, triggerWobble = false } = options;
  const uploadBtn = document.getElementById("uploadBtn");
  const warningEl = document.getElementById("accessWarning");
  const warningTitle = document.getElementById("accessWarningTitle");
  const warningMessage = document.getElementById("accessWarningMessage");

  if (!warningEl || !uploadBtn) return { valid: true, canUpload: true };

  const selectedRecipients = getSelectedRecipients();

  let isValid = true;
  let canUpload = true;

  if (selectedRecipients.length === 0) {
    isValid = false;
    canUpload = false;
    warningTitle.textContent = "No Recipients Selected";
    warningMessage.textContent =
      "Select at least one recipient to encrypt the file for.";
  }

  if (showWarning) {
    if (!isValid) {
      warningEl.classList.add("show");

      if (triggerWobble) {
        warningEl.classList.remove("wobble");
        // Removing the class and forcing a reflow restarts the animation
        void warningEl.offsetWidth;
        warningEl.classList.add("wobble");
      }
    } else {
      warningEl.classList.remove("show");
      warningEl.classList.remove("wobble");
    }
  }

  // Don't change button state if upload is in progress
  if (!isUploading) {
    uploadBtn.disabled = !canUpload;
    uploadBtn.classList.toggle("disabled", !canUpload);
  }

  return { valid: isValid, canUpload: canUpload };
}

// =============================================================================
// Recipient Selection Callback
// =============================================================================

function onRecipientChange() {
  hapticSelection(); // Light feedback for recipient selection change
  validateAccessConfig();
}

// =============================================================================
// UI Helper Functions
// =============================================================================

/**
 * Re-validate currently selected file when expiry duration changes.
 * Shows warning if file exceeds the new limit.
 * Also updates the max size hint in the drop zone.
 */
function validateFileForCurrentExpiry() {
  const expiryHours = getSelectedExpiryHours();

  updateMaxSizeHint(expiryHours);

  const file = getSelectedFile();
  if (!file) return; // No file selected yet

  const validation = validateFileForExpiry(file, expiryHours);

  if (!validation.valid) {
    showAlert("File Exceeds Size Limit", validation.message, "warning");
  } else {
    // File is valid for new expiry, hide any previous warning
    hideAlert();
  }
}

/**
 * Update the max file size hint in the drop zone.
 * @param {number} expiryHours - Current expiry duration in hours
 */
function updateMaxSizeHint(expiryHours) {
  const maxSizeHint = document.getElementById("maxSizeHint");
  if (maxSizeHint) {
    const maxSize = getMaxFileSizeForExpiry(expiryHours);
    maxSizeHint.textContent = `Maximum file size: ${formatFileSize(maxSize)}`;
  }
}

function showShareLink(link) {
  hapticHeavy(); // Strong feedback for successful upload
  const container = document.querySelector(".container[data-state]");
  const input = document.getElementById("shareLink");

  input.value = link;
  container.setAttribute("data-state", "success");

  // Hide identity panel and center the upload panel during success view
  const identityPanel = document.getElementById("identityVaultPanel");
  const panelsRow = document.querySelector(".panels-row");
  if (identityPanel) {
    identityPanel.classList.add("hidden");
  }
  if (panelsRow) {
    panelsRow.classList.add("single-panel-mode");
  }

  hasActiveLink = true;
  linkCopied = false;
}

function copyLink() {
  const input = document.getElementById("shareLink");
  const btn = document.getElementById("copyBtn");

  navigator.clipboard
    .writeText(input.value)
    .then(() => {
      hapticSuccess(); // Provide tactile feedback on successful copy
      btn.classList.add("copied");
      btn.innerHTML =
        '<span><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg></span> Copied!';
      linkCopied = true;

      setTimeout(() => {
        btn.classList.remove("copied");
        btn.innerHTML =
          '<span><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="8" height="4" x="8" y="2" rx="1" ry="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/></svg></span> Copy';
      }, 2000);
    })
    .catch(() => {
      // Clipboard API failed (e.g., insecure context) - select text for manual copy
      input.select();
      input.setSelectionRange(0, 99999); // For mobile
      btn.innerHTML =
        '<span><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg></span> Select & Copy';

      setTimeout(() => {
        btn.innerHTML =
          '<span><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="8" height="4" x="8" y="2" rx="1" ry="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/></svg></span> Copy';
      }, 3000);
    });
}

function resetToUpload() {
  const container = document.querySelector(".container[data-state]");

  container.setAttribute("data-state", "upload");
  clearFile();

  // Show identity panel and restore two-column layout
  const identityPanel = document.getElementById("identityVaultPanel");
  const panelsRow = document.querySelector(".panels-row");
  if (identityPanel) {
    identityPanel.classList.remove("hidden");
  }
  if (panelsRow) {
    panelsRow.classList.remove("single-panel-mode");
  }

  hasActiveLink = false;
  overwriteWarningShown = false;
  linkCopied = false;

  const uploadStatusBadges = document.getElementById("uploadStatusBadges");
  const shareModeInfo = document.getElementById("shareModeInfo");
  const signatureStatusInfo = document.getElementById("signatureStatusInfo");

  if (uploadStatusBadges) {
    uploadStatusBadges.classList.remove("show");
    uploadStatusBadges.innerHTML = "";
  }
  if (shareModeInfo) shareModeInfo.classList.remove("show");
  if (signatureStatusInfo) signatureStatusInfo.classList.remove("show");

  const copyBtn = document.getElementById("copyBtn");
  if (copyBtn) {
    copyBtn.classList.remove("copied");
    copyBtn.innerHTML =
      '<span><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="8" height="4" x="8" y="2" rx="1" ry="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/></svg></span> Copy';
  }
}

// =============================================================================
// Identity Panel Functions
// =============================================================================

async function initializeIdentityPanel() {
  const identityPanel = document.getElementById("identityVaultPanel");
  if (!identityPanel) return;

  try {
    const identity = await IdentityManager.getIdentity();
    if (identity?.published === false) {
      pendingIdentity = identity;
    } else {
      currentIdentity = identity;
    }
    updateIdentityUI();
    initializeContactsTabs();

    // Show onboarding modal for first-time users (no identity)
    if (!currentIdentity) {
      showIdentityOnboarding();
    }
  } catch (error) {
    console.error("Failed to load identity:", error);
  }
}

function initializeContactsTabs() {
  const tabs = document.querySelectorAll(".contacts-tab");
  const tabContents = {
    "my-contacts": document.getElementById("myContactsTab"),
    "add-new": document.getElementById("addNewTab"),
  };

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      tabs.forEach((t) => t.classList.remove("active"));
      Object.values(tabContents).forEach((content) => {
        if (content) content.classList.remove("active");
      });

      tab.classList.add("active");
      const tabName = tab.dataset.tab;

      const tabsContainer = document.querySelector(".contacts-tabs");
      if (tabsContainer) {
        if (tabName === "add-new") {
          tabsContainer.classList.add("tab-right");
        } else {
          tabsContainer.classList.remove("tab-right");
        }
      }

      if (tabContents[tabName]) {
        tabContents[tabName].classList.add("active");
      }
    });
  });
}

function updateIdentityUI() {
  const identityFingerprint = document.getElementById("identityFingerprint");
  const fingerprintValue = document.getElementById("fingerprintValue");
  const identityUsername = document.getElementById("identityUsername");
  const identityPanel = document.getElementById("identityVaultPanel");

  if (currentIdentity) {
    identityFingerprint?.classList.remove("hidden");

    if (identityUsername) {
      const username = currentIdentity.displayName || "@unknown";
      identityUsername.textContent = username.startsWith("@")
        ? username
        : `@${username}`;
    }

    if (fingerprintValue) {
      fingerprintValue.textContent =
        IdentityManager.getShortFingerprint(currentIdentity);
    }

    identityPanel?.classList.remove("no-identity-mode");

    hideIdentityOnboarding();
  } else {
    identityFingerprint?.classList.add("hidden");

    identityPanel?.classList.add("no-identity-mode");
  }

  validateAccessConfig({ showWarning: false });
}

// =============================================================================
// Identity Onboarding Modal
// =============================================================================

/**
 * Show the identity onboarding modal for first-time users
 */
function showIdentityOnboarding() {
  const backdrop = document.getElementById("identityOnboardingBackdrop");
  const modal = document.getElementById("identityOnboardingModal");

  if (!backdrop || !modal) return;

  // Lock the page behind the modal (position: fixed is needed on iOS Safari)
  document.body.style.overflow = "hidden";
  document.body.style.position = "fixed";
  document.body.style.width = "100%";
  document.body.style.top = `-${window.scrollY}px`;

  requestAnimationFrame(() => {
    backdrop.classList.add("active");
    modal.classList.add("active");

    const usernameInput = document.getElementById("onboardingUsernameInput");
    if (usernameInput) {
      // Wait for the entrance animation on mobile before opening the keyboard
      const isMobile = window.innerWidth <= 480;
      setTimeout(() => usernameInput.focus(), isMobile ? 600 : 400);
    }
  });
}

/**
 * Hide the identity onboarding modal with smooth exit animation
 */
function hideIdentityOnboarding() {
  const backdrop = document.getElementById("identityOnboardingBackdrop");
  const modal = document.getElementById("identityOnboardingModal");

  if (!backdrop || !modal) return;

  // Close the mobile keyboard before animating
  const activeElement = document.activeElement;
  if (activeElement && activeElement.tagName === "INPUT") {
    activeElement.blur();
  }

  backdrop.classList.add("closing");
  modal.classList.add("closing");

  setTimeout(() => {
    backdrop.classList.remove("active", "closing");
    modal.classList.remove("active", "closing");

    const scrollY = document.body.style.top;
    document.body.style.overflow = "";
    document.body.style.position = "";
    document.body.style.width = "";
    document.body.style.top = "";
    if (scrollY) {
      window.scrollTo(0, parseInt(scrollY || "0") * -1);
    }
  }, 500);
}

/**
 * Create identity from the onboarding modal
 */
async function createIdentityFromOnboarding() {
  const usernameInput = document.getElementById("onboardingUsernameInput");
  const createBtn = document.getElementById("onboardingCreateBtn");

  const username = usernameInput?.value.toLowerCase().trim();

  if (!username || !/^[a-z0-9_]{3,20}$/.test(username)) {
    showToast("Invalid username (3-20 chars, a-z, 0-9, _) ⚠");
    return;
  }

  createBtn.disabled = true;
  createBtn.innerHTML =
    '<span><svg class="lucide-icon animate-spin" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg></span> Creating...';

  try {
    // Reuse keys from an earlier attempt that didn't finish publishing
    const displayName = `@${username}`;
    pendingIdentity ??= await IdentityManager.generateIdentity(displayName);

    createBtn.innerHTML =
      '<span><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg></span> Publishing...';

    const publicIdentity =
      IdentityManager.exportPublicIdentity(pendingIdentity);

    // Proves to the server that this browser holds the identity's signing key
    const ownershipProof = await IdentityManager.generateOwnershipProof(
      pendingIdentity,
      username,
    );

    const response = await fetch("/pubkey", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: pendingIdentity.id,
        username: username,
        encryptionPublicKey: publicIdentity.encryptionPublicKey,
        signingPublicKey: publicIdentity.signingPublicKey,
        fingerprint: pendingIdentity.fingerprint,
        ownershipProof: ownershipProof,
      }),
    });

    if (!response.ok) {
      const result = await response.json().catch(() => ({}));
      throw new Error(result.error || "Failed to publish");
    }

    // Only a published identity is used: others can now find it by username
    currentIdentity = await IdentityManager.markIdentityPublished(
      pendingIdentity,
      displayName,
    );
    pendingIdentity = null;

    updateIdentityUI();
    loadContacts(onRecipientChange);
    validateAccessConfig();
    hapticSuccess();
    showToast(`Welcome! Identity created as @${username} 🚀`);
  } catch (error) {
    console.error("Creation error:", error);
    showToast(error.message || "Failed to create identity ✗");
  } finally {
    if (createBtn) {
      createBtn.disabled = false;
      createBtn.innerHTML =
        '<span><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/><path d="M9 12H4s.55-3.03 2-4c1.62-1.08 5 0 5 0"/><path d="M12 15v5s3.03-.55 4-2c1.08-1.62 0-5 0-5"/></svg></span> Create & Publish';
    }
  }
}

// =============================================================================
// Identity Backup & Restore
// =============================================================================

/**
 * Handle export backup button click
 * Prompts for password and downloads encrypted backup file
 */
async function handleExportBackup() {
  const exportBtn = document.getElementById("exportBackupBtn");

  const password = prompt(
    "Enter a strong password to encrypt your backup.\n\n" +
      "⚠️ You'll need this password to restore your identity.\n" +
      "If you forget it, your backup cannot be recovered.",
  );

  if (!password) {
    return; // User cancelled
  }

  if (password.length < 8) {
    showToast("Password must be at least 8 characters ⚠");
    return;
  }

  const confirmPassword = prompt("Confirm your password:");
  if (password !== confirmPassword) {
    showToast("Passwords don't match ✗");
    return;
  }

  if (exportBtn) {
    exportBtn.disabled = true;
    exportBtn.innerHTML = `
      <svg class="lucide-icon animate-spin" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <path d="M21 12a9 9 0 1 1-6.219-8.56"/>
      </svg>
      <span>Encrypting...</span>
    `;
  }

  try {
    await IdentityManager.exportIdentityBackup(password);
    hapticSuccess();
    showToast("Backup downloaded successfully ✓");
  } catch (error) {
    console.error("Export backup failed:", error);
    showToast(error.message || "Failed to export backup ✗");
  } finally {
    if (exportBtn) {
      exportBtn.disabled = false;
      exportBtn.innerHTML = `
        <svg class="lucide-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
          <polyline points="7 10 12 15 17 10"/>
          <line x1="12" y1="15" x2="12" y2="3"/>
        </svg>
        <span>Export Backup</span>
      `;
    }
  }
}

/**
 * Handle restore backup file selection
 * Prompts for password and imports the encrypted backup
 */
async function handleRestoreBackup(event) {
  const file = event.target.files?.[0];
  if (!file) return;

  const restoreBtn = document.getElementById("onboardingRestoreBtn");

  const password = prompt(
    "Enter the password you used when creating this backup:",
  );

  if (!password) {
    event.target.value = "";
    return;
  }

  if (restoreBtn) {
    restoreBtn.disabled = true;
    restoreBtn.innerHTML = `
      <svg class="lucide-icon animate-spin" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <path d="M21 12a9 9 0 1 1-6.219-8.56"/>
      </svg>
      <span>Restoring...</span>
    `;
  }

  try {
    const restoredIdentity = await IdentityManager.importIdentityBackup(
      file,
      password,
    );

    // Update current identity (the restore replaced any unpublished one)
    currentIdentity = restoredIdentity;
    pendingIdentity = null;

    updateIdentityUI();
    loadContacts(onRecipientChange);
    validateAccessConfig();

    hapticSuccess();
    showToast(`Identity restored: ${restoredIdentity.displayName} ✓`);
  } catch (error) {
    console.error("Restore backup failed:", error);
    showToast(error.message || "Failed to restore backup ✗");
  } finally {
    event.target.value = "";

    if (restoreBtn) {
      restoreBtn.disabled = false;
      restoreBtn.innerHTML = `
        <svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
          <polyline points="17 8 12 3 7 8"/>
          <line x1="12" y1="3" x2="12" y2="15"/>
        </svg>
        <span>Restore from Backup</span>
      `;
    }
  }
}

// =============================================================================
// User Search
// =============================================================================

async function searchUserByUsername() {
  const searchInput = document.getElementById("searchUsernameInput");
  const searchResult = document.getElementById("searchResult");
  const searchBtn = document.getElementById("searchUserBtn");

  const username = searchInput?.value.toLowerCase().trim();

  if (!username || !/^[a-z0-9_]{3,20}$/.test(username)) {
    if (searchResult)
      searchResult.innerHTML =
        '<div class="search-error">Enter a valid username (3-20 chars)</div>';
    return;
  }

  searchBtn?.classList.add("storm-off");
  searchBtn?.classList.remove("visible");

  if (searchResult)
    searchResult.innerHTML = '<div class="search-loading">Searching...</div>';

  try {
    const response = await fetch(
      `/pubkey/username/${encodeURIComponent(username)}`,
    );

    searchBtn?.classList.remove("storm-off");

    if (!response.ok) {
      if (response.status === 404) {
        searchResult.innerHTML =
          '<div class="search-not-found">User not found</div>';
      } else {
        searchResult.innerHTML =
          '<div class="search-error">Search failed</div>';
      }
      return;
    }

    const userData = await response.json();

    // Show the fingerprint computed from the key, never the one the server sent
    const computedFingerprint = await CryptoModule.generateKeyFingerprint(
      userData.encryptionPublicKey,
    );

    if (
      userData.fingerprint &&
      userData.fingerprint.toLowerCase() !== computedFingerprint.toLowerCase()
    ) {
      console.warn(
        "The server's fingerprint for @" +
          userData.username +
          " does not match its key. Showing the computed one.",
        "\n  Server sent:",
        userData.fingerprint,
        "\n  Computed:   ",
        computedFingerprint,
      );
    }

    searchInput.value = "";

    searchResult.innerHTML = `
      <div class="search-result-card">
        <div class="search-result-info">
          <div class="search-result-name">@${escapeHtml(
            userData.username,
          )}</div>
          <div class="search-result-fingerprint" title="${escapeHtml(
            computedFingerprint,
          )}">
            <svg class="lucide-icon inline-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/></svg> ${escapeHtml(
              computedFingerprint.substring(0, 8),
            )}...${escapeHtml(computedFingerprint.substring(56))}
          </div>
        </div>
        <button class="btn btn-small btn-secondary" id="addSearchResultBtn">
          Add Contact
        </button>
      </div>
    `;

    document
      .getElementById("addSearchResultBtn")
      ?.addEventListener("click", async () => {
        const contact = {
          id: userData.id,
          displayName: `@${userData.username}`,
          encryptionPublicKey: userData.encryptionPublicKey,
          signingPublicKey: userData.signingPublicKey,
          fingerprint: computedFingerprint, // Use computed fingerprint
        };

        try {
          await IdentityManager.addContact(contact);
          loadContacts(onRecipientChange);
          searchResult.innerHTML = ""; // Clear - toast handles feedback
          showToast(`Added @${userData.username} as contact ✓`);
        } catch (error) {
          console.error("Add contact error:", error);
          searchResult.innerHTML = `<div class="search-error">Failed to add contact: ${escapeHtml(
            error.message,
          )}</div>`;
        }
      });
  } catch (error) {
    console.error("Search error:", error);
    searchBtn?.classList.remove("storm-off");
    if (searchResult)
      searchResult.innerHTML = '<div class="search-error">Search failed</div>';
  }
}

// =============================================================================
// Link Overwrite Warning Modal
// =============================================================================

function showOverwriteModal() {
  const modal = document.getElementById("linkOverwriteModal");
  const linkPreview = document.getElementById("modalLinkPreview");
  const currentLink = document.getElementById("shareLink").value;

  if (currentLink) {
    linkPreview.textContent =
      currentLink.length > 50
        ? currentLink.substring(0, 50) + "..."
        : currentLink;
    linkPreview.style.display = "block";
  } else {
    linkPreview.style.display = "none";
  }

  modal.classList.add("show");
}

function hideOverwriteModal() {
  const modal = document.getElementById("linkOverwriteModal");
  modal.classList.remove("show");
}

function confirmNewUpload() {
  const modal = document.getElementById("linkOverwriteModal");
  modal.classList.remove("show");
  overwriteWarningShown = true;
  executeUpload();
}

// =============================================================================
// Initialization
// =============================================================================

document.addEventListener("DOMContentLoaded", async () => {
  await initializeIdentityPanel();

  // Reveal the page now that the identity state is known
  document.documentElement.classList.add("auth-resolved");

  loadContacts(onRecipientChange);

  initializeExpiryDropdown();

  initializeFileHandler((file) => {
    const expiryHours = getSelectedExpiryHours();
    const validation = validateFileForExpiry(file, expiryHours);

    if (!validation.valid) {
      showAlert("File Exceeds Size Limit", validation.message, "error");
    }
  });

  // A file can only be chosen once at least one recipient is selected
  const dropZone = document.getElementById("dropZone");
  const fileInput = document.getElementById("fileInput");

  dropZone?.addEventListener("click", (e) => {
    const selectedRecipients = getSelectedRecipients();
    if (selectedRecipients.length === 0) {
      e.preventDefault();
      e.stopPropagation();
      validateAccessConfig({ triggerWobble: true });
      return false;
    }
  });

  dropZone?.addEventListener(
    "drop",
    (e) => {
      const selectedRecipients = getSelectedRecipients();
      if (selectedRecipients.length === 0) {
        e.preventDefault();
        e.stopPropagation();
        if (fileInput) fileInput.value = "";
        validateAccessConfig({ triggerWobble: true });
        return false;
      }
    },
    true,
  ); // Use capture phase to intercept before file-handler.js

  // The hidden native select, kept in sync by the custom dropdown
  const expirySelect = document.getElementById("expirySelect");
  if (expirySelect) {
    expirySelect.addEventListener("change", updateExpiryNotice);
    expirySelect.addEventListener("change", validateFileForCurrentExpiry);
  }

  // ==========================================================================
  // Event listeners (the CSP blocks inline handlers)
  // ==========================================================================

  document
    .getElementById("alertCloseBtn")
    ?.addEventListener("click", hideAlert);

  // Clears the file, or cancels the upload if one is running
  document.getElementById("clearFileBtn")?.addEventListener("click", () => {
    if (isUploading) {
      cancelUpload();
    } else {
      clearFile();
    }
  });

  document
    .getElementById("enableSigning")
    ?.addEventListener("change", validateAccessConfig);

  document.getElementById("uploadBtn")?.addEventListener("click", processFile);

  document.getElementById("copyBtn")?.addEventListener("click", copyLink);
  document.getElementById("backBtn")?.addEventListener("click", resetToUpload);

  document
    .getElementById("onboardingCreateBtn")
    ?.addEventListener("click", createIdentityFromOnboarding);

  document
    .getElementById("onboardingUsernameInput")
    ?.addEventListener("keypress", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        createIdentityFromOnboarding();
      }
    });

  document
    .getElementById("fingerprintCopyBtn")
    ?.addEventListener("click", async () => {
      const copyBtn = document.getElementById("fingerprintCopyBtn");
      if (currentIdentity && copyBtn) {
        try {
          await navigator.clipboard.writeText(currentIdentity.fingerprint);
          hapticSuccess(); // Feedback for successful copy
          copyBtn.classList.add("copied");
          showToast("Fingerprint copied ✓");
          setTimeout(() => copyBtn.classList.remove("copied"), 1500);
        } catch (e) {
          console.error("Copy failed:", e);
        }
      }
    });

  // Tap to toggle the fingerprint tooltip on touch screens
  const fingerprintTrigger = document.querySelector(
    ".fingerprint-tooltip-trigger",
  );
  if (fingerprintTrigger) {
    fingerprintTrigger.addEventListener("click", (e) => {
      e.stopPropagation();
      fingerprintTrigger.classList.toggle("tooltip-active");
    });

    document.addEventListener("click", (e) => {
      if (!fingerprintTrigger.contains(e.target)) {
        fingerprintTrigger.classList.remove("tooltip-active");
      }
    });
  }

  document
    .getElementById("exportBackupBtn")
    ?.addEventListener("click", handleExportBackup);

  document
    .getElementById("onboardingRestoreBtn")
    ?.addEventListener("click", () => {
      document.getElementById("restoreBackupInput")?.click();
    });

  document
    .getElementById("restoreBackupInput")
    ?.addEventListener("change", handleRestoreBackup);

  document
    .getElementById("searchUserBtn")
    ?.addEventListener("click", searchUserByUsername);

  const searchInput = document.getElementById("searchUsernameInput");
  const searchBtn = document.getElementById("searchUserBtn");

  searchInput?.addEventListener("input", (e) => {
    const value = e.target.value.trim();
    const isValid = value.length > 2;
    searchBtn?.classList.toggle("visible", isValid);
  });

  searchInput?.addEventListener("keypress", (e) => {
    if (e.key === "Enter") searchUserByUsername();
  });

  // Filter the saved contacts list
  const filterContactsInput = document.getElementById("filterContactsInput");
  filterContactsInput?.addEventListener("input", (e) => {
    const filterValue = e.target.value.toLowerCase().trim();
    const contactItems = document.querySelectorAll(
      "#contactsList .contact-item",
    );

    contactItems.forEach((item) => {
      const name =
        item.querySelector(".contact-name")?.textContent?.toLowerCase() || "";
      const fingerprint =
        item
          .querySelector(".contact-fingerprint")
          ?.textContent?.toLowerCase() || "";
      const matches =
        name.includes(filterValue) || fingerprint.includes(filterValue);
      item.style.display = matches ? "" : "none";
    });

    const noContacts = document.querySelector("#contactsList .no-contacts");
    const visibleContacts = document.querySelectorAll(
      "#contactsList .contact-item:not([style*='display: none'])",
    );
    if (noContacts) {
      noContacts.textContent =
        visibleContacts.length === 0 && filterValue
          ? "No contacts match filter"
          : "No contacts added yet";
    }
  });

  document
    .getElementById("modalCloseBtn")
    ?.addEventListener("click", hideOverwriteModal);
  document
    .getElementById("modalCancelBtn")
    ?.addEventListener("click", hideOverwriteModal);
  document
    .getElementById("modalConfirmBtn")
    ?.addEventListener("click", confirmNewUpload);

  // ==========================================================================
  // Mobile Identity Panel Toggle
  // ==========================================================================
  const identityToggle = document.getElementById("identityToggle");
  const identityVaultPanel = document.getElementById("identityVaultPanel");
  const mobileOverlay = document.getElementById("mobileOverlay");

  function openIdentityPanel() {
    identityVaultPanel?.classList.add("mobile-open");
    identityToggle?.classList.add("active");
    mobileOverlay?.classList.add("show");
    document.body.style.overflow = "hidden"; // Prevent scroll when panel open
  }

  function closeIdentityPanel() {
    identityVaultPanel?.classList.remove("mobile-open");
    identityToggle?.classList.remove("active");
    mobileOverlay?.classList.remove("show");
    document.body.style.overflow = ""; // Restore scroll
  }

  identityToggle?.addEventListener("click", () => {
    if (identityVaultPanel?.classList.contains("mobile-open")) {
      closeIdentityPanel();
    } else {
      openIdentityPanel();
    }
  });

  mobileOverlay?.addEventListener("click", closeIdentityPanel);

  // The X drawn in the right 50px of the header closes the panel on mobile
  const identityPanelHeader =
    identityVaultPanel?.querySelector(".panel-card-header");
  identityPanelHeader?.addEventListener("click", (e) => {
    if (window.innerWidth <= 480) {
      const headerRect = identityPanelHeader.getBoundingClientRect();
      const clickX = e.clientX - headerRect.left;
      if (clickX > headerRect.width - 50) {
        closeIdentityPanel();
      }
    }
  });

  document.addEventListener("keydown", (e) => {
    if (
      e.key === "Escape" &&
      identityVaultPanel?.classList.contains("mobile-open")
    ) {
      closeIdentityPanel();
    }
  });

  // ==========================================================================
  // Swipe-to-Close Gesture (Mobile)
  // ==========================================================================
  if (identityVaultPanel) {
    let touchStartX = 0;
    let touchStartY = 0;
    let touchCurrentX = 0;
    let isDragging = false;
    const SWIPE_THRESHOLD = 80; // Minimum swipe distance to trigger close
    const SWIPE_VELOCITY_THRESHOLD = 0.3; // Minimum velocity for quick swipes
    let touchStartTime = 0;

    identityVaultPanel.addEventListener(
      "touchstart",
      (e) => {
        if (!identityVaultPanel.classList.contains("mobile-open")) return;
        touchStartX = e.touches[0].clientX;
        touchStartY = e.touches[0].clientY;
        touchStartTime = Date.now();
        isDragging = false;
      },
      { passive: true },
    );

    identityVaultPanel.addEventListener(
      "touchmove",
      (e) => {
        if (!identityVaultPanel.classList.contains("mobile-open")) return;

        touchCurrentX = e.touches[0].clientX;
        const deltaX = touchCurrentX - touchStartX;
        const deltaY = e.touches[0].clientY - touchStartY;

        // Only a mostly horizontal swipe drags the panel
        if (
          !isDragging &&
          Math.abs(deltaX) > 10 &&
          Math.abs(deltaX) > Math.abs(deltaY)
        ) {
          isDragging = true;
          identityVaultPanel.style.transition = "none";
        }

        if (isDragging && deltaX > 0) {
          identityVaultPanel.style.transform = `translateX(${deltaX}px)`;
          const progress = Math.min(deltaX / SWIPE_THRESHOLD, 1);
          if (mobileOverlay) {
            mobileOverlay.style.opacity = 1 - progress * 0.5;
          }
        }
      },
      { passive: true },
    );

    identityVaultPanel.addEventListener(
      "touchend",
      () => {
        if (!isDragging) return;
        isDragging = false;

        const deltaX = touchCurrentX - touchStartX;
        const elapsed = Date.now() - touchStartTime;
        const velocity = deltaX / elapsed;

        identityVaultPanel.style.transition = "";
        identityVaultPanel.style.transform = "";
        if (mobileOverlay) {
          mobileOverlay.style.opacity = "";
        }

        if (deltaX > SWIPE_THRESHOLD || velocity > SWIPE_VELOCITY_THRESHOLD) {
          closeIdentityPanel();
        }
      },
      { passive: true },
    );
  }
});

// =============================================================================
// Main Upload Process
// =============================================================================

async function processFile() {
  const file = getSelectedFile();

  hideAlert();

  const validation = validateAccessConfig();
  if (!validation.canUpload) {
    showAlert(
      "Invalid Configuration",
      "Please fix the access configuration issues before uploading.",
      "warning",
    );
    return;
  }

  if (!file) {
    showAlert(
      "No File Selected",
      "Please select a file to encrypt and upload.",
      "warning",
    );
    return;
  }

  const expiryHours = getSelectedExpiryHours();
  const sizeValidation = validateFileForExpiry(file, expiryHours);
  if (!sizeValidation.valid) {
    showAlert(
      "File Too Large for Selected Expiry",
      sizeValidation.message,
      "error",
    );
    return;
  }

  if (hasActiveLink && !overwriteWarningShown && !linkCopied) {
    showOverwriteModal();
    return;
  }

  await executeUpload();
}

const STREAMING_THRESHOLD = 100 * 1024 * 1024;

/**
 * Cancel an in-progress upload.
 * Aborts the fetch request, resets UI state, and clears the file.
 */
function cancelUpload() {
  if (!isUploading) return;

  if (uploadAbortController) {
    uploadAbortController.abort();
    uploadAbortController = null;
  }

  isUploading = false;

  const uploadBtn = document.getElementById("uploadBtn");
  if (uploadBtn) {
    uploadBtn.disabled = false;
    uploadBtn.innerHTML =
      '<span><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></span> Encrypt & Upload';
  }

  hideProgress();
  if (window.encryptionAnimator) {
    window.encryptionAnimator.reset();
  }

  clearFile();

  showToast("Upload cancelled ✓");
}

// Global so the encryption overlay's cancel button can reach it
window.cancelUpload = cancelUpload;

// Secure Share links never contain the key: only the selected recipients can
// unwrap it, and files are always signed
async function executeUpload() {
  const uploadBtn = document.getElementById("uploadBtn");

  const container = document.querySelector(".container[data-state]");
  if (container) {
    container.setAttribute("data-state", "upload");
  }

  const file = getSelectedFile();
  const expiryHours = getSelectedExpiryHours();
  const sizeValidation = validateFileForExpiry(file, expiryHours);

  if (!sizeValidation.valid) {
    showAlert(
      "File Too Large for Selected Expiry",
      sizeValidation.message,
      "error",
    );
    return;
  }

  uploadBtn.disabled = true;
  uploadBtn.innerHTML =
    '<span><svg class="lucide-icon animate-spin" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg></span> Processing...';
  isUploading = true;
  uploadAbortController = new AbortController();

  if (window.encryptionAnimator && file) {
    window.encryptionAnimator.startEncryptionSequence(file.name);
  }

  try {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error(
        "Web Crypto API not available. Please use HTTPS or localhost.",
      );
    }

    // Streaming request bodies need HTTP/2, which browsers only use over HTTPS
    const isSecureContext = window.location.protocol === "https:";
    const useStreaming =
      isSecureContext &&
      file.size > STREAMING_THRESHOLD &&
      CryptoModule.supportsStreamingUpload();

    if (useStreaming) {
      try {
        await executeStreamingUpload(file);
      } catch (streamError) {
        // Don't fall back if the user cancelled or the file already uploaded
        if (["AbortError", "MetadataError"].includes(streamError.name)) {
          throw streamError;
        }
        console.warn(
          "Streaming upload failed, falling back to buffered:",
          streamError.message,
        );
        await executeBufferedUpload(file);
      }
    } else {
      await executeBufferedUpload(file);
    }
  } catch (error) {
    // cancelUpload() has already reset the UI
    if (error.name === "AbortError") {
      return;
    }
    hideProgress();
    showAlert(
      "Encryption Failed",
      error.message || "An unexpected error occurred.",
      "error",
    );
  } finally {
    isUploading = false;
    uploadAbortController = null;
    uploadBtn.disabled = false;
    uploadBtn.innerHTML =
      '<span><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></span> Encrypt & Upload';
  }
}

async function executeStreamingUpload(file) {
  updateProgress(5, "Generating encryption key...");
  const aesKey = await CryptoModule.generateAESKey();

  updateProgress(10, "Computing file hash for signature...");
  const originalFileHash = await CryptoModule.hashFile(file, (hashProgress) => {
    const overallProgress = 10 + Math.round(hashProgress * 0.1);
    updateProgress(overallProgress, `Hashing... ${hashProgress}%`);
  });

  updateProgress(25, "Preparing metadata...");
  const metadata = await prepareMetadata(file, originalFileHash, aesKey);

  updateProgress(30, "Starting streaming upload...");
  const { stream: encryptedStream } = await CryptoModule.createEncryptedStream(
    file,
    aesKey,
    (encryptProgress) => {
      const overallProgress = 30 + Math.round(encryptProgress * 0.65);
      updateProgress(
        overallProgress,
        `Encrypting & uploading... ${encryptProgress}%`,
      );
    },
  );

  const uploadResponse = await fetch("/upload-stream", {
    method: "POST",
    headers: {
      "Content-Type": "application/octet-stream",
    },
    body: encryptedStream,
    duplex: "half",
    signal: uploadAbortController?.signal,
  });

  if (!uploadResponse.ok) {
    throw new Error(`Upload failed: ${uploadResponse.status}`);
  }

  updateProgress(98, "Finalizing...");
  const serverData = await uploadResponse.json();

  if (!serverData.fileId) {
    throw new Error("Server did not return a file ID.");
  }

  await uploadMetadata(serverData.fileId, metadata, serverData.uploadToken);

  // triggerLockAndComplete() takes the progress to 100%
  updateProgress(98, "Finalizing...");
  showUploadSuccess(generateShareLink(serverData.fileId), metadata.expiresAt);
}

async function executeBufferedUpload(file) {
  updateProgress(5, "Generating encryption key...");
  const aesKey = await CryptoModule.generateAESKey();

  updateProgress(10, "Encrypting file in chunks...");
  const encryptedBlob = await CryptoModule.encryptFileChunked(
    file,
    aesKey,
    (chunkProgress) => {
      // Encryption takes 10-45% of the total progress
      const overallProgress = 10 + Math.round(chunkProgress * 0.35);
      updateProgress(overallProgress, `Encrypting... ${chunkProgress}%`);
    },
  );

  updateProgress(45, "Computing file hash for signature...");
  const originalFileHash = await CryptoModule.hashFile(file);

  updateProgress(48, "Preparing metadata...");
  const metadata = await prepareMetadata(file, originalFileHash, aesKey);

  updateProgress(50, "Uploading encrypted file...");
  const formData = new FormData();
  formData.append("encryptedFile", encryptedBlob, "encrypted.bin");

  // XMLHttpRequest rather than fetch, because it reports upload progress
  const serverData = await new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/upload", true);

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) {
        const percentComplete = event.loaded / event.total;
        // The upload covers 50-85% of the progress bar
        const overallProgress = 50 + Math.round(percentComplete * 35);
        updateProgress(
          overallProgress,
          `Uploading... ${Math.round(percentComplete * 100)}%`,
        );
      }
    };

    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          const response = JSON.parse(xhr.responseText);
          resolve(response);
        } catch {
          reject(new Error("Invalid server response"));
        }
      } else {
        try {
          const error = JSON.parse(xhr.responseText);
          reject(new Error(error.error || `Upload failed: ${xhr.status}`));
        } catch {
          reject(new Error(`Upload failed: ${xhr.status}`));
        }
      }
    };

    xhr.onerror = () => reject(new Error("Network error during upload"));
    xhr.onabort = () => reject(new DOMException("Aborted", "AbortError"));

    if (uploadAbortController) {
      uploadAbortController.signal.addEventListener("abort", () => xhr.abort());
    }

    xhr.send(formData);
  });

  if (!serverData.fileId) {
    throw new Error("Server did not return a file ID.");
  }

  await uploadMetadata(serverData.fileId, metadata, serverData.uploadToken);

  // triggerLockAndComplete() takes the progress to 100%
  updateProgress(98, "Finalizing...");
  showUploadSuccess(generateShareLink(serverData.fileId), metadata.expiresAt);
}

async function prepareMetadata(file, contentHash, aesKey) {
  const expiryHours = getSelectedExpiryHours();
  const expiresAt = Date.now() + expiryHours * 60 * 60 * 1000;
  const selectedRecipients = getSelectedRecipients();

  const metadata = {
    version: 2,
    // No filename: it's encrypted inside the file itself
    size: file.size,
    contentHash: contentHash,
    timestamp: new Date().toISOString(),
    expiresAt: expiresAt,
    expiryHours: expiryHours,
    accessModes: [],
    encryptedKeys: [],
    signature: null,
  };

  if (selectedRecipients.length > 0) {
    metadata.accessModes.push("identity");

    for (const recipientId of selectedRecipients) {
      const contact = await IdentityManager.getContact(recipientId);
      if (contact) {
        const recipientPublicKey = await CryptoModule.importECDHPublicKey(
          contact.encryptionPublicKey,
        );
        const encryptedKeyBundle = await CryptoModule.encryptKeyForRecipient(
          aesKey,
          recipientPublicKey,
        );

        metadata.encryptedKeys.push({
          recipientId: recipientId,
          recipientFingerprint: contact.fingerprint,
          ...encryptedKeyBundle,
        });
      }
    }
  }

  if (currentIdentity) {
    const loadedIdentity =
      await IdentityManager.loadIdentityKeys(currentIdentity);

    const signatureBundle = await CryptoModule.signFileMetadata(
      { filename: file.name, size: file.size, contentHash: contentHash },
      loadedIdentity.signing.privateKey,
    );

    metadata.signature = {
      ...signatureBundle,
      signerId: currentIdentity.id,
      signerDisplayName: currentIdentity.displayName,
      signerFingerprint: currentIdentity.fingerprint,
      signerPublicKey: currentIdentity.signing.publicKey,
    };
  }

  return metadata;
}

async function uploadMetadata(fileId, metadata, uploadToken) {
  // Always store metadata: the expiry cleanup job only knows about files with a row
  updateProgress(95, "Uploading metadata...");

  const metadataResponse = await fetch(`/metadata/${fileId}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Upload-Token": uploadToken,
    },
    body: JSON.stringify(metadata),
  }).catch(() => null);

  // Without metadata the file has no expiry, signature or recipient keys, and the
  // server deletes it, so a failure here fails the upload
  if (!metadataResponse?.ok) {
    const body = await metadataResponse?.json().catch(() => null);
    const error = new Error(
      body?.error || "Failed to save the file's details. Please try again.",
    );
    error.name = "MetadataError"; // Already uploaded, so don't retry the upload
    throw error;
  }

  return metadata;
}

function generateShareLink(fileId) {
  return `${window.location.origin}/download?id=${encodeURIComponent(fileId)}`;
}

async function showUploadSuccess(shareLink, expiresAt) {
  // Wait for the lock animation to finish so the overlay hides at the right moment
  if (window.encryptionAnimator) {
    await window.encryptionAnimator.triggerLockAndComplete();
  }

  hideProgress();
  showShareLink(shareLink);

  if (expiresAt) {
    startCountdownTimer(expiresAt);
  }

  const recipientCount = getSelectedRecipients().length;
  showUploadStatusBadges(recipientCount, !!currentIdentity);
  showShareModeInfo(recipientCount);
  showSignatureStatusInfo(currentIdentity);
  updateSecurityWarning();
}

function showShareModeInfo(recipientCount) {
  const infoEl = document.getElementById("shareModeInfo");
  if (!infoEl) return;

  let message;
  let icon;

  if (recipientCount > 0) {
    icon =
      '<svg class="lucide-icon inline-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>';
    message = `Identity-only access: Only ${recipientCount} selected recipient(s) can decrypt`;
  } else {
    icon =
      '<svg class="lucide-icon inline-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>';
    message = "Warning: No access method selected. File cannot be decrypted!";
  }

  infoEl.innerHTML = `<span class="info-icon">${icon}</span> ${message}`;
  infoEl.classList.add("show");
}

function showUploadStatusBadges(recipientCount, isSigned) {
  const container = document.getElementById("uploadStatusBadges");
  if (!container) return;

  const badges = [];

  if (recipientCount > 0) {
    badges.push(
      `<span class="status-badge badge-identity"><span class="badge-icon"><svg class="lucide-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg></span>${recipientCount} Recipient${recipientCount > 1 ? "s" : ""}</span>`,
    );
  }

  if (isSigned) {
    badges.push(
      `<span class="status-badge badge-signed"><span class="badge-icon"><svg class="lucide-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg></span>Signed</span>`,
    );
  }

  if (badges.length > 0) {
    container.innerHTML = badges.join("");
    container.classList.add("show");
  }
}

function showSignatureStatusInfo(identity) {
  const infoEl = document.getElementById("signatureStatusInfo");
  if (!infoEl) return;

  if (identity) {
    const shortFingerprint = identity.fingerprint
      .substring(0, 16)
      .toUpperCase();
    infoEl.innerHTML = `
      <div class="sig-status sig-signed">
        <div class="sig-verified-badge">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
            <path d="M20 6L9 17l-5-5"/>
          </svg>
        </div>
        <div class="sig-content">
          <span class="sig-detail">Signed by: ${escapeHtml(
            identity.displayName,
          )} (${shortFingerprint})</span>
          <span class="sig-note">Recipients can verify this file came from you.</span>
        </div>
      </div>
    `;
    infoEl.classList.add("show");
  } else {
    infoEl.classList.remove("show");
    infoEl.innerHTML = "";
  }
}

function updateSecurityWarning() {
  const warningEl = document.getElementById("securityWarning");
  if (!warningEl) return;

  warningEl.innerHTML = `
    <div class="spw-header">
      <span class="spw-indicator">▶</span>
      <span class="spw-title">IDENTITY-ONLY ACCESS</span>
    </div>
    <p class="spw-instruction">
      This link does not contain the decryption key. Only selected recipients with matching identities can decrypt.
    </p>
    <div class="spw-success-box">
      <span class="spw-success-icon"><svg class="lucide-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg></span>
      <span class="spw-success-text">
        <strong>ENHANCED SECURITY:</strong> Even if the link is intercepted,
        the file cannot be decrypted without the recipient's private key.
      </span>
    </div>
  `;
}
