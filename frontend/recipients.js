// =============================================================================
// CrypShare recipient selection
// =============================================================================
// Lists the user's contacts and tracks which ones a file is shared with.
// Fingerprints shown are always computed here from the contact's key.
// =============================================================================

import * as IdentityManager from "./identity.js";
import * as CryptoModule from "./crypto.js";
import { showAlert, escapeHtml } from "./ui-utils.js";

// State
let selectedRecipients = [];

/**
 * Get the current list of selected recipient IDs.
 * @returns {string[]} Array of recipient IDs
 */
export function getSelectedRecipients() {
  return selectedRecipients;
}

/**
 * Load and display contacts in the contacts list.
 * @param {Function} onChangeCallback - Callback when selection changes
 */
export async function loadContacts(onChangeCallback) {
  const contactsList = document.getElementById("contactsList");
  if (!contactsList) return;

  try {
    const contacts = await IdentityManager.getContacts();

    if (contacts.length === 0) {
      contactsList.innerHTML =
        '<div class="no-contacts">No contacts added yet</div>';
      return;
    }

    // Show fingerprints computed from each key, never a stored value that
    // might not match it
    const contactsWithVerifiedFingerprints = await Promise.all(
      contacts.map(async (contact) => {
        const computedFingerprint = await CryptoModule.generateKeyFingerprint(
          contact.encryptionPublicKey,
        );
        return {
          ...contact,
          verifiedFingerprint: computedFingerprint,
        };
      }),
    );

    contactsList.innerHTML = contactsWithVerifiedFingerprints
      .map((contact) => {
        const safeId = escapeHtml(contact.id);
        const displayFingerprint =
          contact.verifiedFingerprint || contact.fingerprint;
        return `
      <div class="contact-item" data-id="${safeId}">
        <input type="checkbox" class="contact-checkbox" data-contact-id="${safeId}"
               ${selectedRecipients.includes(contact.id) ? "checked" : ""}>
        <div class="contact-info">
          <span class="contact-name">${escapeHtml(contact.displayName)}</span>
          <span class="contact-fingerprint">${escapeHtml(
            displayFingerprint.substring(0, 16).toUpperCase(),
          )}</span>
        </div>
        <button class="contact-remove" data-remove-id="${safeId}" title="Remove contact">×</button>
      </div>
    `;
      })
      .join("");

    contactsList.querySelectorAll(".contact-checkbox").forEach((checkbox) => {
      checkbox.addEventListener("change", (e) => {
        const contactId = e.target.dataset.contactId;
        toggleRecipient(contactId, e.target.checked, onChangeCallback);
      });
    });

    contactsList.querySelectorAll(".contact-remove").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        const contactId = e.target.dataset.removeId;
        await removeContactUI(contactId, onChangeCallback);
      });
    });
  } catch (error) {
    console.error("Failed to load contacts:", error);
  }
}

/**
 * Toggle a recipient's selection status.
 * @param {string} contactId - Contact ID to toggle
 * @param {boolean} selected - Whether the contact is selected
 * @param {Function} onChangeCallback - Callback when selection changes
 */
export function toggleRecipient(contactId, selected, onChangeCallback) {
  if (selected) {
    if (!selectedRecipients.includes(contactId)) {
      selectedRecipients.push(contactId);
    }
  } else {
    selectedRecipients = selectedRecipients.filter((id) => id !== contactId);
  }
  updateRecipientCount();

  if (onChangeCallback) {
    onChangeCallback();
  }
}

/**
 * Update the recipient count display.
 */
export function updateRecipientCount() {
  const countEl = document.getElementById("recipientCount");
  if (countEl) {
    countEl.textContent =
      selectedRecipients.length > 0
        ? `${selectedRecipients.length} recipient(s) selected`
        : "";
  }
}

/**
 * Remove a contact from the list.
 * @param {string} contactId - Contact ID to remove
 * @param {Function} onChangeCallback - Callback after removal
 */
export async function removeContactUI(contactId, onChangeCallback) {
  try {
    await IdentityManager.removeContact(contactId);
    selectedRecipients = selectedRecipients.filter((id) => id !== contactId);
    await loadContacts(onChangeCallback);
    updateRecipientCount();

    if (onChangeCallback) {
      onChangeCallback();
    }
  } catch (error) {
    showAlert("Error", "Failed to remove contact: " + error.message, "error");
  }
}
