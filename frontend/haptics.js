// =============================================================================
// CrypShare haptic feedback
// =============================================================================
// Short vibrations on devices with the Vibration API. Does nothing elsewhere.
// =============================================================================

/**
 * Check if the device supports haptic feedback (Vibration API).
 * @returns {boolean} True if haptics are supported
 */
function isHapticsSupported() {
  return "vibrate" in navigator;
}

/**
 * Trigger a heavy/strong haptic feedback - for important events.
 * Use for: major success events, completions, significant actions.
 */
export function hapticHeavy() {
  if (!isHapticsSupported()) return;
  navigator.vibrate(50);
}

/**
 * Trigger a success haptic pattern - double pulse for positive feedback.
 * Use for: upload complete, copy success, identity created.
 */
export function hapticSuccess() {
  if (!isHapticsSupported()) return;
  // Double pulse pattern: vibrate-pause-vibrate
  navigator.vibrate([30, 50, 30]);
}

/**
 * Trigger an error/warning haptic pattern - distinct pattern for alerts.
 * Use for: errors, warnings, validation failures.
 */
export function hapticError() {
  if (!isHapticsSupported()) return;
  // Three short pulses to indicate error/warning
  navigator.vibrate([50, 30, 50, 30, 50]);
}

/**
 * Trigger a notification haptic pattern - attention-grabbing pattern.
 * Use for: important notifications, signature verification results.
 */
export function hapticNotification() {
  if (!isHapticsSupported()) return;
  // Single strong pulse
  navigator.vibrate(75);
}

/**
 * Trigger a selection change haptic - very light feedback.
 * Use for: dropdown selections, checkbox toggles, recipient selection.
 */
export function hapticSelection() {
  if (!isHapticsSupported()) return;
  navigator.vibrate(5);
}
