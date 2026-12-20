// =============================================================================
// CrypShare encryption overlay
// =============================================================================
// The fullscreen lock animation shown while a file is encrypted and uploaded:
// a progress ring, hex particles streaming toward the lock, and a closing
// shackle at the end. Styling is done with CSS classes, as the CSP blocks
// inline styles. Exposed as window.encryptionAnimator.
// =============================================================================

const RING_CIRCUMFERENCE = 283;
const PARTICLE_INTERVAL_MS = 150;
const PARTICLE_POOL_SIZE = 25;
// Matches the particle animation duration in styles.css
const PARTICLE_LIFETIME_MS = 2100;
const HEX_CHARS = "0123456789ABCDEF";
const PARTICLE_DIRECTIONS = [
  "anim-top",
  "anim-right",
  "anim-bottom",
  "anim-left",
  "anim-topleft",
  "anim-topright",
  "anim-bottomleft",
  "anim-bottomright",
];
const OPEN_SHACKLE_PATH =
  "M16 36 L16 16 C16 5 24 -2 32 -2 C40 -2 48 5 48 16 L48 36";
const CLOSED_SHACKLE_PATH =
  "M16 36 L16 24 C16 13 24 6 32 6 C40 6 48 13 48 24 L48 36";

function randomHexChar() {
  return HEX_CHARS[Math.floor(Math.random() * HEX_CHARS.length)];
}

class EncryptionAnimator {
  constructor() {
    this.overlay = document.getElementById("encryptionOverlay");
    this.megaLock = document.getElementById("megaLock");
    this.megaShackle = document.getElementById("megaLockShackle");
    this.megaRingFill = document.getElementById("megaRingFill");
    this.megaParticles = document.getElementById("megaParticles");
    this.megaStatusText = document.getElementById("megaStatusText");
    this.megaProgressPercent = document.getElementById("megaProgressPercent");

    this.isFullscreenMode = false;
    this.isCompleting = false;
    // targetProgress is the real progress; currentVisProgress eases toward it
    this.targetProgress = 0;
    this.currentVisProgress = 0;
    this.animationFrameId = null;
    this.lastParticleTime = 0;

    // Particles are reused rather than created and removed each time
    this.particlePool = [];
    this.activeParticles = [];
    this.initParticlePool();

    document
      .getElementById("megaCancelBtn")
      ?.addEventListener("click", () => window.cancelUpload?.());
  }

  // ===========================================================================
  // Public API
  // ===========================================================================

  startEncryptionSequence() {
    this.showFullscreenOverlay();
  }

  updateProgressDisplay(percent, status) {
    if (this.isFullscreenMode) {
      this.updateMegaProgress(percent, status);
    }
  }

  /**
   * Finish the progress ring, close the shackle and hide the overlay.
   * Resolves once the overlay is hidden.
   */
  async triggerLockAndComplete() {
    if (!this.isFullscreenMode || this.isCompleting) return;
    this.isCompleting = true;

    this.targetProgress = 100;
    while (Math.abs(this.currentVisProgress - 100) > 0.5) {
      this.updateVisualProgress();
      await new Promise((r) => requestAnimationFrame(r));
    }

    this.currentVisProgress = 100;
    if (this.megaRingFill) {
      this.megaRingFill.setAttribute("stroke-dashoffset", "0");
    }
    if (this.megaProgressPercent) {
      this.megaProgressPercent.textContent = "100%";
    }

    this.stopMegaParticles();

    if (this.megaStatusText) {
      this.megaStatusText.textContent = "✓ ENCRYPTED";
    }

    if (this.megaShackle && typeof gsap !== "undefined") {
      this.megaLock?.classList.add("locking");

      await new Promise((resolve) => {
        gsap.to(this.megaShackle, {
          attr: { d: CLOSED_SHACKLE_PATH },
          duration: 0.5,
          ease: "power3.inOut",
          onComplete: resolve,
        });
      });

      // A small shake as the shackle lands
      if (this.megaLock) {
        gsap
          .timeline()
          .to(this.megaLock, { scale: 1.1, duration: 0.08, ease: "power4.out" })
          .to(this.megaLock, { scale: 0.95, duration: 0.06, ease: "power2.in" })
          .to(this.megaLock, { scale: 1.02, duration: 0.1, ease: "power2.out" })
          .to(this.megaLock, {
            scale: 1,
            duration: 0.2,
            ease: "elastic.out(1, 0.5)",
          });
      }
    }

    if (this.megaLock) {
      this.megaLock.classList.add("success");
    }
    this.createMegaEnergyBurst();

    // Let the locked state show briefly before hiding
    await new Promise((r) => setTimeout(r, 600));
    this.hideFullscreenOverlay();
  }

  reset() {
    if (this.isFullscreenMode) {
      this.hideFullscreenOverlay();
    }

    this.stopMegaParticles();
    this.isFullscreenMode = false;
    this.isCompleting = false;
    this.targetProgress = 0;
    this.currentVisProgress = 0;
  }

  // ===========================================================================
  // Overlay
  // ===========================================================================

  showFullscreenOverlay() {
    if (!this.overlay) return;

    this.isFullscreenMode = true;
    this.isCompleting = false;
    this.targetProgress = 0;
    this.currentVisProgress = 0;

    if (this.megaLock) {
      this.megaLock.classList.remove("success", "locking");
    }
    if (this.megaRingFill) {
      this.megaRingFill.setAttribute(
        "stroke-dashoffset",
        String(RING_CIRCUMFERENCE),
      );
    }
    if (this.megaStatusText) {
      this.megaStatusText.textContent = "INITIALIZING";
    }
    if (this.megaProgressPercent) {
      this.megaProgressPercent.textContent = "0%";
    }
    if (this.megaShackle && typeof gsap !== "undefined") {
      gsap.set(this.megaShackle, { attr: { d: OPEN_SHACKLE_PATH } });
    }

    this.releaseActiveParticles();
    this.overlay.classList.add("active");
    this.startMegaParticles();
  }

  hideFullscreenOverlay() {
    if (!this.overlay) return;

    this.isFullscreenMode = false;
    this.isCompleting = false;
    this.targetProgress = 0;
    this.currentVisProgress = 0;
    this.stopMegaParticles();

    this.overlay.classList.remove("active");

    // Clear the lock state once the fade-out transition has finished
    setTimeout(() => {
      this.megaLock?.classList.remove("success", "locking");
    }, 500);
  }

  updateMegaProgress(percent, status) {
    if (!this.isFullscreenMode || this.isCompleting) return;

    // Progress never moves backwards
    if (percent < this.targetProgress && percent > 0) return;
    this.targetProgress = percent;

    if (this.megaStatusText && status) {
      const hexPart = Array.from({ length: 4 }, randomHexChar).join("");
      this.megaStatusText.textContent = `[${hexPart}] ${status.toUpperCase()}`;
    }
  }

  /** Ease the displayed progress toward the target. Runs every frame. */
  updateVisualProgress() {
    if (!this.isFullscreenMode) return;

    const diff = this.targetProgress - this.currentVisProgress;
    if (Math.abs(diff) < 0.1) {
      this.currentVisProgress = this.targetProgress;
    } else {
      // Move faster the further behind the display is
      const speed = Math.max(0.05, Math.min(0.2, Math.abs(diff) * 0.05));
      this.currentVisProgress += diff * speed;
    }

    if (this.megaRingFill) {
      const offset =
        RING_CIRCUMFERENCE -
        (RING_CIRCUMFERENCE * this.currentVisProgress) / 100;
      this.megaRingFill.setAttribute("stroke-dashoffset", offset.toString());
    }
    if (this.megaProgressPercent) {
      this.megaProgressPercent.textContent = `${Math.round(this.currentVisProgress)}%`;
    }
  }

  createMegaEnergyBurst() {
    if (!this.megaLock) return;

    const burst = document.createElement("div");
    burst.classList.add("mega-energy-burst");
    this.megaLock.appendChild(burst);
    setTimeout(() => burst.remove(), 1000);
  }

  // ===========================================================================
  // Particles
  // ===========================================================================

  initParticlePool() {
    if (!this.megaParticles) return;

    for (let i = 0; i < PARTICLE_POOL_SIZE; i++) {
      const particle = document.createElement("span");
      particle.classList.add("mega-data-particle");
      this.megaParticles.appendChild(particle);
      this.particlePool.push({ element: particle, startTime: 0 });
    }
  }

  /** Spawn particles and ease the progress ring on each animation frame. */
  startMegaParticles() {
    if (!this.megaParticles) return;

    this.lastParticleTime = performance.now();

    const animate = (currentTime) => {
      if (!this.isFullscreenMode || this.isCompleting) return;

      if (currentTime - this.lastParticleTime >= PARTICLE_INTERVAL_MS) {
        this.spawnParticle();
        this.lastParticleTime = currentTime;
      }
      this.recycleCompletedParticles();
      this.updateVisualProgress();

      this.animationFrameId = requestAnimationFrame(animate);
    };

    this.animationFrameId = requestAnimationFrame(animate);
  }

  stopMegaParticles() {
    if (this.animationFrameId) {
      cancelAnimationFrame(this.animationFrameId);
      this.animationFrameId = null;
    }
    this.releaseActiveParticles();
  }

  spawnParticle() {
    const particleObj = this.particlePool.pop();
    if (!particleObj) return;

    const particle = particleObj.element;
    particle.textContent = randomHexChar();
    particle.classList.remove(...PARTICLE_DIRECTIONS);
    particle.classList.add(
      PARTICLE_DIRECTIONS[
        Math.floor(Math.random() * PARTICLE_DIRECTIONS.length)
      ],
      "mega-data-particle-active",
    );

    particleObj.startTime = performance.now();
    this.activeParticles.push(particleObj);
  }

  recycleCompletedParticles() {
    const now = performance.now();

    for (let i = this.activeParticles.length - 1; i >= 0; i--) {
      const p = this.activeParticles[i];
      if (now - p.startTime >= PARTICLE_LIFETIME_MS) {
        this.releaseParticle(p);
        this.activeParticles.splice(i, 1);
      }
    }
  }

  releaseActiveParticles() {
    this.activeParticles.forEach((p) => this.releaseParticle(p));
    this.activeParticles = [];
  }

  releaseParticle(particleObj) {
    particleObj.element.classList.remove(
      "mega-data-particle-active",
      ...PARTICLE_DIRECTIONS,
    );
    this.particlePool.push(particleObj);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  window.encryptionAnimator = new EncryptionAnimator();
});
