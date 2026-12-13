/**
 * Multi-Vendor DVR/NVR Forensic Analysis Tool
 * UI Controller: Toasts, Modals, Drawers, Tabs, Copy Helpers & Search Modal
 */

export const UI = {
  /**
   * Displays an unobtrusive toast notification.
   */
  showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;

    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;

    let icon = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>`;
    if (type === "success") {
      icon = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#38BDF8" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>`;
    } else if (type === "error") {
      icon = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#ef4444" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>`;
    }

    toast.innerHTML = `
      ${icon}
      <span class="toast-msg">${message}</span>
    `;

    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transform = "translateX(40px)";
      toast.style.transition = "all 0.3s ease";
      setTimeout(() => toast.remove(), 300);
    }, 4000);
  },

  /**
   * Copies text to clipboard with instant user feedback.
   */
  copyToClipboard(text, label = "Hash") {
    navigator.clipboard.writeText(text).then(() => {
      UI.showToast(`${label} copied to clipboard`, "success");
    }).catch(() => {
      UI.showToast("Failed to copy to clipboard", "error");
    });
  },

  /**
   * Opens a specified modal by ID.
   */
  openModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
      modal.classList.add("open");
    }
  },

  /**
   * Closes a specified modal by ID.
   */
  closeModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
      modal.classList.remove("open");
    }
  },

  /**
   * Opens the slide-out detail drawer.
   */
  openDrawer(title, bodyHtml, footerHtml = "") {
    const drawer = document.getElementById("side-drawer");
    const backdrop = document.getElementById("drawer-backdrop");
    const titleEl = document.getElementById("drawer-title");
    const bodyEl = document.getElementById("drawer-body");
    const footerEl = document.getElementById("drawer-footer");

    if (titleEl) titleEl.innerText = title;
    if (bodyEl) bodyEl.innerHTML = bodyHtml;
    if (footerEl) footerEl.innerHTML = footerHtml;

    if (drawer && backdrop) {
      drawer.classList.add("open");
      backdrop.classList.add("open");
    }
  },

  /**
   * Closes the slide-out detail drawer.
   */
  closeDrawer() {
    const drawer = document.getElementById("side-drawer");
    const backdrop = document.getElementById("drawer-backdrop");
    if (drawer && backdrop) {
      drawer.classList.remove("open");
      backdrop.classList.remove("open");
    }
  },

  /**
   * Setup tabs behavior for container elements.
   */
  setupTabs(navContainerSelector, callback) {
    const nav = document.querySelector(navContainerSelector);
    if (!nav) return;

    nav.querySelectorAll(".tab-btn").forEach(btn => {
      btn.addEventListener("click", () => {
        nav.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
        if (callback) callback(btn.dataset.tab);
      });
    });
  },

  /**
   * Robust parser for backend UTC ISO strings, SQLite naive datetime strings, and epoch values.
   * Treats naive UTC strings as UTC ('Z') so that IST formatting is exact and never distorted.
   */
  parseForensicDate(dateVal) {
    if (!dateVal) return null;
    if (dateVal instanceof Date) return isNaN(dateVal.getTime()) ? null : dateVal;
    if (typeof dateVal === "number") {
      const d = new Date(dateVal);
      return isNaN(d.getTime()) ? null : d;
    }
    if (typeof dateVal === "string") {
      let s = dateVal.trim();
      if (!s || s === "—" || s === "--") return null;

      // Normalize SQLite / Python datetime strings like "2026-09-11 02:25:00.123456"
      s = s.replace(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})/, "$1T$2");

      // If it is an ISO date without a timezone designator (no 'Z' and no +/-HH:MM),
      // treat it as UTC time ('Z'), because all forensic backend timestamps are UTC.
      if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(s)) {
        if (!s.endsWith("Z") && !/[+-]\d{2}(?::?\d{2})?$/.test(s)) {
          s += "Z";
        }
      }

      const d = new Date(s);
      if (!isNaN(d.getTime())) return d;
      const fallback = new Date(dateVal);
      return isNaN(fallback.getTime()) ? null : fallback;
    }
    return null;
  },

  /**
   * Formats a date/timestamp in Indian Standard Time (IST - Asia/Kolkata) with Indian format (DD/MM/YYYY, hh:mm:ss A IST).
   */
  formatIndianDateTime(dateVal) {
    if (!dateVal) return "—";
    const dateObj = (UI && UI.parseForensicDate) ? UI.parseForensicDate(dateVal) : new Date(dateVal);
    if (!dateObj || isNaN(dateObj.getTime())) return "—";

    const dateStr = dateObj.toLocaleDateString("en-IN", {
      timeZone: "Asia/Kolkata",
      day: "2-digit",
      month: "2-digit",
      year: "numeric"
    });
    const timeStr = dateObj.toLocaleTimeString("en-IN", {
      timeZone: "Asia/Kolkata",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: true
    });
    return `${dateStr}, ${timeStr} IST`;
  },

  formatIndianDate(dateVal) {
    if (!dateVal) return "—";
    const dateObj = (UI && UI.parseForensicDate) ? UI.parseForensicDate(dateVal) : new Date(dateVal);
    if (!dateObj || isNaN(dateObj.getTime())) return "—";

    return dateObj.toLocaleDateString("en-IN", {
      timeZone: "Asia/Kolkata",
      day: "2-digit",
      month: "2-digit",
      year: "numeric"
    });
  },

  formatIndianTime(dateVal) {
    if (!dateVal) return "--:--:--";
    const dateObj = (UI && UI.parseForensicDate) ? UI.parseForensicDate(dateVal) : new Date(dateVal);
    if (!dateObj || isNaN(dateObj.getTime())) return "--:--:--";

    return dateObj.toLocaleTimeString("en-IN", {
      timeZone: "Asia/Kolkata",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: true
    }) + " IST";
  }
};

window.UI = UI;
window.formatIndianDateTime = function(d) { return UI.formatIndianDateTime(d); };
window.formatIndianDate = function(d) { return UI.formatIndianDate(d); };
window.formatIndianTime = function(d) { return UI.formatIndianTime(d); };
window.parseForensicDate = function(d) { return UI.parseForensicDate(d); };

