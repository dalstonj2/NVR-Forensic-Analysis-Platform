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
      icon = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#10b981" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>`;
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
   * Formats a date/timestamp in Indian Standard Time (IST - Asia/Kolkata) with Indian format (DD/MM/YYYY, hh:mm:ss A IST).
   */
  formatIndianDateTime(dateVal) {
    if (!dateVal) return "—";
    const dateObj = typeof dateVal === "string" || typeof dateVal === "number" ? new Date(dateVal) : dateVal;
    if (isNaN(dateObj.getTime())) return "—";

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
    const dateObj = typeof dateVal === "string" || typeof dateVal === "number" ? new Date(dateVal) : dateVal;
    if (isNaN(dateObj.getTime())) return "—";

    return dateObj.toLocaleDateString("en-IN", {
      timeZone: "Asia/Kolkata",
      day: "2-digit",
      month: "2-digit",
      year: "numeric"
    });
  },

  formatIndianTime(dateVal) {
    if (!dateVal) return "--:--:--";
    const dateObj = typeof dateVal === "string" || typeof dateVal === "number" ? new Date(dateVal) : dateVal;
    if (isNaN(dateObj.getTime())) return "--:--:--";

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
window.formatIndianDateTime = UI.formatIndianDateTime;
window.formatIndianDate = UI.formatIndianDate;
window.formatIndianTime = UI.formatIndianTime;

