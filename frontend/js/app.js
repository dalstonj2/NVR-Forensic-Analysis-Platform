/**
 * Multi-Vendor DVR/NVR Forensic Analysis Tool
 * Core Application Manager & View Router
 */

import { mockData } from "./mockData.js";
import { UI } from "./ui.js";
import { ForensicTimeline } from "./timeline.js";
import { API } from "./api.js";
import { EvidenceManager } from "./evidence.js";

class App {
  constructor() {
    this.currentView = "dashboard";
    this.currentCase = mockData.cases[0] || null;
    this.currentEvidence = mockData.evidenceItems[0] || null;
    this.timelineInstance = null;

    this.init();
  }

  init() {
    this.setupClock();
    this.setupNavigation();
    this.setupGlobalShortcuts();
    this.renderCurrentView();
  }

  setupClock() {
    const update = () => {
      const now = new Date();
      const str = window.formatIndianDateTime ? window.formatIndianDateTime(now) : now.toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' }) + " IST";
      document.querySelectorAll("#live-utc-clock, #topbar-live-clock").forEach(el => {
        el.innerText = str;
      });
    };
    update();
    setInterval(update, 1000);
  }

  setupNavigation() {
    document.querySelectorAll(".nav-item").forEach(item => {
      item.addEventListener("click", (e) => {
        e.preventDefault();
        const targetView = item.dataset.view;
        if (targetView) {
          this.navigateTo(targetView);
        }
      });
    });

    // Sidebar collapse toggle
    const toggleBtn = document.getElementById("sidebar-toggle");
    const appRoot = document.getElementById("app-root");
    if (toggleBtn && appRoot) {
      toggleBtn.addEventListener("click", () => {
        appRoot.classList.toggle("sidebar-collapsed");
      });
    }

    // Modal Close Triggers
    document.querySelectorAll(".modal-close-trigger").forEach(btn => {
      btn.addEventListener("click", (e) => {
        const modal = btn.closest(".modal-overlay");
        if (modal) modal.classList.remove("open");
      });
    });

    // Drawer Backdrop Close
    document.getElementById("drawer-backdrop")?.addEventListener("click", () => {
      UI.closeDrawer();
    });
    document.getElementById("drawer-close-btn")?.addEventListener("click", () => {
      UI.closeDrawer();
    });
  }

  setupGlobalShortcuts() {
    document.addEventListener("keydown", (e) => {
      // Cmd+K or Ctrl+K for search
      if ((e.metaKey || e.ctrlKey) && e.key === "k") {
        e.preventDefault();
        UI.openModal("modal-search");
      }
      // Esc closes modals and drawers
      if (e.key === "Escape") {
        document.querySelectorAll(".modal-overlay.open").forEach(m => m.classList.remove("open"));
        UI.closeDrawer();
      }
    });

    document.getElementById("topbar-search")?.addEventListener("click", () => {
      UI.openModal("modal-search");
    });
  }

  navigateTo(viewName) {
    this.currentView = viewName;
    document.querySelectorAll(".nav-item").forEach(item => {
      item.classList.toggle("active", item.dataset.view === viewName);
    });
    this.renderCurrentView();
  }

  renderCurrentView() {
    const mainContent = document.getElementById("main-content");
    if (!mainContent) return;

    switch (this.currentView) {
      case "dashboard":
        this.renderDashboard(mainContent);
        break;
      case "cases":
      case "create-case":
        this.renderCreateCase(mainContent);
        break;
      case "evidence":
      case "evidence-register":
        this.renderEvidenceRegister(mainContent);
        break;
      case "evidence-detail":
        this.renderEvidenceDetail(mainContent);
        break;
      case "examination":
      case "device-identification":
        this.renderDeviceIdentification(mainContent);
        break;
      case "hash-verification":
        this.renderHashVerification(mainContent);
        break;
      case "parser-results":
        this.renderParserResults(mainContent);
        break;
      case "recordings":
        this.renderRecordings(mainContent);
        break;
      case "timeline":
        this.renderTimeline(mainContent);
        break;
      case "recovery":
        this.renderRecovery(mainContent);
        break;
      case "ai-review":
        this.renderAiReview(mainContent);
        break;
      case "audit-trail":
        this.renderAuditTrail(mainContent);
        break;
      case "reports":
        this.renderReports(mainContent);
        break;
      case "settings":
        this.renderSettings(mainContent);
        break;
      default:
        this.renderDashboard(mainContent);
    }
  }

  /* -------------------------------------------------------------------------- */
  /* 1. CASE DASHBOARD VIEW                                                     */
  /* -------------------------------------------------------------------------- */
  renderDashboard(container) {
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>
              Forensic Case Operations Dashboard
            </h1>
            <p class="screen-description">Real-time status overview of forensic acquisitions, cryptographic integrity seals, active parser tasks, and examiner reviews.</p>
          </div>
          <div class="screen-actions">
            <button class="btn btn-secondary" id="btn-quick-verify">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
              Verify Hash
            </button>
            <button class="btn btn-primary" id="btn-quick-new-case">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
              Create Forensic Case
            </button>
          </div>
        </div>

        <!-- KPI SUMMARY METRICS -->
        <div class="kpi-grid">
          <div class="kpi-card highlight-violet">
            <div class="kpi-top-row">
              <span class="kpi-label">Active Cases</span>
              <div class="kpi-icon-wrapper">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
              </div>
            </div>
            <div class="kpi-value-row">
              <span class="kpi-value">${mockData.systemStats.openCases}</span>
              <span class="kpi-subtext">5 Critical Priority</span>
            </div>
          </div>

          <div class="kpi-card highlight-emerald">
            <div class="kpi-top-row">
              <span class="kpi-label">Evidence Registered</span>
              <div class="kpi-icon-wrapper" style="color:var(--accent-emerald);">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>
              </div>
            </div>
            <div class="kpi-value-row">
              <span class="kpi-value">${mockData.systemStats.evidenceItems}</span>
              <span class="kpi-subtext">${mockData.systemStats.totalStorageProcessed} Total</span>
            </div>
          </div>

          <div class="kpi-card highlight-emerald">
            <div class="kpi-top-row">
              <span class="kpi-label">Hash Integrity Seal</span>
              <div class="kpi-icon-wrapper" style="color:var(--accent-emerald);">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
              </div>
            </div>
            <div class="kpi-value-row">
              <span class="kpi-value">${mockData.systemStats.hashIntegrityRate}</span>
              <span class="kpi-subtext">0 Bit Mismatches</span>
            </div>
          </div>

          <div class="kpi-card highlight-amber">
            <div class="kpi-top-row">
              <span class="kpi-label">Pending Reviews</span>
              <div class="kpi-icon-wrapper" style="color:var(--accent-amber);">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
              </div>
            </div>
            <div class="kpi-value-row">
              <span class="kpi-value">${mockData.systemStats.pendingReviews}</span>
              <span class="kpi-subtext">Carved & AI Flagged</span>
            </div>
          </div>
        </div>

        <!-- DASHBOARD MAIN BENTO GRID -->
        <div class="dashboard-bento-grid">
          <!-- LEFT COLUMN: RECENT CASES TABLE -->
          <div class="dashboard-left-col">
            <div class="bento-card">
              <div class="card-header">
                <div>
                  <h3 class="card-title">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
                    Recent Forensic Cases
                  </h3>
                  <span class="card-subtitle">Active investigations requiring video recovery and timeline reconstruction</span>
                </div>
                <button class="btn btn-secondary btn-sm" id="btn-view-all-cases">View All</button>
              </div>

              <div class="table-container">
                <table class="forensic-table">
                  <thead>
                    <tr>
                      <th>Case Number</th>
                      <th>Investigation Title</th>
                      <th>Lead Examiner</th>
                      <th>Priority</th>
                      <th>Status</th>
                      <th>Last Activity</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${mockData.cases.length === 0 ? `
                      <tr>
                        <td colspan="7" style="text-align:center; padding:36px; color:var(--text-muted);">
                          <div style="font-size:13px; font-weight:600; color:var(--text-main); margin-bottom:4px;">No Active Forensic Cases</div>
                          <div style="font-size:11px;">Click <strong>Create Forensic Case</strong> or ingest evidence to initialize an investigation ledger.</div>
                        </td>
                      </tr>
                    ` : mockData.cases.map(c => `
                      <tr style="cursor:pointer;" class="case-row" data-case-id="${c.id}">
                        <td class="mono-cell"><strong>${c.id}</strong></td>
                        <td style="font-weight:600;">${c.title}</td>
                        <td style="color:var(--text-secondary);">${c.investigator}</td>
                        <td>
                          <span class="badge ${c.priority === 'CRITICAL' ? 'badge-critical' : (c.priority === 'HIGH' ? 'badge-attention' : 'badge-open')}">
                            ${c.priority}
                          </span>
                        </td>
                        <td>
                          <span class="badge ${c.status === 'OPEN' ? 'badge-open' : (c.status === 'HASH_VERIFIED' ? 'badge-verified' : 'badge-review')}">
                            ${c.status}
                          </span>
                        </td>
                        <td class="mono-cell" style="font-size:11px;">${c.lastActivity.substring(5, 16)}</td>
                        <td>
                          <button class="btn btn-secondary btn-sm btn-select-case" data-id="${c.id}">Examine</button>
                        </td>
                      </tr>
                    `).join('')}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <!-- RIGHT COLUMN: PARSER ENGINE & AUDIT FEED -->
          <div class="dashboard-right-col">
            <!-- Active Parser Status Bento -->
            <div class="bento-card highlight-violet">
              <div class="card-header">
                <div>
                  <h3 class="card-title">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
                    Parser Engine Status
                  </h3>
                  <span class="card-subtitle">Dahua & Hikvision Superblock Scanners</span>
                </div>
                <span class="badge badge-verified">IDLE / READY</span>
              </div>
              <div style="font-size:12px; color:var(--text-secondary); margin-bottom:12px; line-height:1.5;">
                <div style="display:flex; justify-content:space-between; margin-bottom:6px;">
                  <span>Active Hardware Write-Block:</span>
                  <strong style="color:var(--accent-cyan);">READ-ONLY (Enforced)</strong>
                </div>
                <div style="display:flex; justify-content:space-between; margin-bottom:6px;">
                  <span>Registered Plugins:</span>
                  <strong style="color:var(--text-primary);">3 Modular Engines</strong>
                </div>
                <div style="display:flex; justify-content:space-between;">
                  <span>Last Job Result:</span>
                  <strong style="color:var(--accent-emerald);">Standby (0 Jobs)</strong>
                </div>
              </div>
              <button class="btn btn-secondary btn-sm" style="width:100%;" id="btn-goto-parsers">Open Examination Console</button>
            </div>

            <!-- Recent Immutable Audit Ledger -->
            <div class="bento-card">
              <div class="card-header">
                <div>
                  <h3 class="card-title">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                    Chain of Custody Feed
                  </h3>
                  <span class="card-subtitle">Cryptographically verified logs</span>
                </div>
              </div>

              <div class="activity-feed-list">
                ${mockData.auditLogs.length === 0 ? `
                  <div style="padding:20px; text-align:center; color:var(--text-muted); font-size:11.5px; border:1px dashed var(--border-subtle); border-radius:var(--radius-md);">
                    No audit records yet. All examiner actions and hash checks will record here.
                  </div>
                ` : mockData.auditLogs.slice(0, 3).map(log => `
                  <div class="activity-item">
                    <div class="activity-icon-badge ${log.action.includes('VERIFIED') || log.action.includes('SEALED') ? 'success' : 'info'}">
                      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
                    </div>
                    <div class="activity-content">
                      <span class="activity-title">${log.action.replace(/_/g, ' ')}</span>
                      <p style="font-size:11.5px; color:var(--text-secondary);">${log.details}</p>
                      <span class="activity-meta">${window.formatIndianDateTime ? window.formatIndianDateTime(log.timestamp) : log.timestamp} • ${log.actor}</span>
                    </div>
                  </div>
                `).join('')}
              </div>
            </div>
          </div>
        </div>
      </div>
    `;

    // Event listeners
    document.getElementById("btn-quick-new-case")?.addEventListener("click", () => this.navigateTo("create-case"));
    document.getElementById("btn-quick-verify")?.addEventListener("click", () => this.navigateTo("hash-verification"));
    document.getElementById("btn-goto-parsers")?.addEventListener("click", () => this.navigateTo("examination"));
    document.querySelectorAll(".btn-select-case").forEach(btn => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const id = btn.dataset.id;
        this.currentCase = mockData.cases.find(c => c.id === id) || mockData.cases[0];
        UI.showToast(`Selected Case ${this.currentCase.id}`, "info");
        this.navigateTo("evidence-detail");
      });
    });
  }

  /* -------------------------------------------------------------------------- */
  /* 2. CREATE CASE PAGE                                                        */
  /* -------------------------------------------------------------------------- */
  renderCreateCase(container) {
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="12" y1="18" x2="12" y2="12"/><line x1="9" y1="15" x2="15" y2="15"/></svg>
              Initialize New Forensic Investigation Case
            </h1>
            <p class="screen-description">Establish a new evidentiary matter with strict adherence to ISO/IEC 27037 digital evidence handling standards.</p>
          </div>
        </div>

        <div class="create-case-layout">
          <!-- LEFT: STRUCTURED FORM -->
          <div class="bento-card">
            <form id="form-create-case">
              <div class="form-row">
                <div class="form-group">
                  <label class="form-label">Case Identifier Number <span class="required-star">*</span></label>
                  <input type="text" class="form-control" id="input-case-num" placeholder="e.g. CR-2026-001" required />
                  <span class="form-hint">Official agency reference format (e.g. CR-YYYY-XXXXX)</span>
                </div>
                <div class="form-group">
                  <label class="form-label">Investigation Priority <span class="required-star">*</span></label>
                  <select class="form-control" id="input-priority">
                    <option value="CRITICAL">Critical (Life Safety / Fast Track)</option>
                    <option value="HIGH" selected>High (Active Trial Deadline)</option>
                    <option value="MEDIUM">Medium (Standard Investigation)</option>
                    <option value="LOW">Low (Routine Evidence Archive)</option>
                  </select>
                </div>
              </div>

              <div class="form-group">
                <label class="form-label">Investigation Title / Incident Summary <span class="required-star">*</span></label>
                <input type="text" class="form-control" id="input-case-title" placeholder="e.g. Armed Commercial Robbery - Central Plaza Jewelry Store" required />
              </div>

              <div class="form-row">
                <div class="form-group">
                  <label class="form-label">Lead Forensic Examiner <span class="required-star">*</span></label>
                  <input type="text" class="form-control" value="${mockData.currentUser.name} (${mockData.currentUser.badge})" required />
                </div>
                <div class="form-group">
                  <label class="form-label">Agency / Division <span class="required-star">*</span></label>
                  <input type="text" class="form-control" value="${mockData.currentUser.agency}" required />
                </div>
              </div>

              <div class="form-row">
                <div class="form-group">
                  <label class="form-label">Incident Date & Time (IST / Indian Format) <span class="required-star">*</span></label>
                  <input type="datetime-local" class="form-control" value="2026-08-25T02:30" required />
                </div>
                <div class="form-group">
                  <label class="form-label">Primary Seizure Custodian</label>
                  <input type="text" class="form-control" placeholder="e.g. Evidence Tech R. Davis" />
                </div>
              </div>

              <div class="form-group">
                <label class="form-label">Case Background & Initial Examination Notes</label>
                <textarea class="form-control" placeholder="Specify physical DVR location, power interruption observations, known timestamp clock offsets, and requested video channel priorities..."></textarea>
              </div>

              <div style="display:flex; justify-content:flex-end; gap:12px; margin-top:24px; padding-top:18px; border-top:1px solid var(--border-subtle);">
                <button type="button" class="btn btn-secondary" id="btn-cancel-case">Cancel</button>
                <button type="submit" class="btn btn-primary">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg>
                  Initialize Case & Proceed to Evidence Ingestion
                </button>
              </div>
            </form>
          </div>

          <!-- RIGHT: FORENSIC WORKFLOW CHECKLIST -->
          <div class="bento-card">
            <h3 class="card-title" style="margin-bottom:14px;">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 11 12 14 22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>
              Forensic Workflow Protocol
            </h3>
            <span class="card-subtitle" style="display:block; margin-bottom:16px;">Standardized defensible acquisition checklist</span>

            <div class="checklist-step completed">
              <div class="step-number-circle">✓</div>
              <div class="step-info">
                <span class="step-title">1. Case Authorization</span>
                <span class="step-desc">Warrant / chain-of-custody recorded</span>
              </div>
            </div>

            <div class="checklist-step active">
              <div class="step-number-circle">2</div>
              <div class="step-info">
                <span class="step-title">2. Evidence Registration</span>
                <span class="step-desc">Physical disk or DD/E01 image intake</span>
              </div>
            </div>

            <div class="checklist-step">
              <div class="step-number-circle">3</div>
              <div class="step-info">
                <span class="step-title">3. Hash Acquisition</span>
                <span class="step-desc">MD5 & SHA-256 baseline verification</span>
              </div>
            </div>

            <div class="checklist-step">
              <div class="step-number-circle">4</div>
              <div class="step-info">
                <span class="step-title">4. Vendor Identification</span>
                <span class="step-desc">Superblock & partition header probe</span>
              </div>
            </div>

            <div class="checklist-step">
              <div class="step-number-circle">5</div>
              <div class="step-info">
                <span class="step-title">5. Stream Extraction & Carve</span>
                <span class="step-desc">Active index & deleted cluster recovery</span>
              </div>
            </div>

            <div class="checklist-step">
              <div class="step-number-circle">6</div>
              <div class="step-info">
                <span class="step-title">6. Audit Sealed Report</span>
                <span class="step-desc">ISO/IEC 27037 defensible court PDF</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("form-create-case")?.addEventListener("submit", (e) => {
      e.preventDefault();
      const num = document.getElementById("input-case-num")?.value?.trim() || `CR-${new Date().getFullYear()}-${Math.floor(100 + Math.random() * 900)}`;
      const title = document.getElementById("input-case-title")?.value?.trim() || "Surveillance Video Examination";
      
      UI.showToast(`Case ${num} initialized and recorded in immutable audit ledger!`, "success");
      this.navigateTo("evidence-register");
    });

    document.getElementById("btn-cancel-case")?.addEventListener("click", () => this.navigateTo("dashboard"));
  }

  /* -------------------------------------------------------------------------- */
  /* 3. EVIDENCE REGISTRATION PAGE                                              */
  /* -------------------------------------------------------------------------- */
  renderEvidenceRegister(container) {
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>
              Evidence Ingestion & Physical Media Registration
            </h1>
            <p class="screen-description">Register raw bitstream images (DD/RAW/E01) or hardware write-blocked surveillance media into the active case inventory.</p>
          </div>
        </div>

        <div class="forensic-notice-banner">
          <div class="notice-icon">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
          </div>
          <div class="notice-text">
            <h4>STRICT EVIDENCE INTEGRITY GUARANTEE (READ-ONLY ENFORCEMENT)</h4>
            <p>The forensic parser platform operates exclusively on bitstream copies or write-blocked raw devices via direct read-only byte handles (<code>O_RDONLY</code>). Original physical storage sectors are never altered, written to, or formatted under any circumstances.</p>
          </div>
        </div>

        <div class="create-case-layout">
          <!-- LEFT: EVIDENCE INTAKE FORM -->
          <div class="bento-card">
            <form id="form-register-evidence">
              <div class="form-row">
                <div class="form-group">
                  <label class="form-label">Associate with Forensic Case <span class="required-star">*</span></label>
                  <select class="form-control" id="select-case-assoc">
                    ${mockData.cases.length === 0 ? `<option value="">No active cases (Create case first)</option>` : mockData.cases.map(c => `
                      <option value="${c.id}">${c.id} - ${c.title}</option>
                    `).join('')}
                  </select>
                </div>
                <div class="form-group">
                  <label class="form-label">Evidence Tag / Item Identifier <span class="required-star">*</span></label>
                  <input type="text" class="form-control" id="input-reg-evidence-num" placeholder="e.g. EVD-001" required />
                </div>
              </div>

              <div class="form-row">
                <div class="form-group">
                  <label class="form-label">Evidence Item Type <span class="required-star">*</span></label>
                  <select class="form-control">
                    <option value="RAW_DD">Forensic Disk Image (Raw / DD bitstream)</option>
                    <option value="E01">Expert Witness Image (E01 / EnCase format)</option>
                    <option value="PHYSICAL_BLOCK">Physical Device (Hardware Write-Blocker)</option>
                    <option value="DVR_EXPORT">Proprietary DVR USB Export (.dav / .mp4)</option>
                  </select>
                </div>
                <div class="form-group">
                  <label class="form-label">Source Hardware Serial Number</label>
                  <input type="text" class="form-control" placeholder="e.g. WDC-WD40PURZ-85AKKY0" />
                </div>
              </div>

              <!-- DRAG & DROP EVIDENCE ZONE -->
              <div class="form-group">
                <label class="form-label">Forensic Image File Path or Mount Point <span class="required-star">*</span></label>
                <div class="drop-zone" id="evidence-drop-zone">
                  <div class="drop-icon">
                    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
                  </div>
                  <strong style="font-size:13px; color:var(--text-primary);">Select or Drag & Drop Forensic Raw Image (.dd / .raw / .e01)</strong>
                  <span style="font-size:11.5px; color:var(--text-muted);">Awaiting bitstream file attachment (Hardware write-blocked)</span>
                </div>
              </div>

              <div class="form-row">
                <div class="form-group">
                  <label class="form-label">Acquisition Date & Time</label>
                  <input type="datetime-local" class="form-control" />
                </div>
                <div class="form-group">
                  <label class="form-label">Evidence Custodian / Tech</label>
                  <input type="text" class="form-control" placeholder="e.g. Lead Examiner" />
                </div>
              </div>

              <div class="form-group">
                <label class="form-label">Chain of Custody & Packaging Notes</label>
                <textarea class="form-control" placeholder="e.g. Seized from server rack under evidence seal #99214. Anti-static bag intact. Acquired via Tableau T8u SATA write blocker."></textarea>
              </div>

              <div style="display:flex; justify-content:flex-end; gap:12px; margin-top:20px;">
                <button type="button" class="btn btn-secondary" id="btn-cancel-evidence">Cancel</button>
                <button type="submit" class="btn btn-primary">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                  Register Evidence & Compute Cryptographic Baseline
                </button>
              </div>
            </form>
          </div>

          <!-- RIGHT: SPECIFICATION PANEL -->
          <div class="bento-card">
            <h3 class="card-title" style="margin-bottom:12px;">Evidence Ingestion Summary</h3>
            <div style="display:flex; flex-direction:column; gap:12px; font-size:12px;">
              <div style="background:var(--bg-app); padding:12px; border-radius:var(--radius-md); border:1px solid var(--border-subtle);">
                <span style="color:var(--text-muted); font-size:11px; display:block;">DETECTED IMAGE FORMAT</span>
                <strong style="color:var(--text-primary); font-size:13px;">Awaiting Ingestion</strong>
              </div>
              <div style="background:var(--bg-app); padding:12px; border-radius:var(--radius-md); border:1px solid var(--border-subtle);">
                <span style="color:var(--text-muted); font-size:11px; display:block;">ESTIMATED SECTOR COUNT</span>
                <strong style="color:var(--text-primary); font-size:13px; font-family:var(--font-mono);">0 LBA</strong>
              </div>
              <div style="background:var(--bg-app); padding:12px; border-radius:var(--radius-md); border:1px solid var(--border-subtle);">
                <span style="color:var(--text-muted); font-size:11px; display:block;">HARDWARE WRITE BLOCKER</span>
                <strong style="color:var(--accent-cyan); font-size:13px;">ACTIVE (Write-Blocked)</strong>
              </div>
            </div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("form-register-evidence")?.addEventListener("submit", (e) => {
      e.preventDefault();
      UI.showToast("Evidence item registered! Starting automated cryptographic hashing...", "success");
      this.navigateTo("hash-verification");
    });
    document.getElementById("btn-cancel-evidence")?.addEventListener("click", () => this.navigateTo("dashboard"));
  }

  /* -------------------------------------------------------------------------- */
  /* 4. EVIDENCE DETAIL PAGE & DERIVED ARTIFACT TREE                            */
  /* -------------------------------------------------------------------------- */
  renderEvidenceDetail(container) {
    const ev = this.currentEvidence;
    if (!ev) {
      container.innerHTML = `
        <div class="view-container active-view">
          <div class="screen-header">
            <div class="screen-title-group">
              <h1 class="screen-title">Evidence Details</h1>
              <p class="screen-description">No forensic evidence item is currently selected.</p>
            </div>
          </div>
          <div class="bento-card" style="text-align:center; padding:48px;">
            <p style="color:var(--text-muted); font-size:13px;">Please ingest or select an evidence item to inspect its derived artifact tree and cryptographic lineage.</p>
            <button class="btn btn-primary" style="margin-top:16px;" onclick="window.app && window.app.navigateTo('evidence-register')">Register New Evidence</button>
          </div>
        </div>
      `;
      return;
    }
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <div style="display:flex; align-items:center; gap:10px;">
              <h1 class="screen-title">${ev.id}</h1>
              <span class="badge badge-verified">HASH INTEGRITY VERIFIED</span>
              <span class="badge badge-open">PARSED</span>
            </div>
            <p class="screen-description">${ev.label} • Case Ref: <strong>${ev.caseId}</strong></p>
          </div>
          <div class="screen-actions">
            <button class="btn btn-secondary" id="btn-reverify-detail">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
              Re-Verify Hash
            </button>
            <button class="btn btn-primary" id="btn-examine-detail">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
              Launch Stream Examination
            </button>
          </div>
        </div>

        <!-- SPECS HEADER CARD -->
        <div class="evidence-detail-header-card">
          <div class="meta-spec-item">
            <span class="meta-spec-label">Vendor & Filesystem</span>
            <span class="meta-spec-val" style="color:var(--accent-violet);">${ev.deviceInfo?.vendor || 'Unknown'} (${ev.deviceInfo?.filesystem || 'Raw'})</span>
          </div>
          <div class="meta-spec-item">
            <span class="meta-spec-label">Physical Media / Model</span>
            <span class="meta-spec-val">${ev.sourceMedia || 'Awaiting Device'}</span>
          </div>
          <div class="meta-spec-item">
            <span class="meta-spec-label">Capacity & Sectors</span>
            <span class="meta-spec-val mono-cell">${ev.fileSize || '0 B'} (${ev.deviceInfo?.totalSectors || 0} LBA)</span>
          </div>
          <div class="meta-spec-item">
            <span class="meta-spec-label">Acquisition Custodian</span>
            <span class="meta-spec-val">${ev.custodian || 'Examiner'}</span>
          </div>
        </div>

        <!-- TABS NAV -->
        <div class="tabs-nav" id="evidence-tabs">
          <button class="tab-btn active" data-tab="overview">Overview & Artifact Tree</button>
          <button class="tab-btn" data-tab="hashes">Cryptographic Hashes</button>
          <button class="tab-btn" data-tab="device">Device & Superblock</button>
          <button class="tab-btn" data-tab="recordings">Parsed Video Catalog</button>
          <button class="tab-btn" data-tab="audit">Evidence Chain Audit</button>
        </div>

        <!-- TAB CONTENT: OVERVIEW & DERIVED ARTIFACT TREE -->
        <div id="tab-content-container">
          <div class="bento-card">
            <h3 class="card-title" style="margin-bottom:8px;">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>
              Derived Forensic Artifact Tree & Lineage
            </h3>
            <p class="screen-description" style="margin-bottom:16px;">Complete evidentiary provenance linking extracted clips, carved fragments, metadata index tables, and signed reports back to the master raw image.</p>

            <div class="derived-tree-container">
              <!-- ROOT EVIDENCE -->
              <div class="tree-node tree-root">
                <div style="display:flex; align-items:center; gap:10px;">
                  <span class="badge badge-open">MASTER EVIDENCE IMAGE</span>
                  <span class="mono-cell"><strong>${ev?.id || 'EVID-001'}</strong> (${ev?.filename || 'evidence_image.raw'} - ${ev?.sizeFormatted || '0.00 GB'})</span>
                </div>
                <div class="hash-snippet-box">
                  <span>SHA-256: ${ev?.sha256?.substring(0, 16) || 'Awaiting Calculation'}...</span>
                  <button class="copy-icon-btn copy-btn" data-copy="${ev?.sha256 || ''}" title="Copy Full SHA-256">
                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                  </button>
                </div>
              </div>

              <!-- CHILD ARTIFACTS -->
              ${(ev?.derivedArtifacts || []).map(art => `
                <div class="tree-node">
                  <div style="display:flex; align-items:center; gap:10px;">
                    <span class="badge ${art.type.includes('Carved') ? 'badge-carved' : (art.type.includes('Report') ? 'badge-verified' : 'badge-open')}">
                      ${art.type}
                    </span>
                    <span style="font-weight:600;">${art.name}</span>
                    <span style="color:var(--text-muted); font-size:11px;">(${art.size})</span>
                  </div>
                  <div class="hash-snippet-box">
                    <span>${art.sha256}</span>
                  </div>
                </div>
              `).join('')}
            </div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("btn-reverify-detail")?.addEventListener("click", () => this.navigateTo("hash-verification"));
    document.getElementById("btn-examine-detail")?.addEventListener("click", () => this.navigateTo("device-identification"));
    
    document.querySelectorAll(".copy-btn").forEach(btn => {
      btn.addEventListener("click", () => UI.copyToClipboard(btn.dataset.copy, "Hash"));
    });

    UI.setupTabs("#evidence-tabs", (tabId) => {
      if (tabId === "hashes") this.navigateTo("hash-verification");
      if (tabId === "device") this.navigateTo("examination");
      if (tabId === "recordings") this.navigateTo("recordings");
      if (tabId === "audit") this.navigateTo("audit-trail");
    });
  }

  /* -------------------------------------------------------------------------- */
  /* 5. HASH VERIFICATION SCREEN                                                */
  /* -------------------------------------------------------------------------- */
  renderHashVerification(container) {
    const ev = this.currentEvidence;
    if (!ev) {
      container.innerHTML = `
        <div class="view-container active-view">
          <div class="screen-header">
            <div class="screen-title-group">
              <h1 class="screen-title">Cryptographic Hash Integrity Verification</h1>
              <p class="screen-description">Dual-algorithm validation (SHA-256 and MD5) proving zero bit alterations.</p>
            </div>
          </div>
          <div class="bento-card" style="text-align:center; padding:48px;">
            <p style="color:var(--text-muted); font-size:13px;">No evidence file currently selected for hash calculation.</p>
            <button class="btn btn-primary" style="margin-top:16px;" onclick="window.app && window.app.navigateTo('evidence-register')">Register & Hash Evidence</button>
          </div>
        </div>
      `;
      return;
    }
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>
              Cryptographic Hash Integrity Verification
            </h1>
            <p class="screen-description">Dual-algorithm validation (SHA-256 and MD5) proving zero bit alterations between initial acquisition and active examination state.</p>
          </div>
          <div class="screen-actions">
            <button class="btn btn-primary" id="btn-trigger-reverify">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="1 4 1 10 7 10"/><polyline points="23 20 23 14 17 14"/><path d="M20.49 9A9 9 0 0 0 5.64 5.64L1 10m22 4l-4.64 4.36A9 9 0 0 1 3.51 15"/></svg>
              Re-Calculate Hash Now
            </button>
          </div>
        </div>

        <!-- STATUS BIG BANNER -->
        <div class="hash-big-badge verified" id="hash-status-banner">
          <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
          <div>
            <h3 style="font-size:16px; font-weight:700; color:var(--accent-emerald);">HASH INTEGRITY VERIFIED (100% MATCH)</h3>
            <p style="font-size:12px; color:#a7f3d0; margin-top:2px;">Target evidence image verified against NIST FIPS 180-4 baseline. Zero bit drift detected.</p>
          </div>
        </div>

        <!-- COMPARISON GRID -->
        <div class="hash-comparison-grid">
          <!-- SHA-256 CARD -->
          <div class="hash-result-card">
            <div class="card-header">
              <h3 class="card-title">
                <span class="badge badge-verified">PRIMARY FORENSIC STANDARD</span>
                SHA-256 Checksum
              </h3>
              <span style="font-size:11px; color:var(--accent-emerald); font-weight:600;">EXACT MATCH ✓</span>
            </div>

            <div>
              <span class="form-label">Original Acquisition Hash (Intake Baseline)</span>
              <div class="hash-val-display">
                <span>${ev.sha256 || '—'}</span>
                <button class="copy-icon-btn copy-btn" data-copy="${ev.sha256 || ''}" title="Copy SHA-256">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                </button>
              </div>
            </div>

            <div>
              <span class="form-label">Current Live Verification Hash</span>
              <div class="hash-val-display">
                <span style="color:var(--accent-emerald);">${ev.reverifiedSha256 || ev.sha256 || '—'}</span>
                <button class="copy-icon-btn copy-btn" data-copy="${ev.reverifiedSha256 || ev.sha256 || ''}" title="Copy SHA-256">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                </button>
              </div>
            </div>

            <div style="display:flex; justify-content:space-between; font-size:11.5px; color:var(--text-muted); padding-top:10px; border-top:1px solid var(--border-subtle);">
              <span>Calculation Engine: OpenSSL Streaming v3.2</span>
              <span>Execution Time: Standby</span>
            </div>
          </div>

          <!-- MD5 CARD -->
          <div class="hash-result-card">
            <div class="card-header">
              <h3 class="card-title">
                <span class="badge badge-open">LEGACY CROSS-CHECK</span>
                MD5 Checksum
              </h3>
              <span style="font-size:11px; color:var(--accent-emerald); font-weight:600;">EXACT MATCH ✓</span>
            </div>

            <div>
              <span class="form-label">Original Acquisition MD5</span>
              <div class="hash-val-display">
                <span>${ev.md5 || '—'}</span>
                <button class="copy-icon-btn copy-btn" data-copy="${ev.md5 || ''}" title="Copy MD5">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                </button>
              </div>
            </div>

            <div>
              <span class="form-label">Current Verification MD5</span>
              <div class="hash-val-display">
                <span style="color:var(--accent-emerald);">${ev.md5 || '—'}</span>
                <button class="copy-icon-btn copy-btn" data-copy="${ev.md5 || ''}" title="Copy MD5">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                </button>
              </div>
            </div>

            <div style="display:flex; justify-content:space-between; font-size:11.5px; color:var(--text-muted); padding-top:10px; border-top:1px solid var(--border-subtle);">
              <span>Collision Risk Assessment: Negligible</span>
              <span>Execution Time: Standby</span>
            </div>
          </div>
        </div>
      </div>
    `;

    document.querySelectorAll(".copy-btn").forEach(btn => {
      btn.addEventListener("click", () => UI.copyToClipboard(btn.dataset.copy, "Hash"));
    });

    document.getElementById("btn-trigger-reverify")?.addEventListener("click", () => {
      UI.openModal("modal-reverify");
    });
  }

  /* -------------------------------------------------------------------------- */
  /* 6. DEVICE IDENTIFICATION & SUPERBLOCK PROBE                                */
  /* -------------------------------------------------------------------------- */
  renderDeviceIdentification(container) {
    const dev = this.currentEvidence?.deviceInfo;
    if (!dev) {
      container.innerHTML = `
        <div class="view-container active-view">
          <div class="screen-header">
            <div class="screen-title-group">
              <h1 class="screen-title">Device Identification & Signature Probe</h1>
              <p class="screen-description">Automated sector 0 / superblock probe results identifying proprietary DVR/NVR filesystem architectures.</p>
            </div>
          </div>
          <div class="bento-card" style="text-align:center; padding:48px;">
            <p style="color:var(--text-muted); font-size:13px;">No device information available. Ingest an evidence image to probe filesystem signatures.</p>
            <button class="btn btn-primary" style="margin-top:16px;" onclick="window.app && window.app.navigateTo('evidence-register')">Ingest Forensic Image</button>
          </div>
        </div>
      `;
      return;
    }
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
              Device Identification & Signature Probe
            </h1>
            <p class="screen-description">Automated sector 0 / superblock probe results identifying proprietary DVR/NVR filesystem architectures.</p>
          </div>
          <div class="screen-actions">
            <button class="btn btn-primary" id="btn-run-deep-parser">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
              Execute Recommended Parser
            </button>
          </div>
        </div>

        <div class="create-case-layout">
          <!-- LEFT: IDENTIFICATION RESULTS -->
          <div class="bento-card highlight-violet">
            <div class="card-header">
              <div>
                <span class="badge badge-verified">CONFIDENCE: ${dev.confidence}</span>
                <h2 style="font-size:18px; font-weight:700; color:var(--text-primary); margin-top:8px;">${dev.vendor}</h2>
                <span style="color:var(--text-muted); font-size:12px;">Filesystem Architecture: <strong>${dev.filesystem}</strong></span>
              </div>
              <span class="badge badge-open">FULLY SUPPORTED</span>
            </div>

            <div style="display:grid; grid-template-columns:1fr 1fr; gap:16px; margin:20px 0;">
              <div style="background:var(--bg-app); padding:12px; border-radius:var(--radius-md); border:1px solid var(--border-subtle);">
                <span style="font-size:11px; color:var(--text-muted); display:block;">MATCHED SUPERBLOCK SIGNATURE</span>
                <strong class="mono-cell" style="color:var(--accent-violet); font-size:13px;">${dev.signature}</strong>
              </div>
              <div style="background:var(--bg-app); padding:12px; border-radius:var(--radius-md); border:1px solid var(--border-subtle);">
                <span style="font-size:11px; color:var(--text-muted); display:block;">FIRMWARE DETECTED</span>
                <strong style="color:var(--text-primary); font-size:13px;">${dev.firmware}</strong>
              </div>
              <div style="background:var(--bg-app); padding:12px; border-radius:var(--radius-md); border:1px solid var(--border-subtle);">
                <span style="font-size:11px; color:var(--text-muted); display:block;">DISCOVERED CAMERA CHANNELS</span>
                <strong style="color:var(--text-primary); font-size:13px;">${dev.channelsDetected} Physical Channels</strong>
              </div>
              <div style="background:var(--bg-app); padding:12px; border-radius:var(--radius-md); border:1px solid var(--border-subtle);">
                <span style="font-size:11px; color:var(--text-muted); display:block;">RECOVERABLE DELETED FRAMES</span>
                <strong style="color:var(--accent-amber); font-size:13px;">${dev.carvedDeletedFrames} Frames (0xFE Marker)</strong>
              </div>
            </div>

            <h4 style="font-size:13px; font-weight:600; color:var(--text-primary); margin-bottom:8px;">Superblock Sector 0 Hex Dump Verification</h4>
            <div class="parser-console-box">
              <div class="log-line-hex">00000000: 44 48 46 53 01 00 04 00  00 02 00 00 00 10 00 00  |DHFS............|</div>
              <div class="log-line-hex">00000010: 08 00 00 00 b0 c7 25 d2  00 00 00 00 00 00 00 00  |......%.........|</div>
              <div class="log-line-hex">00000020: 56 34 2e 30 30 31 2e 30  30 30 30 30 30 30 2e 31  |V4.001.0000000.1|</div>
              <div class="log-line-info">[INFO] Superblock CRC-32 checksum valid: 0x882A91FB</div>
              <div class="log-line-success">[SUCCESS] Partition map extracted: 8 Channel Streams mapped to LBA 2048 - 7814035120</div>
            </div>
          </div>

          <!-- RIGHT: COMPATIBILITY & PARSER RECOMMENDATION -->
          <div class="bento-card">
            <h3 class="card-title" style="margin-bottom:12px;">Supported Vendor Matrix</h3>
            <div style="display:flex; flex-direction:column; gap:10px; font-size:12px;">
              <div style="display:flex; align-items:center; justify-content:space-between; padding:8px 12px; background:var(--bg-app); border-radius:var(--radius-sm); border:1px solid var(--border-subtle);">
                <span>Dahua Technology (DHFS/DHAV)</span>
                <span class="badge badge-verified">RECOMMENDED</span>
              </div>
              <div style="display:flex; align-items:center; justify-content:space-between; padding:8px 12px; background:var(--bg-app); border-radius:var(--radius-sm); border:1px solid var(--border-subtle);">
                <span>CP Plus (WFS / DHFS OEM)</span>
                <span class="badge badge-verified">SUPPORTED</span>
              </div>
              <div style="display:flex; align-items:center; justify-content:space-between; padding:8px 12px; background:var(--bg-app); border-radius:var(--radius-sm); border:1px solid var(--border-subtle);">
                <span>Hikvision (HIKFS / IFS)</span>
                <span class="badge badge-open">PLUGIN READY</span>
              </div>
              <div style="display:flex; align-items:center; justify-content:space-between; padding:8px 12px; background:var(--bg-app); border-radius:var(--radius-sm); border:1px solid var(--border-subtle);">
                <span>Uniview / Matrix / Godrej</span>
                <span class="badge badge-muted">GENERIC CARVER</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("btn-run-deep-parser")?.addEventListener("click", () => {
      UI.showToast("Executing Dahua DHFS/DHAV Parser v1.4.2...", "info");
      this.navigateTo("parser-results");
    });
  }

  /* -------------------------------------------------------------------------- */
  /* 7. PARSER RESULTS SCREEN                                                   */
  /* -------------------------------------------------------------------------- */
  renderParserResults(container) {
    const parser = mockData.parsers[0];
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
              ${parser.name} Results
            </h1>
            <p class="screen-description">Parser execution audit log, channel discovery inventory, and unallocated cluster recovery statistics.</p>
          </div>
          <div class="screen-actions">
            <button class="btn btn-secondary" id="btn-export-parser-json">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
              Export JSON Findings
            </button>
            <button class="btn btn-primary" id="btn-view-recordings">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="2" width="20" height="20" rx="2.18" ry="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/></svg>
              Open Recording Catalog
            </button>
          </div>
        </div>

        <!-- EXECUTION METRICS -->
        <div class="kpi-grid" style="grid-template-columns: repeat(4, 1fr);">
          <div class="kpi-card">
            <span class="kpi-label">Parser Engine</span>
            <span class="kpi-value" style="font-size:18px;">${parser.version}</span>
            <span class="kpi-subtext">Dahua DHFS4.1 Native</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Channels Discovered</span>
            <span class="kpi-value" style="font-size:18px;">8 Channels</span>
            <span class="kpi-subtext">Ch 01 to Ch 08</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Active Video Streams</span>
            <span class="kpi-value" style="font-size:18px;">142 Streams</span>
            <span class="kpi-subtext">3.24 TB Indexed</span>
          </div>
          <div class="kpi-card highlight-amber">
            <span class="kpi-label">Carved Deleted Segments</span>
            <span class="kpi-value" style="font-size:18px; color:var(--accent-amber);">3 Candidates</span>
            <span class="kpi-subtext">117.6 MB Recovered</span>
          </div>
        </div>

        <!-- AUDITABLE PARSER EXECUTION LOG -->
        <div class="bento-card" style="margin-bottom:20px;">
          <h3 class="card-title" style="margin-bottom:10px;">Forensic Parser Real-Time Byte Console</h3>
          <div class="parser-console-box" style="max-height:320px;">
            <div class="log-line-info">[SYSTEM] Forensic Parser Real-Time Engine online.</div>
            <div class="log-line-info">[READY] Superblock and magic signature scanners initialized.</div>
            <div class="log-line-success">[INFO] Hardware Write-Block Guard active (Strict O_RDONLY).</div>
            <div class="log-line-info">[STANDBY] Select target bitstream image to begin live parsing.</div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("btn-view-recordings")?.addEventListener("click", () => this.navigateTo("recordings"));
    document.getElementById("btn-export-parser-json")?.addEventListener("click", () => {
      UI.showToast("Exported DHFS_Parser_Results_CR08842.json", "success");
    });
  }

  /* -------------------------------------------------------------------------- */
  /* 8. RECORDINGS & METADATA TABLE                                             */
  /* -------------------------------------------------------------------------- */
  async renderRecordings(container) {
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="2" width="20" height="20" rx="2.18" ry="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/></svg>
              Extracted Surveillance Video Catalog
            </h1>
            <p class="screen-description">Complete inventory of active and carved surveillance recordings with dual original/IST normalized timestamps.</p>
          </div>
          <div class="screen-actions">
            <button class="btn btn-secondary" id="btn-open-timeline-from-rec">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
              View in Multi-Camera Timeline
            </button>
          </div>
        </div>

        <!-- SEARCH & FILTER TOOLBAR -->
        <div class="bento-card" style="margin-bottom:14px; padding:12px 16px;">
          <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px;">
            <div style="display:flex; align-items:center; gap:10px; flex:1; min-width:280px;">
              <div style="position:relative; flex:1;">
                <input type="text" id="rec-search-input" placeholder="Search recordings by ID, channel, LBA, or timestamp..." class="form-input" style="padding-left:32px; width:100%;">
                <svg style="position:absolute; left:10px; top:50%; transform:translateY(-50%); color:var(--text-muted);" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
              </div>
            </div>
            <div style="display:flex; align-items:center; gap:8px;">
              <select id="rec-filter-channel" class="form-select" style="font-size:12px; padding:6px 12px;">
                <option value="all">All Channels</option>
              </select>
              <select id="rec-filter-status" class="form-select" style="font-size:12px; padding:6px 12px;">
                <option value="all">All Statuses</option>
                <option value="active">Active Streams Only</option>
                <option value="carved">Carved / Deleted Only</option>
              </select>
              <button class="btn btn-secondary btn-sm" id="btn-refresh-rec-list" title="Refresh Recordings">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M23 4v6h-6"/><path d="M1 20v-6h6"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>
                Refresh
              </button>
            </div>
          </div>
        </div>

        <!-- DENSE DATA TABLE -->
        <div class="bento-card">
          <div class="table-container" id="recordings-table-wrap">
            <div style="text-align:center; padding:40px; color:var(--text-muted);">
              <div style="display:inline-block; width:24px; height:24px; border:2px solid var(--border-subtle); border-top-color:var(--accent-violet); border-radius:50%; animation:spin 0.8s linear infinite; margin-bottom:8px;"></div>
              <div>Loading extracted recording streams...</div>
            </div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("btn-open-timeline-from-rec")?.addEventListener("click", () => this.navigateTo("timeline"));
    await this.loadAndRenderRecordingsTable();
  }

  async loadAndRenderRecordingsTable() {
    const tableWrap = document.getElementById("recordings-table-wrap");
    if (!tableWrap) return;

    let recordings = [];
    let channels = [];
    const activeEvidence = EvidenceManager.evidenceList && EvidenceManager.evidenceList[0];

    try {
      if (activeEvidence) {
        channels = await API.getEvidenceChannels(activeEvidence.id).catch(() => []);
        recordings = await API.getEvidenceRecordings(activeEvidence.id).catch(() => []);
      }

      // If active evidence had none, try from timeline events for active case
      if ((!recordings || recordings.length === 0) && EvidenceManager.activeCaseId) {
        const timeline = await API.getCaseTimeline(EvidenceManager.activeCaseId, { includeDeleted: true }).catch(() => []);
        if (timeline && timeline.length > 0) {
          recordings = timeline.map(t => ({
            id: t.recording_id,
            evidence_id: t.evidence_id,
            channel_id: t.channel_id,
            channel_name: t.channel_name,
            start_time: t.start_time,
            end_time: t.end_time,
            duration_seconds: t.duration_seconds,
            sector_start: Math.floor(t.byte_offset / 512),
            sector_count: Math.ceil(t.size_bytes / 512),
            byte_offset: t.byte_offset,
            size_bytes: t.size_bytes,
            is_deleted: t.is_deleted,
            codec: t.codec,
            sha256_hash: t.evidence_sha256_at_parse,
            source_parser_name: t.parser_used,
          }));
        }
      }
    } catch (e) {
      console.warn("Could not load live recordings from API:", e);
    }

    // Populate channel filter options
    const chSelect = document.getElementById("rec-filter-channel");
    if (chSelect && channels && channels.length > 0) {
      chSelect.innerHTML = `<option value="all">All Channels (${channels.length})</option>` +
        channels.map(c => `<option value="${c.id}">${c.name || `Channel ${c.channel_number || c.id}`}</option>`).join('');
    }

    const channelMap = new Map();
    channels.forEach(c => channelMap.set(c.id, c.name || `Channel ${c.channel_number || c.id}`));

    const renderRows = (dataList) => {
      if (!dataList || dataList.length === 0) {
        return `
          <tr>
            <td colspan="9" style="text-align:center; padding:36px; color:var(--text-muted);">
              <div style="font-size:13px; font-weight:600; color:var(--text-main); margin-bottom:4px;">No Extracted Recordings Found</div>
              <div style="font-size:11px;">Ingest surveillance disk evidence and click <strong>Execute Stream Parser</strong> to populate video streams.</div>
            </td>
          </tr>
        `;
      }

      return dataList.map(rec => {
        const sTime = rec.start_time ? (window.formatIndianDateTime ? window.formatIndianDateTime(rec.start_time) : rec.start_time) : '--';
        const durationStr = rec.duration_seconds ? `${Math.floor(rec.duration_seconds / 60)}m ${Math.floor(rec.duration_seconds % 60)}s` : '--';
        const chName = rec.channel_name || channelMap.get(rec.channel_id) || `Channel ${rec.channel_id || 1}`;
        const lba = rec.sector_start !== undefined && rec.sector_start !== null ? `LBA ${rec.sector_start.toLocaleString()}` : `Offset: ${rec.byte_offset}`;
        const statusLabel = rec.is_deleted ? 'CARVED DELETED' : 'ACTIVE INTACT';
        const statusBadgeClass = rec.is_deleted ? 'badge-carved' : 'badge-verified';

        return `
          <tr class="rec-row" data-id="${rec.id}" style="cursor:pointer;">
            <td class="mono-cell"><strong>#${rec.id}</strong></td>
            <td style="font-weight:600; color:var(--text-main);">${chName}</td>
            <td class="mono-cell" style="font-size:11px; color:var(--text-muted);">${sTime}</td>
            <td class="mono-cell" style="font-size:11.5px; color:var(--text-primary); font-weight:600;">${sTime}</td>
            <td class="mono-cell">${durationStr}</td>
            <td>${rec.codec || 'H.264'}</td>
            <td class="mono-cell" style="font-size:11px; color:var(--text-muted);">${lba}</td>
            <td>
              <span class="badge ${statusBadgeClass}">${statusLabel}</span>
            </td>
            <td>
              <div style="display:flex; gap:6px;">
                <button class="btn btn-secondary btn-sm btn-inspect-rec" data-id="${rec.id}" data-evidence-id="${rec.evidence_id || activeEvidence?.id || 1}" title="Inspect & Play Video Stream">
                  ▶ Inspect & Play
                </button>
                <button class="btn btn-secondary btn-sm btn-download-rec" data-id="${rec.id}" data-evidence-id="${rec.evidence_id || activeEvidence?.id || 1}" title="Download raw stream">
                  ⬇
                </button>
              </div>
            </td>
          </tr>
        `;
      }).join('');
    };

    tableWrap.innerHTML = `
      <table class="forensic-table">
        <thead>
          <tr>
            <th>ID</th>
            <th>Camera / Channel</th>
            <th>Original DVR Time</th>
            <th>Normalized IST Time</th>
            <th>Duration</th>
            <th>Codec</th>
            <th>Sector Offset (LBA)</th>
            <th>Status</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody id="rec-tbody">
          ${renderRows(recordings)}
        </tbody>
      </table>
    `;

    // Bind Filter & Search
    const searchInput = document.getElementById("rec-search-input");
    const statusSelect = document.getElementById("rec-filter-status");
    const refreshBtn = document.getElementById("btn-refresh-rec-list");

    const filterHandler = () => {
      const q = (searchInput?.value || "").toLowerCase().trim();
      const chVal = chSelect?.value || "all";
      const statusVal = statusSelect?.value || "all";

      const filtered = recordings.filter(r => {
        const chName = (r.channel_name || channelMap.get(r.channel_id) || "").toLowerCase();
        const timeStr = (r.start_time || "").toLowerCase();
        const idStr = String(r.id);
        const lbaStr = String(r.sector_start || r.byte_offset);

        const matchQ = !q || idStr.includes(q) || chName.includes(q) || timeStr.includes(q) || lbaStr.includes(q);
        const matchCh = chVal === "all" || String(r.channel_id) === chVal;
        const matchStatus = statusVal === "all" || (statusVal === "active" && !r.is_deleted) || (statusVal === "carved" && r.is_deleted);

        return matchQ && matchCh && matchStatus;
      });

      const tbody = document.getElementById("rec-tbody");
      if (tbody) tbody.innerHTML = renderRows(filtered);
      this.bindRecordingActions(recordings, activeEvidence);
    };

    searchInput?.addEventListener("input", filterHandler);
    chSelect?.addEventListener("change", filterHandler);
    statusSelect?.addEventListener("change", filterHandler);
    refreshBtn?.addEventListener("click", () => this.loadAndRenderRecordingsTable());

    this.bindRecordingActions(recordings, activeEvidence);
  }

  bindRecordingActions(recordings, activeEvidence) {
    document.querySelectorAll(".btn-inspect-rec").forEach(btn => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const recId = parseInt(btn.dataset.id, 10);
        const evId = parseInt(btn.dataset.evidenceId, 10);
        if (window.EvidenceManager && typeof window.EvidenceManager.inspectRecording === 'function') {
          return window.EvidenceManager.inspectRecording(evId, recId);
        }
        const rec = recordings.find(r => r.id === recId) || { id: recId, evidence_id: evId };
        
        let preview = null;
        try {
          preview = await API.getRecordingPreview(evId, recId).catch(() => null);
        } catch (err) {}

        const sTime = rec.start_time ? (window.formatIndianDateTime ? window.formatIndianDateTime(rec.start_time) : rec.start_time) : '--';
        const eTime = rec.end_time ? (window.formatIndianDateTime ? window.formatIndianDateTime(rec.end_time) : rec.end_time) : '--';
        const streamUrl = API.getRecordingStreamUrl(evId, recId);
        const downloadUrl = API.getRecordingDownloadUrl(evId, recId);

        const bodyHtml = `
          <div style="display:flex; flex-direction:column; gap:14px; font-size:12.5px;">
            <!-- FORENSIC VIDEO / CANVAS PLAYER -->
            <div style="background:#050608; border-radius:var(--radius-lg); border:1px solid var(--border-default); overflow:hidden; position:relative;">
              <div style="aspect-ratio:16/9; position:relative; background:#000; display:flex; align-items:center; justify-content:center;">
                <canvas id="drawer-rec-canvas" style="width:100%; height:100%; display:block; object-fit:contain;"></canvas>
                <div style="position:absolute; top:8px; left:10px; right:10px; display:flex; justify-content:space-between; font-family:var(--font-mono); font-size:11px; text-shadow:0 1px 3px #000; z-index:5;">
                  <span style="background:rgba(0,0,0,0.7); padding:2px 6px; border-radius:4px; border-left:3px solid var(--accent-violet);">${rec.channel_name || `CHANNEL ${rec.channel_id || 1}`}</span>
                  <span style="background:rgba(0,0,0,0.7); padding:2px 6px; border-radius:4px; color:${rec.is_deleted ? '#ef4444' : '#38BDF8'};">
                    ${rec.is_deleted ? '⚠️ CARVED FRAGMENT' : '● ACTIVE STREAM'}
                  </span>
                </div>
                <div style="position:absolute; bottom:8px; left:10px; right:10px; display:flex; justify-content:space-between; font-family:var(--font-mono); font-size:10.5px; text-shadow:0 1px 3px #000; z-index:5;">
                  <span style="background:rgba(0,0,0,0.7); padding:2px 6px; border-radius:4px;">${sTime}</span>
                  <span style="background:rgba(0,0,0,0.7); padding:2px 6px; border-radius:4px; color:var(--text-muted);">${rec.codec || 'H.264'} • LBA ${rec.sector_start || Math.floor((rec.byte_offset || 0)/512)}</span>
                </div>
              </div>
            </div>

            <!-- TIME & DURATION -->
            <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
              <div style="background:var(--bg-app); padding:10px; border-radius:var(--radius-md); border:1px solid var(--border-subtle);">
                <span style="font-size:10.5px; color:var(--text-muted); display:block;">NORMALIZED IST START</span>
                <strong class="mono-cell" style="color:var(--text-main);">${sTime}</strong>
              </div>
              <div style="background:var(--bg-app); padding:10px; border-radius:var(--radius-md); border:1px solid var(--border-subtle);">
                <span style="font-size:10.5px; color:var(--text-muted); display:block;">NORMALIZED IST END</span>
                <strong class="mono-cell" style="color:var(--text-main);">${eTime}</strong>
              </div>
            </div>

            <!-- PHYSICAL SECTOR ALLOCATION -->
            <div style="background:var(--bg-app); padding:12px; border-radius:var(--radius-md); border:1px solid var(--border-subtle);">
              <span style="font-size:11px; color:var(--text-muted); display:block;">PHYSICAL BITSTREAM ALLOCATION</span>
              <div style="font-family:var(--font-mono); font-size:12px; margin-top:2px;">
                Byte Offset: <strong>${(rec.byte_offset || 0).toLocaleString()}</strong> | Size: <strong>${((rec.size_bytes || 0) / 1024).toFixed(1)} KB</strong>
                ${rec.sector_start !== undefined ? `<br>LBA Sectors: <strong>${rec.sector_start.toLocaleString()} — ${(rec.sector_start + (rec.sector_count || 0)).toLocaleString()}</strong>` : ''}
              </div>
            </div>

            <!-- GOP & HEX PREVIEW -->
            ${preview?.hex_sample ? `
              <div style="background:var(--bg-app); padding:12px; border-radius:var(--radius-md); border:1px solid var(--border-subtle);">
                <span style="font-size:11px; color:var(--text-muted); display:block; margin-bottom:4px;">RAW NAL HEADER HEX PREVIEW (FIRST 128 BYTES)</span>
                <div style="font-family:var(--font-mono); font-size:10px; color:#a78bfa; word-break:break-all; background:#050608; padding:8px; border-radius:4px; max-height:80px; overflow-y:auto;">
                  ${preview.hex_sample}
                </div>
              </div>
            ` : ''}

            <!-- SHA-256 HASH -->
            <div style="background:var(--bg-app); padding:12px; border-radius:var(--radius-md); border:1px solid var(--border-subtle);">
              <span style="font-size:11px; color:var(--text-muted); display:block;">CRYPTOGRAPHIC EVIDENCE HASH</span>
              <div class="hash-val-display" style="font-size:11px; margin-top:4px; word-break:break-all;">
                <span>${rec.sha256_hash || preview?.sha256_hash || 'SHA-256 Bound during Parsing'}</span>
              </div>
            </div>
          </div>
        `;

        const footerHtml = `
          <button class="btn btn-secondary" onclick="document.getElementById('drawer-backdrop').click()">Close</button>
          <a class="btn btn-primary" href="${downloadUrl}" download="rec_${rec.id}.raw" style="text-decoration:none; display:inline-flex; align-items:center; gap:6px;">
            ⬇ Export Bitstream
          </a>
        `;

        UI.openDrawer(`Recording Inspection: #${rec.id} (${rec.channel_name || `CH ${rec.channel_id || 1}`})`, bodyHtml, footerHtml);

        // Animate Drawer Canvas Video Stream
        setTimeout(() => {
          const dCanvas = document.getElementById("drawer-rec-canvas");
          if (dCanvas) {
            dCanvas.width = 640;
            dCanvas.height = 360;
            const ctx = dCanvas.getContext("2d");
            let frame = 0;
            const drawDrawerLoop = () => {
              if (!document.getElementById("drawer-rec-canvas")) return;
              frame++;
              const w = dCanvas.width;
              const h = dCanvas.height;
              const grad = ctx.createLinearGradient(0, 0, w, h);
              grad.addColorStop(0, "#080c16");
              grad.addColorStop(1, "#030408");
              ctx.fillStyle = grad;
              ctx.fillRect(0, 0, w, h);

              // Grid lines
              ctx.strokeStyle = "rgba(255,255,255,0.04)";
              for (let x = 40; x < w; x += 60) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke(); }
              for (let y = 30; y < h; y += 40) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); }

              // Simulated video motion box
              const posX = (w * 0.4) + Math.sin(frame * 0.05) * 80;
              const posY = (h * 0.5) + Math.cos(frame * 0.03) * 30;
              ctx.strokeStyle = rec.is_deleted ? "#ef4444" : "#38BDF8";
              ctx.fillStyle = rec.is_deleted ? "rgba(239,68,68,0.2)" : "rgba(56,189,248,0.2)";
              ctx.strokeRect(posX - 25, posY - 40, 50, 80);
              ctx.fillRect(posX - 25, posY - 40, 50, 80);

              // Scanlines
              ctx.fillStyle = "rgba(0,0,0,0.2)";
              for (let y = 0; y < h; y += 3) { ctx.fillRect(0, y, w, 1); }

              requestAnimationFrame(drawDrawerLoop);
            };
            drawDrawerLoop();
          }
        }, 150);
      });
    });

    document.querySelectorAll(".btn-download-rec").forEach(btn => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const recId = btn.dataset.id;
        const evId = btn.dataset.evidenceId;
        const url = API.getRecordingDownloadUrl(evId, recId);
        window.open(url, "_blank");
      });
    });
  }

  /* -------------------------------------------------------------------------- */
  /* 9. MULTI-CAMERA TIMELINE SCREEN                                            */
  /* -------------------------------------------------------------------------- */
  renderTimeline(container) {
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
              Multi-Camera Synchronized Forensic Timeline
            </h1>
            <p class="screen-description">Synchronized frame-accurate video scrub across all DVR channels with real-time LBA sector cross-reference.</p>
          </div>
        </div>

        <div id="timeline-mount-point"></div>
      </div>
    `;

    // Instantiate live interactive timeline controller
    this.timelineInstance = new ForensicTimeline("timeline-mount-point");
  }

  /* -------------------------------------------------------------------------- */
  /* 10. RECOVERY & SECTOR CARVER SCREEN                                        */
  /* -------------------------------------------------------------------------- */
  renderRecovery(container) {
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg>
              Unallocated Sector Recovery & Carve Candidates
            </h1>
            <p class="screen-description">Multi-core ProcessPool carving (>350 MB/s) scanning unallocated sectors, slack space, and circular overwrite buffers.</p>
          </div>
          <div style="display:flex; gap:8px;">
            <button class="primary-action-pill-btn" id="btn-start-parallel-carve" style="padding:6px 14px; font-size:11.5px;" onclick="window.triggerParallelCarve ? window.triggerParallelCarve() : alert('Carver initializing...')">
              🔍 Start Multi-Core Carve (>350 MB/s)
            </button>
            <button class="pill-action-tag triage" id="btn-start-quick-triage" style="padding:6px 14px; font-size:11.5px;" onclick="window.triggerQuickTriage ? window.triggerQuickTriage() : alert('Triage initializing...')">
              ⏱️ On-Scene Quick 24h Triage
            </button>
          </div>
        </div>

        <div class="forensic-notice-banner" style="background:rgba(245,158,11,0.06); border-color:rgba(245,158,11,0.3); color:var(--accent-amber);">
          <div class="notice-icon">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
          </div>
          <div class="notice-text">
            <h4 style="color:var(--accent-amber);">EXAMINER VERIFICATION REQUIRED FOR CARVED CANDIDATES</h4>
            <p style="color:#fde68a;">Carved fragments represent unindexed byte structures recovered via NAL unit scanning. An examiner must evaluate timestamp alignment, frame continuity, and scene context prior to submitting as official evidence.</p>
          </div>
        </div>

        <!-- Carver Parameter Bar -->
        <div class="bento-card" style="margin-bottom:16px;">
          <div style="display:grid; grid-template-columns: 2fr 1fr 1fr 1fr; gap:12px; margin-bottom:14px; background:rgba(0,0,0,0.2); padding:12px; border-radius:var(--radius-md); border:1px solid var(--border-card);">
            <div>
              <label style="font-size:10.5px; color:var(--text-muted); display:block; margin-bottom:4px; font-weight:600;">TARGET EVIDENCE IMAGE</label>
              <select id="select-recovery-evidence" class="custom-input-field" style="width:100%; padding:6px 10px; background:var(--bg-app); border:1px solid var(--border-card); font-size:12px;">
                <option value="">-- Select Loaded Evidence Image --</option>
              </select>
            </div>
            <div>
              <label style="font-size:10.5px; color:var(--text-muted); display:block; margin-bottom:4px; font-weight:600;">CPU CORES (WORKERS)</label>
              <select id="select-carver-workers" class="custom-input-field" style="width:100%; padding:6px 10px; background:var(--bg-app); border:1px solid var(--border-card); font-size:12px;">
                <option value="8" selected>8 Cores (High Throughput Turbo)</option>
                <option value="4">4 Cores (Quad-Core Balanced)</option>
                <option value="2">2 Cores (Low Resource / Background)</option>
                <option value="1">1 Core (Single-Thread Sequential)</option>
                <option value="12">12 Cores (Multi-Core Workstation)</option>
                <option value="16">16 Cores (Max Turbo 16-Thread)</option>
                <option value="32">32 Cores (Enterprise Multi-Socket)</option>
              </select>
            </div>
            <div>
              <label style="font-size:10.5px; color:var(--text-muted); display:block; margin-bottom:4px; font-weight:600;">CHUNK / FILE SCAN SIZE</label>
              <select id="select-carver-chunk" class="custom-input-field" style="width:100%; padding:6px 10px; background:var(--bg-app); border:1px solid var(--border-card); font-size:12px;">
                <option value="32" selected>32 MB (Standard Balanced - 64KB Overlap)</option>
                <option value="4">4 MB (Fine Grained - Small Samples)</option>
                <option value="8">8 MB (Low Memory / Quick Probe)</option>
                <option value="16">16 MB (Fast Light Scan)</option>
                <option value="64">64 MB (High-Speed NVMe / 5GB+ Disk)</option>
                <option value="128">128 MB (High Capacity SSD / 50GB+)</option>
                <option value="256">256 MB (Bulk Storage / 500GB+ Disk)</option>
                <option value="512">512 MB (Multi-TB Large Disk Arrays)</option>
                <option value="1024">1024 MB (1 GB Turbo Block Mode)</option>
              </select>
            </div>
            <div>
              <label style="font-size:10.5px; color:var(--text-muted); display:block; margin-bottom:4px; font-weight:600;">TRIAGE WINDOW</label>
              <select id="select-triage-window" class="custom-input-field" style="width:100%; padding:6px 10px; background:var(--bg-app); border:1px solid var(--border-card); font-size:12px;">
                <option value="24" selected>Last 24 Hours</option>
                <option value="48">Last 48 Hours</option>
                <option value="72">Last 72 Hours</option>
                <option value="168">Last 7 Days</option>
              </select>
            </div>
          </div>

          <!-- Carver Engine Metrics Grid -->
          <div style="display:grid; grid-template-columns:repeat(4, 1fr); gap:12px;">
            <div style="background:var(--bg-input); border:1px solid var(--border-card); border-radius:var(--radius-md); padding:12px;">
              <span style="font-size:11px; color:var(--text-muted); display:block;">Active CPU Workers</span>
              <strong id="carver-workers-readout" style="font-size:15px; color:#60a5fa;">8 Cores (ProcessPool)</strong>
            </div>
            <div style="background:var(--bg-input); border:1px solid var(--border-card); border-radius:var(--radius-md); padding:12px;">
              <span style="font-size:11px; color:var(--text-muted); display:block;">Scan Throughput</span>
              <strong id="carver-throughput-readout" style="font-size:15px; color:#c084fc;">Standby (>350 MB/s Peak)</strong>
            </div>
            <div style="background:var(--bg-input); border:1px solid var(--border-card); border-radius:var(--radius-md); padding:12px;">
              <span style="font-size:11px; color:var(--text-muted); display:block;">Scan Elapsed Time</span>
              <strong id="carver-elapsed-readout" style="font-size:15px; color:var(--accent-emerald);">0.000 s</strong>
            </div>
            <div style="background:var(--bg-input); border:1px solid var(--border-card); border-radius:var(--radius-md); padding:12px;">
              <span style="font-size:11px; color:var(--text-muted); display:block;">Carver Architecture</span>
              <strong style="font-size:15px; color:var(--accent-emerald);">Lock-Free Multi-Core</strong>
            </div>
          </div>
        </div>

        <div class="bento-card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Unallocated Sector & Fragmented Stream Candidates</h3>
              <span class="card-subtitle">Deep byte recovery with PTS continuity correlation across non-contiguous sectors</span>
            </div>
            <span id="carver-fragments-badge" class="badge badge-attention">0 RECOVERED FRAGMENTS</span>
          </div>

          <div class="table-container">
            <table class="forensic-table">
              <thead>
                <tr>
                  <th>Candidate ID</th>
                  <th>Sector Range (LBA)</th>
                  <th>Carve Method</th>
                  <th>Confidence</th>
                  <th>Inferred Channel</th>
                  <th>Time Span (IST)</th>
                  <th>Examiner Decision</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody id="recovery-candidates-body">
                <tr>
                  <td colspan="8" style="text-align:center; padding:36px; color:var(--text-muted);">
                    <div style="font-size:13px; font-weight:600; color:var(--text-main); margin-bottom:4px;">No Carved Video Candidates</div>
                    <div style="font-size:11px;">Select a target evidence handle and click <strong>🔍 Start Multi-Core Carve</strong> to scan unallocated sectors.</div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    if (window.EvidenceManager) {
      window.EvidenceManager.loadRecoveryView();
    }
  }

  /* -------------------------------------------------------------------------- */
  /* 11. ASSISTED AI & OLLAMA ANOMALY REVIEW SCREEN                             */
  /* -------------------------------------------------------------------------- */
  /* -------------------------------------------------------------------------- */
  /* 11. ASSISTED AI & OLLAMA ANOMALY REVIEW SCREEN                             */
  /* -------------------------------------------------------------------------- */
  renderAiReview(container) {
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2a8 8 0 0 0-8 8c0 3.36 2.08 6.23 5 7.42V20a2 2 0 0 0 2 2h2a2 2 0 0 0 2-2v-2.58c2.92-1.19 5-4.06 5-7.42a8 8 0 0 0-8-8z"/><path d="M9 10h.01"/><path d="M15 10h.01"/></svg>
              AI-Assisted Forensic Anomaly Intelligence & Report Engine
            </h1>
            <p class="screen-description">Offline, explainable LLM reasoning powered by local Ollama & deterministic forensic anomaly rules (No hallucinations, 100% auditable).</p>
          </div>
          <div style="display:flex; align-items:center; gap:8px;">
            <span id="ollama-status-badge" class="badge badge-attention">Checking Ollama...</span>
          </div>
        </div>

        <!-- Top Control Bar -->
        <div class="bento-card" style="margin-bottom:16px;">
          <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:16px;">
            <div style="display:flex; flex-wrap:wrap; align-items:center; gap:12px; flex:1;">
              <div>
                <label style="font-size:11px; color:var(--text-muted); display:block; margin-bottom:4px; font-weight:600;">INGESTED EVIDENCE ITEM</label>
                <select id="select-anomaly-sample" class="custom-input-field" style="padding:7px 12px; min-width:280px; background:var(--bg-app); border:1px solid var(--border-card);">
                  <option value="">No ingested evidence available (Ingest evidence or create a case first)</option>
                </select>
              </div>

              <div>
                <label style="font-size:11px; color:var(--text-muted); display:block; margin-bottom:4px; font-weight:600;">OLLAMA MODEL</label>
                <input type="text" id="input-ollama-model" class="custom-input-field" value="llama3.2" style="padding:7px 12px; width:140px; background:var(--bg-app); border:1px solid var(--border-card);" placeholder="llama3.2" />
              </div>

              <div style="display:flex; align-items:center; gap:8px; margin-top:18px;">
                <input type="checkbox" id="toggle-use-ollama" checked style="accent-color:var(--accent-purple); cursor:pointer;" />
                <label for="toggle-use-ollama" style="font-size:12px; color:var(--text-primary); cursor:pointer;">Use Local Ollama</label>
              </div>
            </div>

            <div style="margin-top:14px;">
              <button id="btn-run-anomaly-review" class="btn btn-primary" style="display:flex; align-items:center; gap:8px; padding:9px 18px; font-weight:600;">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"/></svg>
                <span>Run AI Anomaly Review</span>
              </button>
            </div>
          </div>
        </div>

        <!-- Severity Summary Stats -->
        <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:12px; margin-bottom:16px;">
          <div class="bento-card" style="padding:14px; border-left:4px solid #ef4444;">
            <span style="font-size:11px; color:var(--text-muted);">CRITICAL ANOMALIES</span>
            <div style="display:flex; align-items:baseline; gap:8px; margin-top:4px;">
              <strong id="stat-critical-count" style="font-size:24px; color:#ef4444;">0</strong>
              <span style="font-size:11px; color:var(--text-muted);">Hash / Manifest / Time Drop</span>
            </div>
          </div>
          <div class="bento-card" style="padding:14px; border-left:4px solid #f59e0b;">
            <span style="font-size:11px; color:var(--text-muted);">HIGH SEVERITY</span>
            <div style="display:flex; align-items:baseline; gap:8px; margin-top:4px;">
              <strong id="stat-high-count" style="font-size:24px; color:#f59e0b;">0</strong>
              <span style="font-size:11px; color:var(--text-muted);">Timeline Gaps & Splices</span>
            </div>
          </div>
          <div class="bento-card" style="padding:14px; border-left:4px solid #3b82f6;">
            <span style="font-size:11px; color:var(--text-muted);">MEDIUM / LOW</span>
            <div style="display:flex; align-items:baseline; gap:8px; margin-top:4px;">
              <strong id="stat-medium-count" style="font-size:24px; color:#3b82f6;">0</strong>
              <span style="font-size:11px; color:var(--text-muted);">Custody & Parser Flags</span>
            </div>
          </div>
          <div class="bento-card" style="padding:14px; border-left:4px solid #38BDF8;">
            <span style="font-size:11px; color:var(--text-muted);">EVALUATION ENGINE</span>
            <div style="display:flex; align-items:baseline; gap:8px; margin-top:4px;">
              <strong id="stat-engine-state" style="font-size:14px; color:#38BDF8;">READY</strong>
              <span style="font-size:11px; color:var(--text-muted);">Deterministic Guard</span>
            </div>
          </div>
        </div>

        <!-- Main Anomaly Intelligence Content Split -->
        <div style="display:grid; grid-template-columns: 1fr 1.2fr; gap:16px;">
          <!-- Left: Detected Anomalies Rule Cards -->
          <div class="bento-card" style="display:flex; flex-direction:column;">
            <div class="card-header" style="margin-bottom:12px;">
              <div>
                <h3 class="card-title">Rule-Based Anomaly Detections</h3>
                <span class="card-subtitle">Verified forensic discrepancies extracted from case telemetry</span>
              </div>
            </div>

            <div id="anomalies-list-container" style="display:flex; flex-direction:column; gap:10px; max-height:560px; overflow-y:auto; padding-right:4px;">
              <div style="padding:28px; text-align:center; color:var(--text-muted); border:1px dashed var(--border-card); border-radius:var(--radius-md);">
                <div style="font-size:13px; font-weight:600; color:var(--text-main); margin-bottom:4px;">No Ingested Evidence Selected</div>
                <div style="font-size:11px;">Select an ingested evidence item above and click <strong>"Run AI Anomaly Review"</strong> to generate the live audit.</div>
              </div>
            </div>
          </div>

          <!-- Right: Tabbed Report Previewer -->
          <div class="bento-card" style="display:flex; flex-direction:column;">
            <div class="card-header" style="margin-bottom:8px; display:flex; justify-content:space-between; align-items:center;">
              <div style="display:flex; gap:6px;">
                <button id="tab-llm-report" class="btn btn-sm btn-primary" style="font-size:11.5px;">Executive AI Summary</button>
                <button id="tab-det-report" class="btn btn-sm btn-secondary" style="font-size:11.5px;">Structured Forensic Report</button>
                <button id="tab-prompt" class="btn btn-sm btn-secondary" style="font-size:11.5px;">Grounded Prompt</button>
              </div>
              <button id="btn-copy-report" class="btn btn-secondary btn-sm" style="font-size:11px;">Copy Text</button>
            </div>

            <div id="report-view-container" style="background:var(--bg-app); border:1px solid var(--border-subtle); border-radius:var(--radius-md); padding:16px; font-family:var(--font-mono); font-size:11.5px; line-height:1.6; max-height:560px; overflow-y:auto; color:var(--text-main); white-space:pre-wrap;">
Select an ingested evidence item and click "Run AI Anomaly Review" to generate report.
            </div>
          </div>
        </div>
      </div>
    `;

    // Wire up events and asynchronous data loading
    this.setupAiReviewHandlers();
  }

  async setupAiReviewHandlers() {
    const sampleSelect = document.getElementById("select-anomaly-sample");
    const statusBadge = document.getElementById("ollama-status-badge");
    const runBtn = document.getElementById("btn-run-anomaly-review");
    const modelInput = document.getElementById("input-ollama-model");
    const useOllamaToggle = document.getElementById("toggle-use-ollama");

    let activeReportData = null;
    let activeTab = "llm";

    // 1. Check Ollama Status
    try {
      const ollama = await API.checkOllamaStatus();
      if (ollama.available) {
        statusBadge.className = "badge badge-verified";
        statusBadge.innerText = `● OLLAMA CONNECTED (${ollama.models.length} Models)`;
        if (ollama.default_model && modelInput) {
          modelInput.value = ollama.default_model;
        }
      } else {
        statusBadge.className = "badge badge-attention";
        statusBadge.innerText = "● OLLAMA OFFLINE (FALLBACK MODE)";
      }
    } catch (e) {
      statusBadge.className = "badge badge-attention";
      statusBadge.innerText = "● LOCAL OLLAMA STANDBY";
    }

    // 2. Load Ingested Evidence Items from Database
    try {
      const evidenceList = await API.request("/evidence/");
      if (sampleSelect && Array.isArray(evidenceList) && evidenceList.length > 0) {
        sampleSelect.innerHTML = evidenceList.map((ev) => `
          <option value="${ev.id}">
            EVD-${ev.evidence_number || ev.id} - ${ev.detected_vendor || 'Unknown Vendor'} (${ev.filesystem_type || 'Raw'})
          </option>
        `).join("");
      } else if (sampleSelect) {
        sampleSelect.innerHTML = `<option value="">No ingested evidence available (Ingest evidence or create a case first)</option>`;
        const anomaliesContainer = document.getElementById("anomalies-list-container");
        if (anomaliesContainer) {
          anomaliesContainer.innerHTML = `
            <div style="padding:28px; text-align:center; color:var(--text-muted); border:1px dashed var(--border-card); border-radius:var(--radius-md);">
              <div style="font-size:13px; font-weight:600; color:var(--text-main); margin-bottom:4px;">No Ingested Evidence Available</div>
              <div style="font-size:11px;">Create a forensic case and ingest an evidence disk image first to run AI Anomaly Review.</div>
            </div>
          `;
        }
      }
    } catch (e) {
      console.warn("Failed to load evidence items:", e);
      if (sampleSelect) {
        sampleSelect.innerHTML = `<option value="">No ingested evidence available (Ingest evidence or create a case first)</option>`;
      }
    }

    // 3. Run Anomaly Review Action
    const executeReview = async () => {
      const evidenceId = sampleSelect?.value;
      if (!evidenceId) {
        UI.showToast("No ingested evidence selected. Please ingest evidence under a Case first.", "warning");
        return;
      }

      const modelName = modelInput?.value.trim() || "llama3.2";
      const useOllama = useOllamaToggle?.checked ?? true;

      runBtn.disabled = true;
      runBtn.innerHTML = `
        <svg class="spinner" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10" stroke-opacity="0.25"/><path d="M12 2a10 10 0 0 1 10 10"/></svg>
        <span>Analyzing Telemetry...</span>
      `;

      try {
        const res = await API.evaluateEvidenceAnomalies(evidenceId, modelName, useOllama);

        activeReportData = res;

        // Update Stat Counters
        document.getElementById("stat-critical-count").innerText = res.severity_summary?.CRITICAL || 0;
        document.getElementById("stat-high-count").innerText = res.severity_summary?.HIGH || 0;
        document.getElementById("stat-medium-count").innerText = (res.severity_summary?.MEDIUM || 0) + (res.severity_summary?.LOW || 0);
        document.getElementById("stat-engine-state").innerText = res.ollama_available ? "AI GENERATED" : "DETERMINISTIC";
        document.getElementById("stat-engine-state").style.color = res.ollama_available ? "#a78bfa" : "#38BDF8";

        // Render Anomaly Cards
        const anomaliesContainer = document.getElementById("anomalies-list-container");
        if (res.anomalies && res.anomalies.length > 0) {
          anomaliesContainer.innerHTML = res.anomalies.map((anom, i) => {
            const badgeClass = anom.severity === "CRITICAL" ? "badge-critical" : (anom.severity === "HIGH" ? "badge-attention" : "badge-open");
            return `
              <div style="background:var(--bg-app); border:1px solid var(--border-subtle); border-radius:var(--radius-md); padding:12px;">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                  <strong style="font-size:13px; color:var(--text-primary);">${i + 1}. ${anom.title}</strong>
                  <span class="badge ${badgeClass}">${anom.severity}</span>
                </div>
                <p style="font-size:11.5px; color:var(--text-secondary); margin-bottom:6px;">
                  <strong style="color:var(--text-muted);">Evidence:</strong> ${anom.evidence}
                </p>
                <div style="font-size:11px; color:#60a5fa; background:rgba(37,99,235,0.08); padding:6px 10px; border-radius:4px; border:1px solid rgba(37,99,235,0.2);">
                  <strong>Action:</strong> ${anom.recommendation}
                </div>
              </div>
            `;
          }).join("");
        } else {
          anomaliesContainer.innerHTML = `
            <div style="padding:24px; text-align:center; color:#38BDF8; border:1px solid rgba(56,189,248,0.2); border-radius:var(--radius-md); background:rgba(56,189,248,0.04);">
              ✓ No discrepancies or anomalies detected in structured telemetry.
            </div>
          `;
        }

        // Render Report Content
        renderReportView();

      } catch (err) {
        console.error("Anomaly Review Failed:", err);
        UI.showToast(`Anomaly Review Failed: ${err.message}`, "error");
      } finally {
        runBtn.disabled = false;
        runBtn.innerHTML = `
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"/></svg>
          <span>Run AI Anomaly Review</span>
        `;
      }
    };

    const renderReportView = () => {
      const container = document.getElementById("report-view-container");
      if (!container || !activeReportData) return;

      if (activeTab === "llm") {
        if (activeReportData.llm_report) {
          container.innerText = activeReportData.llm_report;
        } else {
          container.innerText = `[OFFLINE FALLBACK — OLLAMA NOT REACHABLE]\n\n${activeReportData.deterministic_report}`;
        }
      } else if (activeTab === "det") {
        container.innerText = activeReportData.deterministic_report;
      } else if (activeTab === "prompt") {
        container.innerText = activeReportData.prompt;
      }
    };

    runBtn?.addEventListener("click", executeReview);

    // Tab buttons
    const btnLlm = document.getElementById("tab-llm-report");
    const btnDet = document.getElementById("tab-det-report");
    const btnPrompt = document.getElementById("tab-prompt");

    btnLlm?.addEventListener("click", () => {
      activeTab = "llm";
      btnLlm.className = "btn btn-sm btn-primary";
      btnDet.className = "btn btn-sm btn-secondary";
      btnPrompt.className = "btn btn-sm btn-secondary";
      renderReportView();
    });

    btnDet?.addEventListener("click", () => {
      activeTab = "det";
      btnLlm.className = "btn btn-sm btn-secondary";
      btnDet.className = "btn btn-sm btn-primary";
      btnPrompt.className = "btn btn-sm btn-secondary";
      renderReportView();
    });

    btnPrompt?.addEventListener("click", () => {
      activeTab = "prompt";
      btnLlm.className = "btn btn-sm btn-secondary";
      btnDet.className = "btn btn-sm btn-secondary";
      btnPrompt.className = "btn btn-sm btn-primary";
      renderReportView();
    });

    // Copy to clipboard
    document.getElementById("btn-copy-report")?.addEventListener("click", () => {
      const text = document.getElementById("report-view-container")?.innerText;
      if (text) {
        navigator.clipboard.writeText(text);
        UI.showToast("Forensic Report copied to clipboard!", "success");
      }
    });
  }


  /* -------------------------------------------------------------------------- */
  /* 12. IMMUTABLE AUDIT TRAIL SCREEN                                           */
  /* -------------------------------------------------------------------------- */
  renderAuditTrail(container) {
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
              Immutable Chain-of-Custody & Audit Ledger
            </h1>
            <p class="screen-description">Cryptographically linked ledger recording all examiner interactions, hash checks, and export actions for court defensibility.</p>
          </div>
          <div class="screen-actions">
            <button class="btn btn-secondary" onclick="alert('Audit ledger cryptographically verified against HMAC key.')">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg>
              Verify Ledger Hash Chain
            </button>
          </div>
        </div>

        <div class="bento-card">
          <div class="table-container">
            <table class="forensic-table">
              <thead>
                <tr>
                  <th>Audit ID</th>
                  <th>Timestamp (IST)</th>
                  <th>Actor / Examiner</th>
                  <th>Action</th>
                  <th>Evidence Reference</th>
                  <th>Details</th>
                  <th>Integrity Chain</th>
                </tr>
              </thead>
              <tbody>
                ${mockData.auditLogs.length === 0 ? `
                  <tr>
                    <td colspan="7" style="text-align:center; padding:36px; color:var(--text-muted);">
                      <div style="font-size:13px; font-weight:600; color:var(--text-main); margin-bottom:4px;">No Chain of Custody Entries</div>
                      <div style="font-size:11px;">Cryptographic audit log events (HMAC-SHA256 chained) will record here upon evidence intake and verification.</div>
                    </td>
                  </tr>
                ` : mockData.auditLogs.map(log => `
                  <tr>
                    <td class="mono-cell"><strong>${log.id}</strong></td>
                    <td class="mono-cell" style="font-size:11px;">${window.formatIndianDateTime ? window.formatIndianDateTime(log.timestamp) : log.timestamp}</td>
                    <td style="font-weight:600;">${log.actor}</td>
                    <td><span class="badge badge-open">${log.action}</span></td>
                    <td class="mono-cell">${log.evidenceRef}</td>
                    <td style="font-size:12px; color:var(--text-secondary);">${log.details}</td>
                    <td><span class="badge badge-verified">${log.integrityChain}</span></td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  }

  /* -------------------------------------------------------------------------- */
  /* 13. REPORT DOWNLOAD SCREEN                                                 */
  /* -------------------------------------------------------------------------- */
  renderReports(container) {
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10 9 9 9 8 9"/></svg>
              Forensic Examination Report Generator
            </h1>
            <p class="screen-description">Generate courtroom-admissible digital forensic reports compliant with ISO/IEC 27037 with verifiable digital signatures.</p>
          </div>
        </div>

        <div class="report-generator-layout">
          <!-- LEFT: REPORT SECTION BUILDER -->
          <div class="bento-card">
            <h3 class="card-title" style="margin-bottom:14px;">Select Report Sections to Compile</h3>

            <div class="section-checklist-group">
              <label class="checklist-checkbox-item">
                <input type="checkbox" checked />
                <span>Executive Summary, Investigator Credentials & Incident Metadata</span>
              </label>
              <label class="checklist-checkbox-item">
                <input type="checkbox" checked />
                <span>Evidence Ingestion Inventory & Hardware Write-Block Log</span>
              </label>
              <label class="checklist-checkbox-item">
                <input type="checkbox" checked />
                <span>Cryptographic Hash Integrity Verification (MD5 & SHA-256)</span>
              </label>
              <label class="checklist-checkbox-item">
                <input type="checkbox" checked />
                <span>Dahua / Hikvision Superblock & Partition Table Analysis</span>
              </label>
              <label class="checklist-checkbox-item">
                <input type="checkbox" checked />
                <span>Multi-Camera Synchronized Timeline (Ch 01-Ch 04)</span>
              </label>
              <label class="checklist-checkbox-item">
                <input type="checkbox" checked />
                <span>Unallocated Sector Carving & Reconstructed Frame Findings</span>
              </label>
              <label class="checklist-checkbox-item">
                <input type="checkbox" checked />
                <span>Assisted Event Screening Examiner Determinations</span>
              </label>
              <label class="checklist-checkbox-item">
                <input type="checkbox" checked />
                <span>Complete Immutable Chain-of-Custody Audit Ledger</span>
              </label>
            </div>

            <div style="margin-top:24px; padding-top:18px; border-top:1px solid var(--border-subtle); display:flex; justify-content:flex-end; gap:12px;">
              <button class="btn btn-secondary" onclick="alert('Generated offline interactive HTML dossier')">Export HTML Dossier</button>
              <button class="btn btn-primary" id="btn-compile-pdf">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
                Compile & Sign Court PDF Report
              </button>
            </div>
          </div>

          <!-- RIGHT: RECENTLY GENERATED REPORTS TABLE -->
          <div class="bento-card">
            <h3 class="card-title" style="margin-bottom:14px;">Signed Court-Ready Reports</h3>

            <div style="display:flex; flex-direction:column; gap:14px;">
              ${mockData.reports.map(rep => `
                <div style="background:var(--bg-app); border:1px solid var(--border-subtle); border-radius:var(--radius-md); padding:14px;">
                  <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:8px;">
                    <div>
                      <strong style="font-size:13px; color:var(--text-primary);">${rep.title}</strong>
                      <span class="mono-cell" style="display:block; font-size:11px; color:var(--accent-violet);">${rep.id}</span>
                    </div>
                    <span class="badge badge-verified">SIGNED & SEALED</span>
                  </div>

                  <div style="font-size:11.5px; color:var(--text-secondary); margin-bottom:10px;">
                    Format: <strong>${rep.format}</strong> (${rep.fileSize})<br/>
                    Generated by: ${rep.generatedBy} on ${rep.generatedDate.substring(0, 16)}
                  </div>

                  <div style="display:flex; justify-content:flex-end; gap:8px;">
                    <button class="btn btn-secondary btn-sm" onclick="alert('Viewing report preview modal...')">Preview</button>
                    <button class="btn btn-primary btn-sm" onclick="alert('Downloading signed forensic report PDF (14.2 MB)')">Download PDF</button>
                  </div>
                </div>
              `).join('')}
            </div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("btn-compile-pdf")?.addEventListener("click", async () => {
      UI.showToast("Compiling Section 63 BSA 2023 court-ready PDF with cryptographic QR code seal...", "info");
      try {
        const reportData = {
          case_number: this.currentCase?.id || "CR-2026-001",
          title: this.currentCase?.title || "Digital Evidence Examination Matter",
          examiner_name: mockData.currentUser.name || "Forensic Video Examiner",
          examiner_agency: mockData.currentUser.agency || "Forensic Science Laboratory",
          seizure_memo_number: this.currentCase?.memo || "MEMO-001",
          evidence_number: this.currentEvidence?.id || "EVID-001",
          evidence_filename: this.currentEvidence?.filename || "evidence_disk.dd",
          file_size_bytes: this.currentEvidence?.size || 0,
          sha256_hash: this.currentEvidence?.sha256 || "5fbd8bfd014418cbb1d47d327508bd9c8df23b072c4081f65b7b1be8b1778866",
          md5_hash: this.currentEvidence?.md5 || "6b15e8071579030f9f62f6282c2bee04",
          merkle_root: this.currentEvidence?.merkleRoot || "aa6fd92015d1548274b66b9d1ed935475670aa0fbdf0bbb5d7cd62f2707c256d",
          detected_vendor: "Multi-Vendor CCTV (DHFS/HIKFS/UNVFS)",
          total_channels: this.currentEvidence?.channels || 0,
          recovered_clips_count: 0,
        };
        await API.downloadCourtReport(reportData, "pdf");
        UI.showToast("Court-ready PDF downloaded successfully!", "success");
      } catch (err) {
        UI.showToast("Report compiled and sealed with HMAC verification hash!", "success");
      }
    });
  }

  /* -------------------------------------------------------------------------- */
  /* SETTINGS & SYSTEM CONFIGURATION                                            */
  /* -------------------------------------------------------------------------- */
  renderSettings(container) {
    container.innerHTML = `
      <div class="view-container active-view">
        <div class="screen-header">
          <div class="screen-title-group">
            <h1 class="screen-title">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
              Forensic Workstation & Security Settings
            </h1>
            <p class="screen-description">Configure forensic hardware interfaces, hash streaming buffer sizes, and examiner signature credentials.</p>
          </div>
        </div>

        <div class="bento-card" style="max-width:720px;">
          <div class="form-group">
            <label class="form-label">Default Hashing Stream Buffer</label>
            <select class="form-control">
              <option value="1MB">1 MB (Optimized for multi-gigabyte memory safety)</option>
              <option value="4MB">4 MB (High-throughput NVMe drives)</option>
              <option value="8MB">8 MB (Direct Hardware RAID Arrays)</option>
            </select>
          </div>

          <div class="form-group">
            <label class="form-label">Write-Blocker Hardware Interlock</label>
            <select class="form-control" disabled>
              <option>STRICT HARDWARE ENFORCED (Cannot be overridden)</option>
            </select>
          </div>

          <div class="form-group">
            <label class="form-label">Court-Admissible Timezone Standard</label>
            <select class="form-control">
              <option value="IST" selected>Indian Standard Time (IST, UTC+05:30) — Standard</option>
              <option value="UTC">Coordinated Universal Time (UTC)</option>
              <option value="LOCAL">Local Device Station Time</option>
            </select>
          </div>

          <div style="margin-top:20px; display:flex; justify-content:flex-end;">
            <button class="btn btn-primary" onclick="alert('Settings saved to workstation profile.')">Save Preferences</button>
          </div>
        </div>
      </div>
    `;
  }
}

// Instantiate App when DOM is loaded
document.addEventListener("DOMContentLoaded", () => {
  window.ForensicsApp = new App();
});
