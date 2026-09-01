/**
 * Forensic Platform API Client Bridge
 * Connects frontend UI to FastAPI backend endpoints with graceful offline/demo fallback.
 */

const API_BASE = window.location.origin.includes(":8000")
  ? window.location.origin + "/api/v1"
  : "http://localhost:8000/api/v1";

export const API = {
  token: localStorage.getItem("forensics_token") || null,

  async request(endpoint, options = {}) {
    const headers = {
      "Content-Type": "application/json",
      ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
      ...options.headers,
    };

    try {
      const res = await fetch(`${API_BASE}${endpoint}`, { ...options, headers });
      if (!res.ok) {
        const errorData = await res.json().catch(() => ({ detail: res.statusText }));
        throw new Error(errorData.detail || `Request failed with status ${res.status}`);
      }
      return await res.json();
    } catch (err) {
      console.warn(`API request to ${endpoint} failed:`, err);
      throw err;
    }
  },

  // 1. Authentication
  async login(username = "examiner", password = "password123") {
    try {
      const data = await this.request("/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      if (data.access_token) {
        this.token = data.access_token;
        localStorage.setItem("forensics_token", this.token);
      }
      return data;
    } catch (e) {
      console.log("Using demo authentication state.");
      return { access_token: "demo-jwt-token" };
    }
  },

  // 2. Vendor Parsers
  async listParsers() {
    return this.request("/parsers/");
  },

  async probeFile(filePath) {
    return this.request(`/parsers/probe-file?file_path=${encodeURIComponent(filePath)}`);
  },

  // 3. Parallel Carving & Quick Triage
  async startParallelCarve(filePath, maxWorkers = 4, chunkSizeMb = 32) {
    return this.request("/carver/parallel-carve", {
      method: "POST",
      body: JSON.stringify({
        file_path: filePath,
        max_workers: maxWorkers,
        chunk_size_mb: chunkSizeMb,
      }),
    });
  },

  async executeQuickTriage(filePath, timeWindowHours = 24.0) {
    return this.request("/carver/quick-triage", {
      method: "POST",
      body: JSON.stringify({
        file_path: filePath,
        time_window_hours: timeWindowHours,
      }),
    });
  },

  // 4. Forensic Integrity & BSA 2023 Reports
  async generateMerkleProof(filePath, blockIndex = 0) {
    return this.request("/integrity/merkle-proof", {
      method: "POST",
      body: JSON.stringify({ file_path: filePath, block_index: blockIndex }),
    });
  },

  async verifyMerkleProof(proofPayload) {
    return this.request("/integrity/verify-merkle-proof", {
      method: "POST",
      body: JSON.stringify(proofPayload),
    });
  },

  async scanEntropy(filePath, maxBlocks = 200) {
    return this.request("/integrity/entropy-scan", {
      method: "POST",
      body: JSON.stringify({ file_path: filePath, max_blocks: maxBlocks }),
    });
  },

  async checkHardwareGuard(path) {
    return this.request(`/integrity/hardware-guard?path=${encodeURIComponent(path)}`);
  },

  async downloadCourtReport(reportData, format = "pdf") {
    const url = `${API_BASE}/integrity/generate-court-report`;
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
      },
      body: JSON.stringify({ ...reportData, report_format: format }),
    });

    if (!res.ok) throw new Error("Report generation failed");

    const blob = await res.blob();
    const downloadUrl = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = downloadUrl;
    a.download = `BSA_Sec63_Forensic_Report_${reportData.case_number}.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
  },
};
