/**
 * Forensic Platform API Client Bridge
 * Connects frontend UI to FastAPI backend endpoints with graceful offline/demo fallback.
 */

const API_BASE = window.location.origin.includes(":8000")
  ? window.location.origin + "/api/v1"
  : "http://localhost:8000/api/v1";

export const API = {
  token: localStorage.getItem("forensics_token") || null,

  async ensureValidToken() {
    let token = localStorage.getItem("forensics_token");
    if (!token || token === "demo-jwt-token" || token.length < 20) {
      try {
        const res = await fetch(`${API_BASE}/auth/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: "examiner", password: "ForensicExaminer2026!" }),
        });
        if (res.ok) {
          const data = await res.json();
          if (data.access_token) {
            this.token = data.access_token;
            localStorage.setItem("forensics_token", this.token);
            return this.token;
          }
        }
      } catch (e) {
        console.warn("Auto-login error in API bridge:", e);
      }
    }
    this.token = token;
    return token;
  },

  async request(endpoint, options = {}) {
    let token = await this.ensureValidToken();
    let headers = {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options.headers,
    };

    try {
      let res = await fetch(`${API_BASE}${endpoint}`, { ...options, headers });
      if (res.status === 401) {
        // Token expired or invalid, re-authenticate and retry
        localStorage.removeItem("forensics_token");
        token = await this.ensureValidToken();
        headers = {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...options.headers,
        };
        res = await fetch(`${API_BASE}${endpoint}`, { ...options, headers });
      }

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
  async login(username = "examiner", password = "ForensicExaminer2026!") {
    try {
      const res = await fetch(`${API_BASE}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      if (res.ok) {
        const data = await res.json();
        if (data.access_token) {
          this.token = data.access_token;
          localStorage.setItem("forensics_token", this.token);
          return data;
        }
      }
      throw new Error("Invalid credentials");
    } catch (e) {
      console.warn("Login failed:", e);
      return { access_token: this.token || "demo-jwt-token" };
    }
  },

  // 1.5 Cases & Evidence Retrieval
  async listCases() {
    return this.request("/cases/");
  },

  async listEvidence(caseId) {
    return this.request(`/evidence/case/${caseId}`);
  },

  async getEvidence(evidenceId) {
    return this.request(`/evidence/${evidenceId}`);
  },

  async getEvidenceChannels(evidenceId) {
    return this.request(`/evidence/${evidenceId}/channels`);
  },

  async getEvidenceRecordings(evidenceId, channelId = null, includeDeleted = true) {
    let q = `?include_deleted=${includeDeleted}`;
    if (channelId) q += `&channel_id=${channelId}`;
    return this.request(`/evidence/${evidenceId}/recordings${q}`);
  },

  async getSingleRecording(evidenceId, recordingId) {
    return this.request(`/evidence/${evidenceId}/recordings/${recordingId}`);
  },

  async getRecordingPreview(evidenceId, recordingId) {
    return this.request(`/evidence/${evidenceId}/recordings/${recordingId}/preview`);
  },

  getRecordingStreamUrl(evidenceId, recordingId) {
    return `${API_BASE}/evidence/${evidenceId}/recordings/${recordingId}/stream`;
  },

  getRecordingDownloadUrl(evidenceId, recordingId) {
    return `${API_BASE}/evidence/${evidenceId}/recordings/${recordingId}/download`;
  },

  async getCaseTimeline(caseId, params = {}) {
    let q = new URLSearchParams();
    if (params.startTime) q.append("start_time", params.startTime);
    if (params.endTime) q.append("end_time", params.endTime);
    if (params.channelId) q.append("channel_id", params.channelId);
    if (params.includeDeleted !== undefined) q.append("include_deleted", params.includeDeleted);
    const qs = q.toString() ? `?${q.toString()}` : "";
    return this.request(`/timeline/case/${caseId}${qs}`);
  },

  // 2. Vendor Parsers
  async listParsers() {
    return this.request("/parsers/");
  },

  async probeFile(filePath) {
    return this.request(`/parsers/probe-file?file_path=${encodeURIComponent(filePath)}`);
  },

  // 3. Parallel Carving & Quick Triage
  async startParallelCarve(params, maxWorkers = 4, chunkSizeMb = 32, overlapKb = 64) {
    let body = {};
    if (typeof params === "object" && params !== null) {
      body = {
        file_path: params.file_path || params.filePath,
        evidence_id: params.evidence_id || params.evidenceId,
        max_workers: params.max_workers || params.maxWorkers || 4,
        chunk_size_mb: params.chunk_size_mb || params.chunkSizeMb || 32,
        overlap_kb: params.overlap_kb || params.overlapKb || 64,
      };
    } else {
      body = {
        file_path: params,
        max_workers: maxWorkers,
        chunk_size_mb: chunkSizeMb,
        overlap_kb: overlapKb,
      };
    }
    return this.request("/carver/parallel-carve", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  async executeQuickTriage(params, timeWindowHours = 24.0) {
    let body = {};
    if (typeof params === "object" && params !== null) {
      body = {
        file_path: params.file_path || params.filePath,
        evidence_id: params.evidence_id || params.evidenceId,
        time_window_hours: params.time_window_hours || params.timeWindowHours || 24.0,
      };
    } else {
      body = {
        file_path: params,
        time_window_hours: timeWindowHours,
      };
    }
    return this.request("/carver/quick-triage", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  async acceptCarvedCandidate(data) {
    return this.request("/carver/accept-candidate", {
      method: "POST",
      body: JSON.stringify(data),
    });
  },

  async rejectCarvedCandidate(data) {
    return this.request("/carver/reject-candidate", {
      method: "POST",
      body: JSON.stringify(data),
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

  async verifyAuditChain(caseId) {
    return this.request(`/cases/${caseId}/audit-logs/verify-chain`);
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

  // 5. LLM Anomaly Reporting & Ollama Integration
  async getAnomalySamples() {
    return this.request("/anomaly/samples");
  },

  async checkOllamaStatus(url) {
    const q = url ? `?url=${encodeURIComponent(url)}` : "";
    return this.request(`/anomaly/ollama-status${q}`);
  },

  async generateAnomalyReport(payload) {
    return this.request("/anomaly/demo-report", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  async evaluateEvidenceAnomalies(evidenceId, model = "llama3.2", useOllama = true) {
    return this.request(`/anomaly/evaluate-evidence/${evidenceId}?model=${encodeURIComponent(model)}&use_ollama=${useOllama}`, {
      method: "POST",
    });
  },

  // 6. Physical Disk Acquisition & Software Write-Blocking
  async listConnectedDisks() {
    return this.request("/acquisition/devices");
  },

  async applySoftwareWriteBlock(devicePath, forceUnmount = true) {
    return this.request("/acquisition/software-write-block", {
      method: "POST",
      body: JSON.stringify({ device_path: devicePath, force_unmount: forceUnmount }),
    });
  },

  async startDiskAcquisition(payload) {
    return this.request("/acquisition/start", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  async getAcquisitionStatus(taskId) {
    return this.request(`/acquisition/status/${taskId}`);
  },

  async cancelDiskAcquisition(taskId) {
    return this.request(`/acquisition/cancel/${taskId}`, {
      method: "POST",
    });
  },

  async autoIngestAcquisition(taskId) {
    return this.request(`/acquisition/auto-ingest/${taskId}`, {
      method: "POST",
    });
  },
};

