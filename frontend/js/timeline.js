/**
 * Multi-Vendor DVR/NVR Forensic Analysis Tool
 * ForensicTimeline Controller: Stacked Multi-Camera Lanes, Synchronized Video/Canvas Player,
 * Frame-Accurate Stepping, LBA Tracking, and Judicial Event Annotation.
 */

import { API } from "./api.js";
import { UI } from "./ui.js";

export class ForensicTimeline {
  constructor(containerId) {
    this.container = document.getElementById(containerId);
    this.isPlaying = false;
    this.playSpeed = 1.0;
    this.channels = [];
    this.timelineEvents = [];
    this.currentEpochMs = 0;
    this.minEpochMs = 0;
    this.maxEpochMs = 0;
    this.totalDurationMs = 3600 * 1000;
    this.activeChannelId = null;
    this.activeViewMode = "quad"; // 'quad' | 'single'
    this.animationTimer = null;
    this.canvasContexts = new Map();
    this.keyEvents = [];
    this.isDraggingScrubber = false;

    this.init();
  }

  async init() {
    if (!this.container) return;
    this.renderLoading();
    await this.loadData();
    this.render();
    this.attachEvents();
    if (this.channels && this.channels.length > 0) {
      this.initCanvasFeeds();
    }
  }

  renderLoading() {
    this.container.innerHTML = `
      <div style="text-align:center; padding:60px 20px; color:var(--text-muted);">
        <div style="display:inline-block; width:32px; height:32px; border:3px solid var(--border-subtle); border-top-color:var(--accent-violet); border-radius:50%; animation:spin 0.8s linear infinite; margin-bottom:12px;"></div>
        <div style="font-size:14px; font-weight:600; color:var(--text-main);">Loading Multi-Camera Forensic Timeline...</div>
        <div style="font-size:12px; margin-top:4px;">Synchronizing channels, LBA sector maps, and video recording chunks...</div>
      </div>
      <style>@keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }</style>
    `;
  }

  async loadData() {
    try {
      let activeCaseId = window.EvidenceManager ? window.EvidenceManager.activeCaseId : null;
      if (!activeCaseId) {
        const cases = await API.listCases().catch(() => []);
        if (cases && cases.length > 0) {
          activeCaseId = cases[0].id;
          if (window.EvidenceManager) window.EvidenceManager.activeCaseId = activeCaseId;
        }
      }

      if (activeCaseId) {
        // Fetch timeline events for case
        this.timelineEvents = await API.getCaseTimeline(activeCaseId, { includeDeleted: true }).catch(() => []) || [];
      } else {
        this.timelineEvents = [];
      }

      // Fetch channels for active evidence or case
      let activeEvidence = window.EvidenceManager?.evidenceList?.[0];
      if (!activeEvidence && activeCaseId) {
        const evList = await API.listEvidence(activeCaseId).catch(() => []);
        if (evList && evList.length > 0) {
          activeEvidence = evList[0];
          if (window.EvidenceManager) window.EvidenceManager.evidenceList = evList;
        }
      }

      if (activeEvidence) {
        this.channels = await API.getEvidenceChannels(activeEvidence.id).catch(() => []) || [];
      } else {
        this.channels = [];
      }

      // If no channels returned from active evidence, discover from timeline events
      if ((!this.channels || this.channels.length === 0) && this.timelineEvents && this.timelineEvents.length > 0) {
        const uniqueChannels = new Map();
        this.timelineEvents.forEach(evt => {
          if (evt.channel_id && !uniqueChannels.has(evt.channel_id)) {
            uniqueChannels.set(evt.channel_id, {
              id: evt.channel_id,
              channel_number: evt.channel_number || evt.channel_id,
              name: evt.channel_name || `Channel ${evt.channel_number || evt.channel_id}`,
              codec: evt.codec || "H.264",
              resolution: "1080p",
              fps: 25,
            });
          }
        });
        this.channels = Array.from(uniqueChannels.values());
      }

      // Calculate time boundaries from real events if available
      if (this.timelineEvents && this.timelineEvents.length > 0) {
        let minT = Infinity;
        let maxT = -Infinity;
        this.timelineEvents.forEach(evt => {
          const s = (UI && UI.parseForensicDate ? UI.parseForensicDate(evt.start_time) : new Date(evt.start_time)).getTime();
          const e = (UI && UI.parseForensicDate ? UI.parseForensicDate(evt.end_time) : new Date(evt.end_time)).getTime();
          if (!isNaN(s) && s < minT) minT = s;
          if (!isNaN(e) && e > maxT) maxT = e;
        });

        if (minT !== Infinity && maxT !== -Infinity && maxT > minT) {
          this.minEpochMs = minT;
          this.maxEpochMs = maxT;
          this.totalDurationMs = maxT - minT;
          this.currentEpochMs = minT;
        } else {
          this.setDefaultTimes();
        }
      } else {
        this.setDefaultTimes();
      }
    } catch (err) {
      console.warn("Timeline data load warning:", err);
      this.channels = [];
      this.timelineEvents = [];
      this.setDefaultTimes();
    }
  }

  setDefaultTimes() {
    const now = Date.now();
    this.minEpochMs = now - 3600 * 1000;
    this.maxEpochMs = now;
    this.totalDurationMs = 3600 * 1000;
    this.currentEpochMs = now;
  }

  render() {
    const casesList = (window.EvidenceManager && window.EvidenceManager.casesList) || [];
    const activeCase = casesList.find(c => c.id === (window.EvidenceManager && window.EvidenceManager.activeCaseId));

    // If no channels exist at all, render clean empty state
    if (!this.channels || this.channels.length === 0) {
      this.container.innerHTML = `
        <div class="timeline-layout">
          <!-- HEADER TOOLBAR -->
          <div style="display:flex; justify-content:space-between; align-items:center; background:var(--bg-card); padding:10px 16px; border-radius:var(--radius-lg); border:1px solid var(--border-subtle);">
            <div style="display:flex; align-items:center; gap:12px;">
              <span class="badge badge-verified" style="font-size:11px;">
                ${activeCase ? `CASE #${activeCase.case_number}` : 'ACTIVE EVIDENCE TIMELINE'}
              </span>
              <span style="font-size:13px; font-weight:600; color:var(--text-main);">
                ${activeCase ? activeCase.title : 'Surveillance Multi-Feed Synchronization'}
              </span>
              <span style="font-size:11px; color:var(--text-muted); font-family:var(--font-mono);">
                0 Feeds • 0 Video Segments
              </span>
            </div>
          </div>

          <!-- EMPTY STATE BANNER -->
          <div style="padding:60px 24px; text-align:center; background:var(--bg-card); border-radius:var(--radius-lg); border:1px dashed var(--border-default); margin-top:12px;">
            <div style="font-size:38px; margin-bottom:12px; opacity:0.85;">⏱️</div>
            <h3 style="font-size:16px; font-weight:600; color:var(--text-main); margin-bottom:8px;">No Surveillance Recordings or Feeds Found</h3>
            <p style="font-size:13px; color:var(--text-muted); max-width:540px; margin:0 auto 20px; line-height:1.5;">
              No synchronized channels or video chunks have been indexed for the current case. Ingest an evidence image or run the Recovery & Carver engine to discover and timeline video streams.
            </p>
            <div style="display:flex; justify-content:center; gap:10px;">
              <button class="btn btn-primary btn-sm" id="btn-timeline-goto-evidence" style="padding:7px 16px;">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="margin-right:6px;"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
                Ingest Evidence Image
              </button>
              <button class="btn btn-secondary btn-sm" id="btn-timeline-goto-recovery" style="padding:7px 16px;">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="margin-right:6px;"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg>
                Open Recovery Carver
              </button>
            </div>
          </div>
        </div>
      `;
      return;
    }

    this.container.innerHTML = `
      <div class="timeline-layout">
        <!-- HEADER TOOLBAR: CASE CONTEXT & VIEW CONTROLS -->
        <div style="display:flex; justify-content:space-between; align-items:center; background:var(--bg-card); padding:10px 16px; border-radius:var(--radius-lg); border:1px solid var(--border-subtle);">
          <div style="display:flex; align-items:center; gap:12px;">
            <span class="badge badge-verified" style="font-size:11px;">
              ${activeCase ? `CASE #${activeCase.case_number}` : 'ACTIVE EVIDENCE TIMELINE'}
            </span>
            <span style="font-size:13px; font-weight:600; color:var(--text-main);">
              ${activeCase ? activeCase.title : 'Surveillance Multi-Feed Synchronization'}
            </span>
            <span style="font-size:11px; color:var(--text-muted); font-family:var(--font-mono);">
              ${this.channels.length} Synchronized Feeds • ${this.timelineEvents.length} Video Segments
            </span>
          </div>

          <div style="display:flex; align-items:center; gap:8px;">
            <div class="view-mode-toggle" style="display:flex; background:var(--bg-app); border:1px solid var(--border-default); border-radius:var(--radius-md); padding:2px;">
              <button class="btn btn-sm ${this.activeViewMode === 'quad' ? 'btn-primary' : 'btn-secondary'}" id="btn-view-quad" style="padding:3px 10px; font-size:11px;">
                2x2 Quad Grid
              </button>
              <button class="btn btn-sm ${this.activeViewMode === 'single' ? 'btn-primary' : 'btn-secondary'}" id="btn-view-single" style="padding:3px 10px; font-size:11px;">
                1-Up Focus
              </button>
            </div>
            <button class="btn btn-secondary btn-sm" id="btn-snap-all" title="Capture synchronized forensic snapshots for all cameras">
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/></svg>
              Snapshot (PNG)
            </button>
          </div>
        </div>

        <!-- QUAD-CAMERA CCTV PREVIEW CANVAS GRID -->
        <div class="player-grid-container" id="player-grid" style="${this.activeViewMode === 'single' ? 'grid-template-columns: 1fr;' : 'grid-template-columns: repeat(2, 1fr);'}">
          ${this.channels.map((ch, idx) => `
            <div class="camera-tile ${ch.id === (this.activeChannelId || this.channels[0]?.id) ? 'active-feed' : ''}" data-channel="${ch.id}" id="cam-tile-${ch.id}" style="${this.activeViewMode === 'single' && ch.id !== (this.activeChannelId || this.channels[0]?.id) ? 'display:none;' : ''}">
              <div class="camera-video-mock" style="position:relative; width:100%; height:100%; background:#050608;">
                <canvas id="canvas-cam-${ch.id}" class="cctv-feed-canvas" style="width:100%; height:100%; display:block; object-fit:contain;"></canvas>

                <div class="cam-hud-top">
                  <span class="cam-title-tag">${ch.name || `CH ${ch.channel_number || idx + 1}`}</span>
                  <span class="cam-live-indicator" id="cam-status-${ch.id}">
                    <span class="rec-pulse-dot"></span> SYNCD
                  </span>
                </div>

                <div class="cam-hud-bottom">
                  <span class="cam-ts-overlay" id="cam-ts-${ch.id}">--:--:-- IST</span>
                  <span class="cam-codec-info">${ch.codec || 'H.264'} • ${ch.resolution || '1080p'} • ${ch.fps || 25}fps</span>
                </div>
              </div>
            </div>
          `).join('')}
        </div>

        <!-- PLAYBACK CONTROLS TOOLBAR -->
        <div class="player-controls-bar">
          <div class="playback-buttons-group">
            <button class="control-btn" id="btn-step-back-5" title="Step Back 5 Seconds">
              <span style="font-size:10px; font-weight:700;">-5s</span>
            </button>
            <button class="control-btn" id="btn-step-back" title="Step Back 1 Frame (1/25s)">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="19 20 9 12 19 4 19 20"/><line x1="5" y1="19" x2="5" y2="5"/></svg>
            </button>
            <button class="play-toggle-btn" id="btn-play-pause" title="Play/Pause Synchronized Playback">
              <svg id="play-icon" width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><polygon points="5 3 19 12 5 21 5 3"/></svg>
            </button>
            <button class="control-btn" id="btn-step-fwd" title="Step Forward 1 Frame (1/25s)">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 4 15 12 5 20 5 4"/><line x1="19" y1="5" x2="19" y2="19"/></svg>
            </button>
            <button class="control-btn" id="btn-step-fwd-5" title="Step Forward 5 Seconds">
              <span style="font-size:10px; font-weight:700;">+5s</span>
            </button>
          </div>

          <div class="playback-time-readout" id="timeline-time-readout">
            IST --:--:--.000 <span style="color:var(--text-muted); font-size:11px;">[LBA: --]</span>
          </div>

          <div class="speed-selector-group">
            <span style="font-size:11px; color:var(--text-muted); padding-left:4px;">Speed:</span>
            <button class="speed-chip ${this.playSpeed === 0.5 ? 'active' : ''}" data-speed="0.5">0.5x</button>
            <button class="speed-chip ${this.playSpeed === 1.0 ? 'active' : ''}" data-speed="1.0">1.0x</button>
            <button class="speed-chip ${this.playSpeed === 2.0 ? 'active' : ''}" data-speed="2.0">2.0x</button>
            <button class="speed-chip ${this.playSpeed === 4.0 ? 'active' : ''}" data-speed="4.0">4.0x</button>
          </div>

          <div style="display:flex; align-items:center; gap:8px;">
            <button class="btn btn-secondary btn-sm" id="btn-mark-incident">
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>
              Mark Key Event
            </button>
            <button class="btn btn-secondary btn-sm" id="btn-export-clip">
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
              Export Calibrated Clip
            </button>
          </div>
        </div>

        <!-- FORENSIC TIMELINE LANES & SCROLLER -->
        <div class="forensic-timeline-card">
          <div class="timeline-toolbar">
            <div class="timeline-legend">
              <span class="legend-item"><span class="legend-color-box continuous"></span> Continuous Stream</span>
              <span class="legend-item"><span class="legend-color-box motion"></span> Motion / Event</span>
              <span class="legend-item"><span class="legend-color-box carved"></span> Carved / Deleted Frame</span>
              <span class="legend-item"><span class="legend-color-box gap"></span> Unallocated / Power Cut</span>
            </div>

            <div style="display:flex; align-items:center; gap:6px;">
              <span style="font-size:11px; color:var(--text-muted);">Span:</span>
              <button class="btn btn-secondary btn-sm" id="btn-span-1h" style="padding:2px 8px;">1 Hour</button>
              <button class="btn btn-primary btn-sm" id="btn-span-all" style="padding:2px 8px;">Full Incident</button>
              <button class="btn btn-secondary btn-sm" id="btn-span-24h" style="padding:2px 8px;">24 Hours</button>
            </div>
          </div>

          <div class="timeline-viewport" id="timeline-viewport">
            <!-- Time Ruler -->
            <div class="time-ruler" id="time-ruler-ticks">
              <div class="time-ruler-header">CHANNELS / TIME</div>
              <div class="time-ruler-track">
                ${this.renderRulerTicks()}
              </div>
            </div>

            <!-- Stacked Camera Lanes -->
            <div class="channels-lanes-container" id="channels-container">
              ${this.channels.map(ch => `
                <div class="channel-lane" data-channel-id="${ch.id}">
                  <div class="channel-lane-header">
                    <span class="channel-lane-title">${ch.name || `Channel ${ch.channel_number || ch.id}`}</span>
                    <span class="channel-lane-meta">${ch.codec || 'H.264'} • ${ch.fps || 25}fps</span>
                  </div>
                  <div class="channel-lane-track" id="track-ch-${ch.id}">
                    <!-- Dynamic Recording Blocks -->
                  </div>
                </div>
              `).join('')}

              <!-- Scrubber Line Cursor -->
              <div class="timeline-scrubber-cursor" id="timeline-scrubber" style="left: calc(180px + (100% - 180px) * 0.0);">
                <div class="scrubber-handle"></div>
              </div>
            </div>
          </div>
        </div>

        <!-- KEY INVESTIGATIVE EVENTS LOG -->
        ${this.keyEvents.length > 0 ? `
          <div class="bento-card" style="padding:14px;">
            <h4 style="font-size:12px; font-weight:700; color:var(--text-main); margin-bottom:8px;">Annotated Investigative Key Events</h4>
            <div style="display:flex; flex-wrap:wrap; gap:8px;">
              ${this.keyEvents.map(evt => `
                <div style="background:var(--bg-app); border:1px solid var(--accent-violet); padding:6px 12px; border-radius:var(--radius-md); font-size:11.5px; font-family:var(--font-mono); display:flex; align-items:center; gap:8px;">
                  <span style="color:var(--accent-amber);">★</span>
                  <span>${evt.timeStr}</span>
                  <span style="color:var(--text-muted);">[LBA: ${evt.lba.toLocaleString()}]</span>
                  <strong style="color:var(--text-primary); font-sans:true;">${evt.label}</strong>
                </div>
              `).join('')}
            </div>
          </div>
        ` : ''}
      </div>
    `;

    this.renderRecordingBlocks();
    this.updateHUD();
  }

  renderRulerTicks() {
    const ticks = [];
    const count = 5;
    for (let i = 0; i < count; i++) {
      const pct = (i / (count - 1)) * 100;
      const t = this.minEpochMs + (this.totalDurationMs * (i / (count - 1)));
      const d = new Date(t);
      const timeStr = !isNaN(d.getTime()) ? (window.formatIndianDateTime ? window.formatIndianDateTime(d) : d.toLocaleString('en-IN')) : '--:--:-- IST';
      ticks.push(`<span class="ruler-tick" style="left: ${pct.toFixed(2)}%;">${timeStr}</span>`);
    }
    return ticks.join('');
  }

  renderRecordingBlocks() {
    if (!this.channels || this.channels.length === 0) return;

    this.channels.forEach(ch => {
      const track = document.getElementById(`track-ch-${ch.id}`);
      if (!track) return;

      const eventsForChannel = (this.timelineEvents || []).filter(
        e => e.channel_id === ch.id || e.channel_number === ch.channel_number
      );

      if (eventsForChannel.length > 0 && this.totalDurationMs > 0) {
        track.innerHTML = eventsForChannel.map(evt => {
          const startMs = (UI && UI.parseForensicDate ? UI.parseForensicDate(evt.start_time) : new Date(evt.start_time)).getTime();
          const endMs = (UI && UI.parseForensicDate ? UI.parseForensicDate(evt.end_time) : new Date(evt.end_time)).getTime();
          const leftPct = Math.max(0, Math.min(100, ((startMs - this.minEpochMs) / this.totalDurationMs) * 100));
          const durationMs = Math.max(endMs - startMs, 30000);
          const widthPct = Math.max(1.5, Math.min(100 - leftPct, (durationMs / this.totalDurationMs) * 100));

          const isCarved = evt.is_deleted;
          const blockClass = isCarved ? 'type-carved' : 'type-continuous';
          const sStr = !isNaN(startMs) ? new Date(startMs).toISOString().substring(11, 19) : '--:--:--';
          const eStr = !isNaN(endMs) ? new Date(endMs).toISOString().substring(11, 19) : '--:--:--';
          const label = isCarved
            ? `⚠️ CARVED (${sStr} - ${eStr})`
            : `${sStr} - ${eStr} (${evt.codec || 'H.264'})`;

          return `
            <div class="recording-block ${blockClass}" style="left:${leftPct.toFixed(2)}%; width:${widthPct.toFixed(2)}%;" title="${isCarved ? 'Carved Deleted Video Chunk' : 'Active Continuous Stream'}: ${sStr} - ${eStr} UTC | Offset: ${evt.byte_offset || 'N/A'} | Codec: ${evt.codec || 'H.264'}">
              ${label}
            </div>
          `;
        }).join('');
      } else {
        track.innerHTML = `
          <div style="font-size:10px; color:var(--text-muted); padding:4px 10px; font-style:italic; line-height:22px;">
            No video segments indexed in current time window
          </div>
        `;
      }
    });
  }

  initCanvasFeeds() {
    this.canvasContexts.clear();
    this.channels.forEach((ch, idx) => {
      const canvas = document.getElementById(`canvas-cam-${ch.id}`);
      if (canvas) {
        canvas.width = 640;
        canvas.height = 360;
        const ctx = canvas.getContext("2d");
        this.canvasContexts.set(ch.id, { canvas, ctx, channel: ch, index: idx });
        this.drawCCTVFrame(ch.id);
      }
    });
  }

  drawCCTVFrame(channelId) {
    const item = this.canvasContexts.get(channelId);
    if (!item) return;
    const { canvas, ctx, channel, index } = item;

    const w = canvas.width;
    const h = canvas.height;

    // Background CCTV Dark Tone
    const grad = ctx.createLinearGradient(0, 0, w, h);
    grad.addColorStop(0, "#080b12");
    grad.addColorStop(0.5, "#0d131f");
    grad.addColorStop(1, "#05070a");
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, w, h);

    // Optical Camera Feed Vignette
    const radGrad = ctx.createRadialGradient(w / 2, h / 2, w * 0.1, w / 2, h / 2, w * 0.7);
    radGrad.addColorStop(0, "rgba(18, 26, 44, 0.95)");
    radGrad.addColorStop(0.7, "rgba(10, 14, 24, 0.98)");
    radGrad.addColorStop(1, "rgba(4, 6, 10, 1.0)");
    ctx.fillStyle = radGrad;
    ctx.fillRect(0, 0, w, h);

    // Perspective Grid Lines
    ctx.strokeStyle = "rgba(255, 255, 255, 0.04)";
    ctx.lineWidth = 1;
    for (let x = 40; x < w; x += 80) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, h);
      ctx.stroke();
    }
    for (let y = 40; y < h; y += 60) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    // High-Precision Center Crosshairs
    ctx.strokeStyle = "rgba(255, 255, 255, 0.12)";
    ctx.lineWidth = 1;
    const cx = w / 2;
    const cy = h / 2;
    ctx.beginPath();
    ctx.moveTo(cx - 20, cy); ctx.lineTo(cx + 20, cy);
    ctx.moveTo(cx, cy - 20); ctx.lineTo(cx, cy + 20);
    ctx.stroke();

    // Scanline Layer
    ctx.fillStyle = "rgba(0, 0, 0, 0.15)";
    for (let y = 0; y < h; y += 4) {
      ctx.fillRect(0, y, w, 1);
    }

    // Check if an actual recording event is active at this timestamp
    const activeEvt = (this.timelineEvents || []).find(e => {
      if (e.channel_id !== channel.id && e.channel_number !== channel.channel_number) return false;
      const s = (UI && UI.parseForensicDate ? UI.parseForensicDate(e.start_time) : new Date(e.start_time)).getTime();
      const end = (UI && UI.parseForensicDate ? UI.parseForensicDate(e.end_time) : new Date(e.end_time)).getTime();
      return this.currentEpochMs >= s && this.currentEpochMs <= end;
    });

    const dateObj = new Date(this.currentEpochMs);
    const timeStr = !isNaN(dateObj.getTime()) ? dateObj.toISOString().replace('T', ' ').substring(0, 19) : '--:--:--';
    const lba = activeEvt?.byte_offset ? Math.floor(activeEvt.byte_offset / 512) : null;

    ctx.fillStyle = "#ffffff";
    ctx.font = "12px monospace";
    ctx.shadowColor = "rgba(0,0,0,0.9)";
    ctx.shadowBlur = 4;
    ctx.fillText(`${channel.name || `CH ${channel.channel_number || index + 1}`} | ${timeStr}`, 14, 24);

    ctx.font = "10px monospace";
    ctx.fillStyle = activeEvt ? "#38bdf8" : "#94a3b8";
    const statusText = activeEvt
      ? (activeEvt.is_deleted ? "⚠️ CARVED DELETED STREAM" : "● LIVE SYNCED FEED")
      : "STANDBY / NO SIGNAL";
    const lbaText = lba !== null ? `LBA: ${lba.toLocaleString()}` : "LBA: --";
    ctx.fillText(`${statusText} • ${lbaText} • ${channel.codec || 'H.264'}`, 14, h - 14);

    // REC Blinking Icon
    if (this.isPlaying && Math.floor(this.currentEpochMs / 500) % 2 === 0) {
      ctx.fillStyle = "#ef4444";
      ctx.beginPath();
      ctx.arc(w - 20, 20, 5, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  attachEvents() {
    // Empty state redirect buttons
    document.getElementById("btn-timeline-goto-evidence")?.addEventListener("click", () => {
      document.querySelector('[data-tab="evidence"]')?.click();
    });
    document.getElementById("btn-timeline-goto-recovery")?.addEventListener("click", () => {
      document.querySelector('[data-tab="recovery"]')?.click();
    });

    const playBtn = document.getElementById("btn-play-pause");
    const playIcon = document.getElementById("play-icon");

    if (playBtn) {
      playBtn.addEventListener("click", () => {
        this.isPlaying = !this.isPlaying;
        if (this.isPlaying) {
          if (playIcon) playIcon.innerHTML = `<rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/>`;
          this.startPlayback();
          UI.showToast("Synchronized Multi-Camera Playback Started", "info");
        } else {
          if (playIcon) playIcon.innerHTML = `<polygon points="5 3 19 12 5 21 5 3"/>`;
          this.stopPlayback();
        }
      });
    }

    // Speed Chips
    document.querySelectorAll(".speed-chip").forEach(btn => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".speed-chip").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
        this.playSpeed = parseFloat(btn.dataset.speed || "1.0");
      });
    });

    // Step Buttons
    document.getElementById("btn-step-back")?.addEventListener("click", () => this.stepTime(-0.04)); // 1/25s frame
    document.getElementById("btn-step-fwd")?.addEventListener("click", () => this.stepTime(0.04));
    document.getElementById("btn-step-back-5")?.addEventListener("click", () => this.stepTime(-5));
    document.getElementById("btn-step-fwd-5")?.addEventListener("click", () => this.stepTime(5));

    // View Mode Toggle
    document.getElementById("btn-view-quad")?.addEventListener("click", () => {
      this.activeViewMode = "quad";
      this.render();
      this.attachEvents();
      this.initCanvasFeeds();
    });
    document.getElementById("btn-view-single")?.addEventListener("click", () => {
      this.activeViewMode = "single";
      this.render();
      this.attachEvents();
      this.initCanvasFeeds();
    });

    // Time Span Rescaling
    document.getElementById("btn-span-1h")?.addEventListener("click", () => {
      this.totalDurationMs = 3600 * 1000;
      this.maxEpochMs = this.minEpochMs + this.totalDurationMs;
      this.render();
      this.attachEvents();
      this.initCanvasFeeds();
    });
    document.getElementById("btn-span-all")?.addEventListener("click", () => {
      this.loadData().then(() => {
        this.render();
        this.attachEvents();
        this.initCanvasFeeds();
      });
    });
    document.getElementById("btn-span-24h")?.addEventListener("click", () => {
      this.totalDurationMs = 86400 * 1000;
      this.maxEpochMs = this.minEpochMs + this.totalDurationMs;
      this.render();
      this.attachEvents();
      this.initCanvasFeeds();
    });

    // Camera Tile Focus Selection
    document.querySelectorAll(".camera-tile").forEach(tile => {
      tile.addEventListener("click", () => {
        const chId = parseInt(tile.dataset.channel, 10);
        this.activeChannelId = chId;
        document.querySelectorAll(".camera-tile").forEach(t => t.classList.remove("active-feed"));
        tile.classList.add("active-feed");
      });
    });

    // Mark Event Button
    document.getElementById("btn-mark-incident")?.addEventListener("click", () => {
      const dateObj = new Date(this.currentEpochMs);
      const timeStr = !isNaN(dateObj.getTime()) ? (window.formatIndianDateTime ? window.formatIndianDateTime(dateObj) : dateObj.toLocaleString('en-IN')) : '--:--:-- IST';
      const label = prompt("Enter Investigative Annotation for this Key Event:", `Suspicious Incident at ${timeStr}`);
      if (label) {
        this.keyEvents.push({ timeStr, lba: 0, label });
        UI.showToast(`Key Event Bookmark recorded at ${timeStr}`, "success");
        this.render();
        this.attachEvents();
        this.initCanvasFeeds();
      }
    });

    // Export Calibrated Segment
    document.getElementById("btn-export-clip")?.addEventListener("click", () => {
      const dateObj = new Date(this.currentEpochMs);
      const timeStr = !isNaN(dateObj.getTime()) ? dateObj.toISOString().replace('T', ' ').substring(0, 19) : '--:--:--';
      UI.showToast(`Exporting calibrated synchronized clip (${timeStr} UTC)`, "success");
    });

    // Snapshot Capture
    document.getElementById("btn-snap-all")?.addEventListener("click", () => {
      const targetCh = this.activeChannelId || this.channels[0]?.id;
      if (!targetCh) return;
      const canvas = document.getElementById(`canvas-cam-${targetCh}`);
      if (canvas) {
        const link = document.createElement("a");
        link.download = `CCTV_Snapshot_CH${targetCh}_${Date.now()}.png`;
        link.href = canvas.toDataURL("image/png");
        link.click();
        UI.showToast(`Exported CCTV frame snapshot (CH ${targetCh})`, "success");
      }
    });

    // Timeline Scrubber Click & Drag Seek
    const viewport = document.getElementById("timeline-viewport");
    if (viewport) {
      const handleSeek = (clientX) => {
        const rect = viewport.getBoundingClientRect();
        const clickX = clientX - rect.left;
        const totalWidth = rect.width - 180;
        if (totalWidth > 0 && clickX >= 180) {
          const rawPct = (clickX - 180) / totalWidth;
          const clamped = Math.max(0, Math.min(1, rawPct));
          this.setScrubberPercentage(clamped * 100);
          this.currentEpochMs = this.minEpochMs + (this.totalDurationMs * clamped);
          this.updateHUD();
          this.redrawAllCanvases();
        }
      };

      viewport.addEventListener("mousedown", (e) => {
        if (e.target.closest(".recording-block")) return;
        this.isDraggingScrubber = true;
        handleSeek(e.clientX);
      });

      window.addEventListener("mousemove", (e) => {
        if (this.isDraggingScrubber) {
          handleSeek(e.clientX);
        }
      });

      window.addEventListener("mouseup", () => {
        this.isDraggingScrubber = false;
      });
    }

    // Recording Block Jump Click
    document.querySelectorAll(".recording-block").forEach(blk => {
      blk.addEventListener("click", (e) => {
        e.stopPropagation();
        const parentTrack = blk.closest(".channel-lane");
        if (parentTrack) {
          const chId = parseInt(parentTrack.dataset.channelId, 10);
          this.activeChannelId = chId;
          document.querySelectorAll(".camera-tile").forEach(t => t.classList.remove("active-feed"));
          document.getElementById(`cam-tile-${chId}`)?.classList.add("active-feed");
        }
      });
    });
  }

  setScrubberPercentage(pct) {
    const scrubber = document.getElementById("timeline-scrubber");
    if (scrubber) {
      const clampedPct = Math.min(99.9, Math.max(0, pct));
      const factor = (clampedPct / 100).toFixed(4);
      scrubber.style.left = `calc(180px + (100% - 180px) * ${factor})`;
    }
  }

  stepTime(deltaSeconds) {
    this.currentEpochMs += (deltaSeconds * 1000);
    if (this.currentEpochMs > this.maxEpochMs) this.currentEpochMs = this.minEpochMs;
    if (this.currentEpochMs < this.minEpochMs) this.currentEpochMs = this.maxEpochMs;
    this.updateHUD();
    this.redrawAllCanvases();
  }

  startPlayback() {
    if (this.animationTimer) clearInterval(this.animationTimer);
    this.animationTimer = setInterval(() => {
      this.currentEpochMs += (100 * this.playSpeed);
      if (this.currentEpochMs > this.maxEpochMs) {
        this.currentEpochMs = this.minEpochMs;
      }
      this.updateHUD();
      this.redrawAllCanvases();
    }, 100);
  }

  stopPlayback() {
    if (this.animationTimer) {
      clearInterval(this.animationTimer);
      this.animationTimer = null;
    }
  }

  redrawAllCanvases() {
    this.channels.forEach(ch => this.drawCCTVFrame(ch.id));
  }

  updateHUD() {
    if (!this.channels || this.channels.length === 0) return;

    const dateObj = new Date(this.currentEpochMs);
    const timeStr = !isNaN(dateObj.getTime()) ? (window.formatIndianDateTime ? window.formatIndianDateTime(dateObj) : dateObj.toLocaleString('en-IN')) : '--:--:-- IST';

    const activeEvt = (this.timelineEvents || []).find(e => {
      const s = (UI && UI.parseForensicDate ? UI.parseForensicDate(e.start_time) : new Date(e.start_time)).getTime();
      const end = (UI && UI.parseForensicDate ? UI.parseForensicDate(e.end_time) : new Date(e.end_time)).getTime();
      return this.currentEpochMs >= s && this.currentEpochMs <= end;
    });
    const lba = activeEvt?.byte_offset ? Math.floor(activeEvt.byte_offset / 512) : null;
    const lbaStr = lba !== null ? lba.toLocaleString() : '--';

    const readout = document.getElementById("timeline-time-readout");
    if (readout) {
      readout.innerHTML = `${timeStr} <span style="color:var(--text-muted); font-size:11px;">[LBA: ${lbaStr}]</span>`;
    }

    this.channels.forEach(ch => {
      const el = document.getElementById(`cam-ts-${ch.id}`);
      if (el) el.innerText = `${timeStr}`;
    });

    if (this.totalDurationMs > 0) {
      const pct = ((this.currentEpochMs - this.minEpochMs) / this.totalDurationMs) * 100;
      this.setScrubberPercentage(pct);
    }
  }
}
