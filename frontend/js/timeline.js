/**
 * Multi-Vendor DVR/NVR Forensic Analysis Tool
 * Timeline Controller: Stacked Camera Lanes, Scrubber Drag, Time Ruler, and Quad-Player Synchronization
 */

import { mockData } from "./mockData.js";
import { UI } from "./ui.js";

export class ForensicTimeline {
  constructor(containerId) {
    this.container = document.getElementById(containerId);
    this.isPlaying = false;
    this.playSpeed = 1.0;
    this.currentTimeSeconds = 4800; // Relative offset in seconds (01:20:00)
    this.totalDurationSeconds = 7200; // 2 hours window
    this.baseEpoch = new Date("2026-08-22T01:00:00Z").getTime();
    this.animationTimer = null;

    this.init();
  }

  init() {
    if (!this.container) return;
    this.render();
    this.attachEvents();
  }

  render() {
    this.container.innerHTML = `
      <div class="timeline-layout">
        <!-- QUAD-CAMERA CCTV PREVIEW GRID -->
        <div class="player-grid-container" id="player-grid">
          ${mockData.channels.map(ch => `
            <div class="camera-tile ${ch.id === 2 ? 'active-feed' : ''}" data-channel="${ch.id}">
              <div class="camera-video-mock">
                <!-- CCTV Visual Placeholder -->
                <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="rgba(255,255,255,0.15)" stroke-width="1.5">
                  <path d="M23 7l-7 5 7 5V7z"/><rect x="1" y="5" width="15" height="14" rx="2" ry="2"/>
                </svg>

                <div class="cam-hud-top">
                  <span class="cam-title-tag">${ch.name}</span>
                  <span class="cam-live-indicator">
                    <span class="rec-pulse-dot"></span> REC SYNCD
                  </span>
                </div>

                <div class="cam-hud-bottom">
                  <span class="cam-ts-overlay" id="cam-ts-${ch.id}">2026-08-22 02:16:18 UTC</span>
                  <span class="cam-codec-info">${ch.codec} • ${ch.resolution} • ${ch.fps}fps</span>
                </div>
              </div>
            </div>
          `).join('')}
        </div>

        <!-- PLAYBACK CONTROLS -->
        <div class="player-controls-bar">
          <div class="playback-buttons-group">
            <button class="control-btn" id="btn-step-back" title="Step Back 1 Frame (1/25s)">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="19 20 9 12 19 4 19 20"/><line x1="5" y1="19" x2="5" y2="5"/></svg>
            </button>
            <button class="play-toggle-btn" id="btn-play-pause" title="Play/Pause Synchronized Playback">
              <svg id="play-icon" width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><polygon points="5 3 19 12 5 21 5 3"/></svg>
            </button>
            <button class="control-btn" id="btn-step-fwd" title="Step Forward 1 Frame">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 4 15 12 5 20 5 4"/><line x1="19" y1="5" x2="19" y2="19"/></svg>
            </button>
          </div>

          <div class="playback-time-readout" id="timeline-time-readout">
            UTC 2026-08-22 02:16:18.000 <span style="color:var(--text-muted); font-size:11px;">[LBA: 4,412,800]</span>
          </div>

          <div class="speed-selector-group">
            <span style="font-size:11px; color:var(--text-muted); padding-left:4px;">Speed:</span>
            <button class="speed-chip" data-speed="0.5">0.5x</button>
            <button class="speed-chip active" data-speed="1.0">1.0x</button>
            <button class="speed-chip" data-speed="2.0">2.0x</button>
            <button class="speed-chip" data-speed="4.0">4.0x</button>
          </div>

          <div style="display:flex; align-items:center; gap:8px;">
            <button class="btn btn-secondary btn-sm" id="btn-mark-incident">
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>
              Mark Key Event
            </button>
            <button class="btn btn-secondary btn-sm" id="btn-export-clip">
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
              Export Selected Segment
            </button>
          </div>
        </div>

        <!-- FORENSIC TIMELINE LANES & SCROLLER -->
        <div class="forensic-timeline-card">
          <div class="timeline-toolbar">
            <div class="timeline-legend">
              <span class="legend-item"><span class="legend-color-box continuous"></span> Continuous Video</span>
              <span class="legend-item"><span class="legend-color-box motion"></span> Motion / Key Event</span>
              <span class="legend-item"><span class="legend-color-box carved"></span> Recovered / Deleted Frame</span>
              <span class="legend-item"><span class="legend-color-box gap"></span> Unallocated / Power Cut</span>
            </div>

            <div style="display:flex; align-items:center; gap:6px;">
              <span style="font-size:11px; color:var(--text-muted);">Span:</span>
              <button class="btn btn-secondary btn-sm" style="padding:2px 8px;">1 Hour</button>
              <button class="btn btn-primary btn-sm" style="padding:2px 8px;">2 Hours (Incident)</button>
              <button class="btn btn-secondary btn-sm" style="padding:2px 8px;">24 Hours</button>
            </div>
          </div>

          <div class="timeline-viewport" id="timeline-viewport">
            <!-- Time Ruler -->
            <div class="time-ruler">
              <span class="ruler-tick" style="left: 180px;">01:00:00 UTC</span>
              <span class="ruler-tick" style="left: 32%;">01:20:00 UTC</span>
              <span class="ruler-tick" style="left: 50%;">01:40:00 UTC</span>
              <span class="ruler-tick" style="left: 68%;">02:00:00 UTC</span>
              <span class="ruler-tick" style="left: 85%;">02:20:00 UTC</span>
            </div>

            <!-- Stacked Camera Lanes -->
            <div class="channels-lanes-container" id="channels-container">
              ${mockData.channels.map(ch => `
                <div class="channel-lane" data-channel-id="${ch.id}">
                  <div class="channel-lane-header">
                    <span class="channel-lane-title">${ch.name}</span>
                    <span class="channel-lane-meta">${ch.codec} • ${ch.fps}fps</span>
                  </div>
                  <div class="channel-lane-track" id="track-ch-${ch.id}">
                    <!-- Dynamic Recording Blocks Rendered Here -->
                  </div>
                </div>
              `).join('')}

              <!-- Scrubber Line -->
              <div class="timeline-scrubber-cursor" id="timeline-scrubber" style="left: 64%;">
                <div class="scrubber-handle"></div>
              </div>
            </div>
          </div>
        </div>
      </div>
    `;

    this.renderRecordingBlocks();
  }

  renderRecordingBlocks() {
    // Populate realistic blocks on channel tracks
    // Ch 01 - Continuous
    const t1 = document.getElementById("track-ch-1");
    if (t1) {
      t1.innerHTML = `
        <div class="recording-block type-continuous" style="left: 0%; width: 55%;" title="Intact Stream: 01:00:00 - 02:00:00 UTC">
          01:00 - 02:00 (Intact High Profile)
        </div>
      `;
    }

    // Ch 02 - Vault Access (Has Continuous + Carved Deleted Incident Segment)
    const t2 = document.getElementById("track-ch-2");
    if (t2) {
      t2.innerHTML = `
        <div class="recording-block type-continuous" style="left: 12%; width: 48%;" title="Intact Stream: 01:15:00 - 02:14:30 UTC">
          01:15 - 02:14 (Active Index)
        </div>
        <div class="recording-block type-carved" style="left: 60.5%; width: 14%;" title="Carved Deleted Stream (0xFE DHAV): 02:14:31 - 02:22:15 UTC">
          ⚠️ CARVED DELETED (Intrusion 02:14 - 02:22)
        </div>
      `;
    }

    // Ch 03 - Cash Counting Room
    const t3 = document.getElementById("track-ch-3");
    if (t3) {
      t3.innerHTML = `
        <div class="recording-block type-continuous" style="left: 0%; width: 85%;" title="Intact Stream: 01:00:00 - 02:30:00 UTC">
          01:00 - 02:30 (4K HEVC Intact)
        </div>
        <div class="recording-block type-motion" style="left: 68%; width: 8%;" title="AI Motion Event: 02:24:05 UTC">
          ⚡ Motion
        </div>
      `;
    }

    // Ch 04 - Rear Loading Dock
    const t4 = document.getElementById("track-ch-4");
    if (t4) {
      t4.innerHTML = `
        <div class="recording-block type-carved" style="left: 62%; width: 12%;" title="Deep Carved H.264 Fragment: 02:18:00 - 02:26:45 UTC">
          ⚠️ CARVED (02:18 - 02:26 Loading Dock)
        </div>
      `;
    }
  }

  attachEvents() {
    const playBtn = document.getElementById("btn-play-pause");
    const playIcon = document.getElementById("play-icon");

    if (playBtn) {
      playBtn.addEventListener("click", () => {
        this.isPlaying = !this.isPlaying;
        if (this.isPlaying) {
          playIcon.innerHTML = `<rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/>`;
          this.startPlayback();
          UI.showToast("Synchronized Multi-Camera Playback Started", "info");
        } else {
          playIcon.innerHTML = `<polygon points="5 3 19 12 5 21 5 3"/>`;
          this.stopPlayback();
        }
      });
    }

    // Speed Selector Chips
    document.querySelectorAll(".speed-chip").forEach(btn => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".speed-chip").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
        this.playSpeed = parseFloat(btn.dataset.speed);
      });
    });

    // Step Controls
    document.getElementById("btn-step-back")?.addEventListener("click", () => {
      this.stepTime(-1);
    });
    document.getElementById("btn-step-fwd")?.addEventListener("click", () => {
      this.stepTime(1);
    });

    // Mark Event Button
    document.getElementById("btn-mark-incident")?.addEventListener("click", () => {
      UI.showToast("Investigative Event Marker added at 02:16:18 UTC", "success");
    });

    document.getElementById("btn-export-clip")?.addEventListener("click", () => {
      UI.showToast("Exporting calibrated multi-channel clip (Ch01-Ch04) to /exports/clip_0216.mp4", "success");
    });

    // Timeline Click Scrubber
    const viewport = document.getElementById("timeline-viewport");
    if (viewport) {
      viewport.addEventListener("click", (e) => {
        const rect = viewport.getBoundingClientRect();
        const clickX = e.clientX - rect.left;
        const totalWidth = rect.width - 180;
        if (clickX >= 180) {
          const pct = ((clickX - 180) / totalWidth);
          this.setScrubberPercentage(pct * 100);
        }
      });
    }
  }

  setScrubberPercentage(pct) {
    const scrubber = document.getElementById("timeline-scrubber");
    if (scrubber) {
      scrubber.style.left = `calc(180px + ${Math.min(99, Math.max(0, pct))}% * (100% - 180px) / 100)`;
    }
  }

  stepTime(deltaSeconds) {
    this.currentTimeSeconds += deltaSeconds;
    this.updateHUD();
  }

  startPlayback() {
    if (this.animationTimer) clearInterval(this.animationTimer);
    this.animationTimer = setInterval(() => {
      this.currentTimeSeconds += (0.5 * this.playSpeed);
      if (this.currentTimeSeconds > this.totalDurationSeconds) {
        this.currentTimeSeconds = 0;
      }
      this.updateHUD();
    }, 500);
  }

  stopPlayback() {
    if (this.animationTimer) {
      clearInterval(this.animationTimer);
      this.animationTimer = null;
    }
  }

  updateHUD() {
    const currentEpoch = this.baseEpoch + (this.currentTimeSeconds * 1000);
    const dateObj = new Date(currentEpoch);
    const timeStr = dateObj.toISOString().replace('T', ' ').substring(0, 19) + ' UTC';

    const readout = document.getElementById("timeline-time-readout");
    if (readout) {
      readout.innerHTML = `UTC ${timeStr} <span style="color:var(--text-muted); font-size:11px;">[LBA: ${4400000 + Math.floor(this.currentTimeSeconds * 30)}]</span>`;
    }

    mockData.channels.forEach(ch => {
      const el = document.getElementById(`cam-ts-${ch.id}`);
      if (el) el.innerText = timeStr;
    });

    const pct = (this.currentTimeSeconds / this.totalDurationSeconds) * 100;
    this.setScrubberPercentage(pct);
  }
}
