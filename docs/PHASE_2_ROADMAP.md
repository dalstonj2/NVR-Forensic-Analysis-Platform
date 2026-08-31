# Phase 2 Features & Enhancement Roadmap

This document captures upcoming features, enhancements, and extensions slated for **Phase 2** of the Multi-Vendor DVR/NVR Forensic Analysis Tool.

---

## 1. Advanced Vendor Parsers & File Systems
- [ ] Additional proprietary CCTV filesystem support (e.g., CP Plus proprietary variants, Uniview, Honeywell, Hanwha/Samsung Wisenet, TVT).
- [ ] Advanced fragmented frame reassembly algorithms for heavily corrupted or fragmented disks.
- [ ] Smart audio/metadata extraction (interleaved G.711 / AAC audio streams, PTZ coordinate metadata).

---

## 2. Forensic Analytics & Intelligence
- [ ] Automated video integrity & tamper detection (gap analysis in timestamp sequences, frame drop anomalies).
- [ ] Object / Motion carving: Indexing frames containing motion or specific targets (persons, vehicles) across channels.
- [ ] Cross-camera spatial-temporal correlation mapping.

---

## 3. UI/UX & Frontend Platform (Phase 2 Full Web Client)
- [ ] Interactive multi-grid synchronized video playback engine with timeline scrubbing.
- [ ] Visual disk sector / cluster map highlighting allocated vs. carved unallocated blocks.
- [ ] Interactive Chain of Custody & Audit trail visualizer.
- [ ] One-click Court-Ready Forensic PDF / HTML report generator with cryptographic hash verification proofs.

---

## 4. Performance & Scalability
- [ ] Multiprocessing & GPU-accelerated stream parsing and NAL unit carving for multi-terabyte disk images.
- [ ] Background job queue (Celery / Redis / RQ) with real-time WebSocket progress reporting for long-running disk parsing jobs.
- [ ] Direct read/write block device streaming (raw `/dev/sdX` disk parsing with read-only hardware write-blocker compatibility).

---

> *Note: New ideas and feature discussions will continue to be organized and updated in this document under Phase 2.*
