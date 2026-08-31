/**
 * Multi-Vendor DVR/NVR Forensic Analysis Tool
 * Realistic Forensic Mock Dataset (Cases, Evidence, Parsers, Channels, Recordings, Carved Files, AI Review, Audit Trail, Reports)
 */

export const mockData = {
  currentUser: {
    name: "Det. Jonathan Miller",
    badge: "DF-4491",
    role: "Senior Forensic Video Examiner",
    agency: "Metropolitan Cyber & Digital Forensics Unit",
    station: "LAB-STATION-04 (Air-Gapped)",
    lastLogin: "2026-08-26 13:45:10 UTC"
  },

  systemStats: {
    openCases: 14,
    evidenceItems: 48,
    hashIntegrityRate: "100%",
    activeParserJobs: 2,
    pendingReviews: 9,
    totalStorageProcessed: "18.4 TB",
    writeBlockerStatus: "ACTIVE (Hardware Read-Only)",
    engineVersion: "v1.4.2-RELEASE (Kernel 6.8.0-45-forensic)"
  },

  cases: [
    {
      id: "CR-2026-08842",
      title: "Commercial Burglary - High Street Jewelry Vault",
      investigator: "Det. J. Miller (#4491)",
      agency: "Metropolitan Police - Cyber Crime Division",
      priority: "CRITICAL",
      status: "OPEN",
      incidentDate: "2026-08-22 02:15:00 UTC",
      createdDate: "2026-08-23 09:12:00 UTC",
      lastActivity: "2026-08-26 13:20:00 UTC",
      evidenceCount: 3,
      recoveredClips: 18,
      notes: "Seized 16-channel Dahua DHFS NVR. Power cord severed during robbery; file allocation table damaged. Deep sector carving required on unallocated clusters."
    },
    {
      id: "CR-2026-07914",
      title: "Hit-and-Run Investigation - Grand Avenue Intersection",
      investigator: "Insp. S. Chen (#3102)",
      agency: "Traffic Homicide & Forensic Collision Bureau",
      priority: "HIGH",
      status: "IN_REVIEW",
      incidentDate: "2026-08-19 21:40:12 UTC",
      createdDate: "2026-08-20 11:00:00 UTC",
      lastActivity: "2026-08-25 17:45:00 UTC",
      evidenceCount: 2,
      recoveredClips: 6,
      notes: "Hikvision 8-ch standalone DVR. Timestamps were drifting +14m 22s relative to atomic clock. Normalization applied to UTC."
    },
    {
      id: "CR-2026-06520",
      title: "Warehouse Arson & Unauthorized Entry",
      investigator: "Agent R. Vance (#8819)",
      agency: "State Fire Marshal Special Investigations",
      priority: "HIGH",
      status: "HASH_VERIFIED",
      incidentDate: "2026-08-14 03:00:00 UTC",
      createdDate: "2026-08-15 08:30:00 UTC",
      lastActivity: "2026-08-24 14:10:00 UTC",
      evidenceCount: 4,
      recoveredClips: 24,
      notes: "CP Plus 32-ch WFS DVR recovered from fire scene. Moderate heat warping; raw DD image acquired via hardware thermal write-blocker."
    },
    {
      id: "CR-2026-05118",
      title: "Corporate Espionage & Server Room Intrusion",
      investigator: "Det. J. Miller (#4491)",
      agency: "Federal Special Investigations Group",
      priority: "MEDIUM",
      status: "IN_REVIEW",
      incidentDate: "2026-08-02 23:18:40 UTC",
      createdDate: "2026-08-04 10:15:00 UTC",
      lastActivity: "2026-08-23 16:30:00 UTC",
      evidenceCount: 1,
      recoveredClips: 4,
      notes: "Uniview NVR with proprietary TS stream container. Manual stream demuxing verified."
    },
    {
      id: "CR-2026-04209",
      title: "Retail Armed Robbery - North Plaza",
      investigator: "Det. T. Martinez (#5521)",
      agency: "County Sheriff Forensic Unit",
      priority: "LOW",
      status: "CLOSED",
      incidentDate: "2026-07-28 19:10:00 UTC",
      createdDate: "2026-07-29 08:00:00 UTC",
      lastActivity: "2026-08-18 11:00:00 UTC",
      evidenceCount: 2,
      recoveredClips: 12,
      notes: "Final court-ready PDF report signed and entered into evidence vault. All hashes sealed."
    }
  ],

  evidenceItems: [
    {
      id: "EVID-2026-08842-HDD01",
      caseId: "CR-2026-08842",
      label: "Main Vault NVR Internal Storage Disk #1",
      evidenceType: "Forensic Disk Image (Raw/DD)",
      sourceMedia: "Seagate SkyHawk 4TB Surveillance SATA HDD (ST4000VX007)",
      serialNumber: "WDC-WD40PURZ-85AKKY0-SN982341",
      fileSize: "3,814,697,263,104 bytes (3.81 TB)",
      filePath: "/evidence_mount/read_only/CR-2026-08842/image_hdd01.dd",
      acquisitionDate: "2026-08-23 14:20:00 UTC",
      custodian: "Evidence Tech K. Patel (Metropolitan Vault)",
      status: "PARSED",
      integrityStatus: "VERIFIED",
      md5: "7f8b9e1c0d4a5b6c7d8e9f0a1b2c3d4e",
      sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      reverifiedSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      lastVerified: "2026-08-26 11:15:00 UTC",
      deviceInfo: {
        vendor: "Dahua Technology Ltd (OEM: CP Plus)",
        model: "NVR5216-16P-4KS2E",
        firmware: "V4.001.0000000.1.R.20240918",
        filesystem: "DHFS v4.1 (Proprietary Non-Standard)",
        signature: "0x44 0x48 0x46 0x53 (DHFS Superblock)",
        confidence: "98%",
        totalSectors: "7,814,037,168",
        sectorSize: 512,
        channelsDetected: 8,
        activeStreams: 142,
        carvedDeletedFrames: 418
      },
      derivedArtifacts: [
        { type: "Extracted Clip", id: "EXT-001", name: "Ch01_20260822_020000_VaultFront.mp4", size: "482 MB", sha256: "a1c2e3f4b5d6..." },
        { type: "Extracted Clip", id: "EXT-002", name: "Ch02_20260822_020000_VaultDoor.mp4", size: "512 MB", sha256: "b2c3d4e5f6a1..." },
        { type: "Carved Fragment", id: "CARV-019", name: "Recovered_Ch02_IntruderEntry_Unallocated_LBA1489200.mp4", size: "64.8 MB", sha256: "9f8e7d6c5b4a..." },
        { type: "Metadata Export", id: "META-001", name: "DHFS_FrameIndex_Catalog_Table.json", size: "4.2 MB", sha256: "112233445566..." },
        { type: "Report", id: "REP-08842-1", name: "Forensic_Examination_Report_CR202608842_v1.pdf", size: "12.4 MB", sha256: "ffeeddccbbaa..." }
      ]
    },
    {
      id: "EVID-2026-07914-USB01",
      caseId: "CR-2026-07914",
      label: "Traffic Camera Backup Dump (E01 Expert Witness Image)",
      evidenceType: "Forensic Disk Image (E01)",
      sourceMedia: "Western Digital Purple 2TB (WD20PURZ)",
      serialNumber: "WD-WCC4M2UX7KL8",
      fileSize: "1,953,525,168,000 bytes (1.95 TB)",
      filePath: "/evidence_mount/read_only/CR-2026-07914/evidence.E01",
      acquisitionDate: "2026-08-20 12:45:00 UTC",
      custodian: "Insp. S. Chen (#3102)",
      status: "PARSED",
      integrityStatus: "VERIFIED",
      md5: "4c5b6a7d8e9f0123456789abcdef0123",
      sha256: "9876543210abcdef0123456789abcdef9876543210abcdef0123456789abcdef",
      reverifiedSha256: "9876543210abcdef0123456789abcdef9876543210abcdef0123456789abcdef",
      lastVerified: "2026-08-25 16:30:00 UTC",
      deviceInfo: {
        vendor: "Hikvision Digital Technology",
        model: "DS-7608NI-K2 / 8P",
        firmware: "V3.4.108 build 230715",
        filesystem: "HIKFS / IFS v2.0",
        signature: "0x48 0x49 0x4B 0x46 (HIKF Superblock)",
        confidence: "96%",
        totalSectors: "3,907,029,168",
        sectorSize: 512,
        channelsDetected: 4,
        activeStreams: 88,
        carvedDeletedFrames: 124
      }
    }
  ],

  parsers: [
    {
      id: "PARSER-DAHUA-DHFS",
      name: "Dahua / CP Plus (DHFS/DHAV) Parser",
      version: "v1.4.2",
      vendorFamily: ["Dahua Technology", "CP Plus", "MaxxDVR", "Amcrest"],
      supportedFilesystems: ["DHFS v3", "DHFS v4.1", "DHAV Container", "WFS"],
      status: "PRODUCTION_VERIFIED",
      canCarveDeleted: true,
      lastExecution: "2026-08-26 13:10:00 UTC",
      features: [
        "Sector 0 Superblock & Partition Table Identification",
        "DHAV Frame Header Walking (0x44484156)",
        "Dahua 32-bit Packed Bitfield Timestamp Decoding",
        "Deleted Cluster Carving (0xFE Marker Scan)",
        "H.264 / H.265 Stream Demuxing without re-encoding",
        "Audio G.711 / PCM Stream Separation"
      ]
    },
    {
      id: "PARSER-HIKVISION-HIKFS",
      name: "Hikvision (HIKFS/IFS) Parser",
      version: "v1.3.8",
      vendorFamily: ["Hikvision", "Ezviz", "HiLook", "Annke OEM"],
      supportedFilesystems: ["HIKFS v1.0", "HIKFS v2.0", "IFS5", "HKVS Packets"],
      status: "PRODUCTION_VERIFIED",
      canCarveDeleted: true,
      lastExecution: "2026-08-25 15:45:00 UTC",
      features: [
        "HIKF Superblock (0x48494B46) & Cluster Map Scan",
        "HKVS Packet Header Ingestion (0x484B5653)",
        "Proprietary BCD / UNIX Epoch Timestamp Normalization",
        "Unindexed Sector Recovery (0xFF Deletion Flag)",
        "MPEG-PS Container Extraction"
      ]
    },
    {
      id: "PARSER-GENERIC-NAL",
      name: "Generic Deep H.264/H.265 NAL Unit Carver",
      version: "v2.0.1",
      vendorFamily: ["Universal / All Surveillance Platforms", "Unformatted Dumps"],
      supportedFilesystems: ["Raw Disk Sectors", "Slack Space", "Corrupted FAT/EXT/Proprietary"],
      status: "PRODUCTION_VERIFIED",
      canCarveDeleted: true,
      lastExecution: "2026-08-26 11:30:00 UTC",
      features: [
        "Bitstream scanning for 0x00000001 / 0x000001 NAL start codes",
        "SPS (0x67/0x27) & PPS (0x68/0x28) Parameter Set Validation",
        "IDR Keyframe Assembly & GOP Boundary Reconstruction",
        "Fragment Re-stitching using slice header frame numbers"
      ]
    }
  ],

  channels: [
    { id: 1, number: 1, name: "Ch 01 - Main Entrance & Outer Gate", codec: "H.264 High Profile", resolution: "2560x1440 (2K)", fps: 30, color: "#8b5cf6" },
    { id: 2, number: 2, name: "Ch 02 - Vault Access Corridor & Door", codec: "H.264 High Profile", resolution: "1920x1080 (1080p)", fps: 25, color: "#3b82f6" },
    { id: 3, number: 3, name: "Ch 03 - Cash Counting Room & Safe", codec: "H.265 Main", resolution: "3840x2160 (4K)", fps: 25, color: "#10b981" },
    { id: 4, number: 4, name: "Ch 04 - Rear Loading Dock & Fire Exit", codec: "H.264 Baseline", resolution: "1920x1080 (1080p)", fps: 20, color: "#f59e0b" }
  ],

  recordings: [
    {
      id: "REC-00101",
      channelId: 1,
      channelName: "Ch 01 - Main Entrance",
      originalDvrTime: "2026-08-22 01:00:00 (Local BCD)",
      normalizedUtcTime: "2026-08-22 01:00:00 UTC",
      endTime: "2026-08-22 02:00:00 UTC",
      duration: "01:00:00 (3600.0s)",
      durationSeconds: 3600,
      codec: "H.264",
      resolution: "2560x1440",
      fps: 30,
      sizeBytes: "1,240,892,100 (1.24 GB)",
      sectorStart: 2048,
      sectorCount: 2423617,
      status: "INTACT",
      isDeleted: false,
      validation: "VALIDATED_OK",
      sha256: "8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f",
      gopStructure: "M=3, N=30 (IDR interval 1.0s)"
    },
    {
      id: "REC-00102",
      channelId: 2,
      channelName: "Ch 02 - Vault Access Corridor",
      originalDvrTime: "2026-08-22 01:15:00 (Local BCD)",
      normalizedUtcTime: "2026-08-22 01:15:00 UTC",
      endTime: "2026-08-22 02:14:30 UTC",
      duration: "00:59:30 (3570.0s)",
      durationSeconds: 3570,
      codec: "H.264",
      resolution: "1920x1080",
      fps: 25,
      sizeBytes: "980,114,200 (980 MB)",
      sectorStart: 2425665,
      sectorCount: 1914285,
      status: "INTACT",
      isDeleted: false,
      validation: "VALIDATED_OK",
      sha256: "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b",
      gopStructure: "M=3, N=25 (IDR interval 1.0s)"
    },
    {
      id: "REC-00103-DEL",
      channelId: 2,
      channelName: "Ch 02 - Vault Access Corridor",
      originalDvrTime: "2026-08-22 02:14:31 (Recovered Timestamp)",
      normalizedUtcTime: "2026-08-22 02:14:31 UTC",
      endTime: "2026-08-22 02:22:15 UTC",
      duration: "00:07:44 (464.0s)",
      durationSeconds: 464,
      codec: "H.264",
      resolution: "1920x1080",
      fps: 25,
      sizeBytes: "68,452,000 (68.4 MB)",
      sectorStart: 4339950,
      sectorCount: 133695,
      status: "CARVED_DELETED",
      isDeleted: true,
      validation: "REQUIRES_REVIEW",
      sha256: "9f8e7d6c5b4a39281706f5e4d3c2b1a09876543210fedcba9876543210fedcba",
      gopStructure: "Recovered via DHAV Sector Carver (0xFE Flagged Clusters)"
    },
    {
      id: "REC-00104",
      channelId: 3,
      channelName: "Ch 03 - Cash Counting Room",
      originalDvrTime: "2026-08-22 01:00:00 (Local BCD)",
      normalizedUtcTime: "2026-08-22 01:00:00 UTC",
      endTime: "2026-08-22 02:30:00 UTC",
      duration: "01:30:00 (5400.0s)",
      durationSeconds: 5400,
      codec: "H.265",
      resolution: "3840x2160",
      fps: 25,
      sizeBytes: "2,410,230,000 (2.41 GB)",
      sectorStart: 4473645,
      sectorCount: 4707480,
      status: "INTACT",
      isDeleted: false,
      validation: "VALIDATED_OK",
      sha256: "44556677889900aabbccddeeff11223344556677889900aabbccddeeff112233",
      gopStructure: "VPS/SPS/PPS Validated (HEVC Keyframes)"
    },
    {
      id: "REC-00105-DEL",
      channelId: 4,
      channelName: "Ch 04 - Rear Loading Dock",
      originalDvrTime: "2026-08-22 02:18:00 (Deep Carved)",
      normalizedUtcTime: "2026-08-22 02:18:00 UTC",
      endTime: "2026-08-22 02:26:45 UTC",
      duration: "00:08:45 (525.0s)",
      durationSeconds: 525,
      codec: "H.264",
      resolution: "1920x1080",
      fps: 20,
      sizeBytes: "44,120,400 (44.1 MB)",
      sectorStart: 9181125,
      sectorCount: 86172,
      status: "CARVED_DELETED",
      isDeleted: true,
      validation: "REQUIRES_REVIEW",
      sha256: "bbccddee11223344556677889900aabbccddeeff11223344556677889900aabb",
      gopStructure: "Carved from unallocated slack space (SPS: 0x67, PPS: 0x68)"
    }
  ],

  recoveryCandidates: [
    {
      candidateId: "CARVE-08842-019",
      sourceImage: "image_hdd01.dd",
      sectorRange: "LBA 4,339,950 — 4,473,644",
      signature: "0x44 0x48 0x41 0x56 (DHAV 0xFE Deletion Flag)",
      method: "DHAV_CLUSTER_CARVER",
      confidence: "94%",
      channelInferred: "Ch 02 (Vault Access Corridor)",
      startTime: "2026-08-22 02:14:31 UTC",
      endTime: "2026-08-22 02:22:15 UTC",
      fileSize: "68.4 MB",
      sha256: "9f8e7d6c5b4a39281706f5e4d3c2b1a09876543210fedcba9876543210fedcba",
      examinerDecision: "PENDING_REVIEW",
      notes: "Suspect seen disabling camera wire at 02:21:40 UTC. Frame headers intact with partial footer truncation."
    },
    {
      candidateId: "CARVE-08842-020",
      sourceImage: "image_hdd01.dd",
      sectorRange: "LBA 9,181,125 — 9,267,297",
      signature: "0x00 0x00 0x00 0x01 0x67 (H.264 SPS/PPS Header)",
      method: "RAW_NAL_BITSTREAM_SCAN",
      confidence: "88%",
      channelInferred: "Ch 04 (Rear Loading Dock)",
      startTime: "2026-08-22 02:18:00 UTC",
      endTime: "2026-08-22 02:26:45 UTC",
      fileSize: "44.1 MB",
      sha256: "bbccddee11223344556677889900aabbccddeeff11223344556677889900aabb",
      examinerDecision: "ACCEPTED_AS_EVIDENCE",
      notes: "Dark grey van (Plate: 7XYZ892) backing into dock. Confirmed by Det. Miller."
    },
    {
      candidateId: "CARVE-08842-021",
      sourceImage: "image_hdd01.dd",
      sectorRange: "LBA 12,400,100 — 12,410,200",
      signature: "0x44 0x48 0x41 0x56 (Corrupted Timestamp)",
      method: "HEADER_WALKER",
      confidence: "42%",
      channelInferred: "Unknown / Mixed",
      startTime: "2026-08-19 11:20:00 UTC (Inconsistent)",
      endTime: "2026-08-19 11:22:00 UTC",
      fileSize: "5.1 MB",
      sha256: "3344556677889900112233445566778899001122334455667788990011223344",
      examinerDecision: "REJECTED_FALSE_POSITIVE",
      notes: "Overwritten circular buffer remnant from prior week. Out of incident scope."
    }
  ],

  aiAssistedEvents: [
    {
      id: "AI-EV-001",
      eventType: "Person Detected",
      category: "INTRUSION_ANOMALY",
      channelNumber: 2,
      channelName: "Ch 02 - Vault Access Corridor",
      timestampUtc: "2026-08-22 02:16:18 UTC",
      confidenceScore: "96.4%",
      modelVersion: "SurveillanceAnalytics-YOLOv8 v2.4 (Fine-Tuned CCTV)",
      boundingBox: "[x: 420, y: 180, w: 210, h: 540]",
      status: "EXAMINER_CONFIRMED",
      examinerNote: "Individual in dark tactical gear with crowbar approaching secondary vault lock.",
      reviewedBy: "Det. J. Miller (#4491)",
      reviewedAt: "2026-08-24 10:14:00 UTC"
    },
    {
      id: "AI-EV-002",
      eventType: "Vehicle Detected",
      category: "PERIMETER_ANOMALY",
      channelNumber: 4,
      channelName: "Ch 04 - Rear Loading Dock",
      timestampUtc: "2026-08-22 02:18:42 UTC",
      confidenceScore: "93.1%",
      modelVersion: "SurveillanceAnalytics-YOLOv8 v2.4 (Fine-Tuned CCTV)",
      boundingBox: "[x: 610, y: 340, w: 720, h: 460]",
      status: "EXAMINER_CONFIRMED",
      examinerNote: "Commercial cargo van without headlights backing into loading dock during closure hours.",
      reviewedBy: "Det. J. Miller (#4491)",
      reviewedAt: "2026-08-24 10:20:00 UTC"
    },
    {
      id: "AI-EV-003",
      eventType: "Motion Anomaly / Sudden Darkness",
      category: "TAMPER_WARNING",
      channelNumber: 2,
      channelName: "Ch 02 - Vault Access Corridor",
      timestampUtc: "2026-08-22 02:21:40 UTC",
      confidenceScore: "98.8%",
      modelVersion: "TamperGuard Frame-Delta Analyzer v1.2",
      boundingBox: "FULL_FRAME [Delta: 94.2%]",
      status: "EXAMINER_CONFIRMED",
      examinerNote: "Camera signal severed; abrupt transition to noise followed by unallocated sector break.",
      reviewedBy: "Det. J. Miller (#4491)",
      reviewedAt: "2026-08-24 10:25:00 UTC"
    },
    {
      id: "AI-EV-004",
      eventType: "Object Detection (Tool Bag)",
      category: "ARTIFACT_STAGED",
      channelNumber: 3,
      channelName: "Ch 03 - Cash Counting Room",
      timestampUtc: "2026-08-22 02:24:05 UTC",
      confidenceScore: "78.5%",
      modelVersion: "SurveillanceAnalytics-YOLOv8 v2.4 (Fine-Tuned CCTV)",
      boundingBox: "[x: 880, y: 620, w: 180, h: 140]",
      status: "UNREVIEWED",
      examinerNote: "",
      reviewedBy: null,
      reviewedAt: null
    }
  ],

  auditLogs: [
    {
      id: "AUD-10098",
      timestamp: "2026-08-26 13:20:00 UTC",
      actor: "Det. J. Miller (#4491)",
      action: "REPORT_COMPILED",
      caseRef: "CR-2026-08842",
      evidenceRef: "EVID-2026-08842-HDD01",
      details: "Compiled court-ready evidentiary package (v1.2) with SHA-256 seal.",
      integrityChain: "SEALED_VALID",
      ipAddress: "10.240.12.14 (VLAN-FORENSIC-ISOLATED)"
    },
    {
      id: "AUD-10097",
      timestamp: "2026-08-26 11:15:00 UTC",
      actor: "System Forensic Service",
      action: "HASH_REVERIFIED",
      caseRef: "CR-2026-08842",
      evidenceRef: "EVID-2026-08842-HDD01",
      details: "Automated integrity check: SHA-256 matched acquisition checksum (3.81 TB in 4m 12s).",
      integrityChain: "SEALED_VALID",
      ipAddress: "127.0.0.1 (Local Core)"
    },
    {
      id: "AUD-10096",
      timestamp: "2026-08-24 16:40:00 UTC",
      actor: "Det. J. Miller (#4491)",
      action: "CARVED_FILE_ACCEPTED",
      caseRef: "CR-2026-08842",
      evidenceRef: "EVID-2026-08842-HDD01",
      details: "Accepted CARVE-08842-020 (Rear Loading Dock 02:18 UTC) into primary evidence index.",
      integrityChain: "SEALED_VALID",
      ipAddress: "10.240.12.14"
    },
    {
      id: "AUD-10095",
      timestamp: "2026-08-23 15:30:00 UTC",
      actor: "System Parser Engine",
      action: "DEEP_PARSER_COMPLETED",
      caseRef: "CR-2026-08842",
      evidenceRef: "EVID-2026-08842-HDD01",
      details: "Dahua DHFS Parser completed: 8 channels, 142 active streams, 3 carved candidates.",
      integrityChain: "SEALED_VALID",
      ipAddress: "127.0.0.1"
    },
    {
      id: "AUD-10094",
      timestamp: "2026-08-23 14:20:00 UTC",
      actor: "Evidence Tech K. Patel",
      action: "EVIDENCE_INGESTED",
      caseRef: "CR-2026-08842",
      evidenceRef: "EVID-2026-08842-HDD01",
      details: "Physical disk mounted under hardware write-blocker (Tableau T8u). SHA-256 computed.",
      integrityChain: "SEALED_VALID",
      ipAddress: "10.240.12.2"
    },
    {
      id: "AUD-10093",
      timestamp: "2026-08-23 09:12:00 UTC",
      actor: "Det. J. Miller (#4491)",
      action: "CASE_INITIALIZED",
      caseRef: "CR-2026-08842",
      evidenceRef: "N/A",
      details: "Initialized Case CR-2026-08842 for High Street Jewelry Vault Burglary investigation.",
      integrityChain: "SEALED_VALID",
      ipAddress: "10.240.12.14"
    }
  ],

  reports: [
    {
      id: "REP-08842-v1.2",
      caseId: "CR-2026-08842",
      title: "Comprehensive Digital Forensic Surveillance Examination Report",
      generatedDate: "2026-08-26 13:20:00 UTC",
      generatedBy: "Det. J. Miller (#4491)",
      format: "PDF (Court-Ready Standards ISO/IEC 27037)",
      fileSize: "14.2 MB",
      sha256: "4c5b6a7d8e9f0123456789abcdef01234c5b6a7d8e9f0123456789abcdef0123",
      status: "SIGNED_AND_SEALED",
      sectionsIncluded: [
        "Executive Summary & Incident Metadata",
        "Evidence Custody & Hardware Write-Block Log",
        "Cryptographic Hash Integrity Verification (MD5 & SHA-256)",
        "Dahua DHFS Filesystem & Superblock Analysis",
        "Multi-Camera Synchronized Timeline (Ch 01-04)",
        "Unallocated Cluster Carving & Frame Reconstruction Findings",
        "Assisted Event Review Examiner Determinations",
        "Complete Immutable Audit Trail Ledger"
      ]
    },
    {
      id: "REP-08842-RAW-HTML",
      caseId: "CR-2026-08842",
      title: "Interactive Standalone Forensic Audit Dossier",
      generatedDate: "2026-08-26 13:25:00 UTC",
      generatedBy: "Det. J. Miller (#4491)",
      format: "HTML (Self-Contained Offline Archive)",
      fileSize: "6.8 MB",
      sha256: "9876543210abcdef9876543210abcdef9876543210abcdef9876543210abcdef",
      status: "READY",
      sectionsIncluded: ["All Modules + Embedded Frame Hex Snippets"]
    }
  ]
};
