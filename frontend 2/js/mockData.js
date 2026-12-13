/**
 * Multi-Vendor DVR/NVR Forensic Analysis Tool
 * Clean Production Forensic State (No Junk/Mock AI Cases or Fake Footage)
 */

export const mockData = {
  currentUser: {
    name: "Forensic Examiner",
    badge: "FE-001",
    role: "Digital Forensic Video Examiner",
    agency: "Forensic Science Laboratory",
    station: "Forensic Workstation (Air-Gapped)",
    lastLogin: new Date().toISOString()
  },

  systemStats: {
    openCases: 0,
    evidenceItems: 0,
    hashIntegrityRate: "100%",
    activeParserJobs: 0,
    pendingReviews: 0,
    totalStorageProcessed: "0.00 GB",
    writeBlockerStatus: "ACTIVE (Hardware Read-Only)",
    engineVersion: "v2.0.0-RELEASE (BSA 2023 / Section 63 Compliant)"
  },

  cases: [],
  evidenceItems: [],
  channels: [],
  recordings: [],
  carvedFiles: [],
  aiDetections: [],
  auditLogs: [],
  reports: [],

  plugins: [
    {
      id: "plugin-dahua",
      name: "Dahua/CP Plus (DHFS/DHAV)",
      version: "2.0.0",
      signatures: ["0x44484653 (DHFS)", "0x44484156 (DHAV)", "0x4350504C (CPPL)"],
      status: "READY",
      features: ["DHFS Superblock v1-v4.1", "DHAV Container Demuxing", "PTS Drift Calibration", "G.711u Interleaved Audio"]
    },
    {
      id: "plugin-hikvision",
      name: "Hikvision (HIKFS/HKVS)",
      version: "2.0.0",
      signatures: ["0x48494B46 (HIKF)", "0x484B5653 (HKVS)", "0x49465335 (IFS5)"],
      status: "READY",
      features: ["HIKFS 2.0 Master Sector", "HKVS Frame Parsing", "Packed BCD Timestamps", "Multi-Track Demuxing"]
    },
    {
      id: "plugin-cpplus",
      name: "CP Plus OEM (CP-DHFS)",
      version: "2.0.0",
      signatures: ["0x4350504C (CPPL)", "0x44484653 (DHFS)"],
      status: "READY",
      features: ["CP Plus Orange/Indigo Series", "0xFE Deletion Carving", "Interleaved G.711a Audio"]
    },
    {
      id: "plugin-uniview",
      name: "Uniview/Hanwha (UNVFS/WST)",
      version: "2.0.0",
      signatures: ["0x554E5646 (UNVF)", "0x554E5653 (UNVS)", "0x57535431 (WST1)"],
      status: "READY",
      features: ["UNVFS Superblock Parsing", "WST1 Stream Extraction", "4K UHD H.265 Decoding", "PTS Reassembly"]
    },
    {
      id: "plugin-generic-nal",
      name: "Generic H.264/H.265 Stream Carver",
      version: "2.0.0",
      signatures: ["0x00000001 (Annex-B)", "0x000001"],
      status: "READY",
      features: ["SPS/PPS Parameter Repair", "Orphan NAL Synthesis", "64KB Sliding Overlap", ">350 MB/s Parallel Carving"]
    }
  ]
};

mockData.parsers = mockData.plugins;
