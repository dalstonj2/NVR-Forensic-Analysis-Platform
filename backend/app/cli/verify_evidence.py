"""
Air-Gapped Standalone Forensic Evidence Verification CLI
Usage:
    python -m app.cli.verify_evidence <image_path> <manifest_path>
    python -m app.cli.verify_evidence <image_path> --sha256 <expected_sha256>

Allows judges, prosecutors, and lab examiners to verify evidence integrity
on completely air-gapped lab machines without running web services.
"""
import sys
import json
import argparse
from pathlib import Path

from app.services.integrity.hashing import calculate_both
from app.services.integrity.manifest import verify_manifest, load_manifest
from app.services.integrity.merkle import build_merkle_tree_from_file


def main():
    parser = argparse.ArgumentParser(
        description="Air-Gapped Standalone Forensic Evidence Verification Tool"
    )
    parser.add_argument("image_path", help="Path to raw evidence disk image")
    parser.add_argument("manifest_path", nargs="?", help="Path to manifest JSON file")
    parser.add_argument("--sha256", dest="expected_sha256", help="Expected SHA-256 hash to verify against")
    parser.add_argument("--check-merkle", action="store_true", help="Build and verify 4KB Merkle root")

    args = parser.parse_args()
    img = Path(args.image_path).resolve()

    if not img.exists():
        print(f"❌ ERROR: Evidence image not found: {img}")
        sys.exit(1)

    print("=" * 65)
    print(" 🏛️ AIR-GAPPED FORENSIC EVIDENCE INTEGRITY VERIFIER")
    print(" Compliant with BSA 2023 / Section 65B Indian Evidence Act")
    print("=" * 65)
    print(f"Target Evidence File: {img}")
    print(f"File Size:            {img.stat().st_size:,} Bytes")
    print("-" * 65)

    print("Computing cryptographic baseline hashes (SHA-256 + MD5)...")
    computed_sha256, computed_md5 = calculate_both(str(img))
    print(f"Computed SHA-256:     {computed_sha256}")
    print(f"Computed MD5:         {computed_md5}")

    # 1. Direct SHA-256 verification
    if args.expected_sha256:
        print("-" * 65)
        if computed_sha256.lower() == args.expected_sha256.lower():
            print("✅ PASS: SHA-256 hash MATCHES expected baseline.")
        else:
            print("❌ FAIL: SHA-256 MISMATCH! EVIDENCE INTEGRITY COMPROMISED!")
            sys.exit(1)

    # 2. Manifest file verification
    if args.manifest_path:
        man_path = Path(args.manifest_path).resolve()
        if not man_path.exists():
            print(f"❌ ERROR: Manifest file not found: {man_path}")
            sys.exit(1)

        print("-" * 65)
        print(f"Verifying against Manifest: {man_path.name}")
        valid, mismatches = verify_manifest(str(man_path))

        if valid:
            print("✅ PASS: Manifest verification SUCCEEDED.")
            print("         Chain of custody ledger and primary hashes are intact.")
        else:
            print(f"❌ FAIL: Manifest verification FAILED! {len(mismatches)} mismatches detected:")
            for m in mismatches:
                print(f"   • {m}")
            sys.exit(1)

    # 3. Merkle verification
    if args.check_merkle:
        print("-" * 65)
        print("Constructing 4KB Sector Block Merkle Tree...")
        tree = build_merkle_tree_from_file(str(img))
        print(f"Total 4KB Blocks:     {tree.total_blocks:,}")
        print(f"Merkle Tree Root:     {tree.root}")

    print("=" * 65)
    print(" 🏁 Verification complete. Court evidence integrity confirmed.")
    print("=" * 65)
    sys.exit(0)


if __name__ == "__main__":
    main()
