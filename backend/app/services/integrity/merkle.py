"""
Forensic Integrity — 4KB Block-Level Merkle Tree & Cryptographic Inclusion Proofs
Builds a cryptographic Merkle tree across 4KB disk blocks, allowing lightweight
courtroom verification of extracted video chunks without re-hashing multi-terabyte drives.
"""
import math
import hashlib
import hmac
import re
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, BinaryIO
from pathlib import Path

BLOCK_SIZE_4KB: int = 4096
HEX_64_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


def is_valid_sha256_hex(val: Any) -> bool:
    """Checks if value is a valid 64-character hex SHA-256 string."""
    return isinstance(val, str) and bool(HEX_64_PATTERN.match(val))


def sha256_hash(data: bytes) -> str:
    """Computes SHA-256 hex digest of given bytes."""
    return hashlib.sha256(data).hexdigest()


def combine_hashes(left_hash: str, right_hash: str) -> str:
    """Combines two node hashes and hashes the concatenated result."""
    combined = (left_hash.lower() + right_hash.lower()).encode("utf-8")
    return hashlib.sha256(combined).hexdigest()


@dataclass
class MerkleInclusionProof:
    """Cryptographic proof of inclusion for a specific 4KB sector block in the master disk Merkle tree."""
    block_index: int
    block_offset_bytes: int
    block_sha256: str
    merkle_root: str
    audit_path: List[Dict[str, str]]  # List of {"position": "left"|"right", "hash": "<hex>"}
    total_blocks: int


@dataclass
class MerkleTree:
    """Complete in-memory Merkle Tree built from disk sector blocks."""
    block_size: int
    total_blocks: int
    leaves: List[str]
    levels: List[List[str]] = field(default_factory=list)
    root: str = ""

    def get_proof(self, block_index: int) -> MerkleInclusionProof:
        """Generates a cryptographic audit path / proof of inclusion for a leaf node."""
        if block_index < 0 or block_index >= self.total_blocks:
            raise IndexError(f"Block index {block_index} out of range [0, {self.total_blocks - 1}]")

        audit_path: List[Dict[str, str]] = []
        current_idx = block_index

        # Traverse levels from bottom to top (excluding root)
        for level in self.levels[:-1]:
            is_right_child = (current_idx % 2 == 1)
            sibling_idx = current_idx - 1 if is_right_child else current_idx + 1

            if sibling_idx < len(level):
                sibling_hash = level[sibling_idx]
                audit_path.append({
                    "position": "left" if is_right_child else "right",
                    "hash": sibling_hash,
                })
            else:
                # If odd number of nodes at this level, node is paired with itself
                audit_path.append({
                    "position": "right",
                    "hash": level[current_idx],
                })

            current_idx = current_idx // 2

        return MerkleInclusionProof(
            block_index=block_index,
            block_offset_bytes=block_index * self.block_size,
            block_sha256=self.leaves[block_index],
            merkle_root=self.root,
            audit_path=audit_path,
            total_blocks=self.total_blocks,
        )


def build_merkle_tree_from_stream(stream: BinaryIO, file_size: int, block_size: int = BLOCK_SIZE_4KB) -> MerkleTree:
    """
    Constructs a Merkle tree from a binary stream by streaming 4KB blocks.
    """
    stream.seek(0)
    leaves: List[str] = []

    bytes_read = 0
    while bytes_read < file_size:
        chunk = stream.read(block_size)
        if not chunk:
            break
        leaves.append(sha256_hash(chunk))
        bytes_read += len(chunk)

    if not leaves:
        empty_leaf = sha256_hash(b"")
        leaves.append(empty_leaf)

    # Build levels
    levels: List[List[str]] = [leaves]
    current_level = leaves

    while len(current_level) > 1:
        next_level: List[str] = []
        for i in range(0, len(current_level), 2):
            left = current_level[i]
            right = current_level[i + 1] if i + 1 < len(current_level) else left
            parent = combine_hashes(left, right)
            next_level.append(parent)
        levels.append(next_level)
        current_level = next_level

    root = current_level[0]

    return MerkleTree(
        block_size=block_size,
        total_blocks=len(leaves),
        leaves=leaves,
        levels=levels,
        root=root,
    )


def build_merkle_tree_from_file(file_path: str, block_size: int = BLOCK_SIZE_4KB) -> MerkleTree:
    """Builds a Merkle tree from a file path."""
    p = Path(file_path).resolve()
    if not p.exists():
        raise FileNotFoundError(f"Evidence file not found: {file_path}")

    file_size = p.stat().st_size
    with open(p, "rb") as f:
        return build_merkle_tree_from_stream(f, file_size, block_size=block_size)


def verify_hash_inclusion_proof(proof: MerkleInclusionProof) -> bool:
    """
    Mathematically validates a Merkle inclusion proof's audit path and leaf hash
    against its target Merkle root.
    Validates total_blocks, block_index range, depth, sibling directions, and hex integrity.
    """
    if not isinstance(proof, MerkleInclusionProof):
        return False

    # 1. Validate block counts and bounds
    if not isinstance(proof.total_blocks, int) or proof.total_blocks <= 0:
        return False
    if not isinstance(proof.block_index, int) or not (0 <= proof.block_index < proof.total_blocks):
        return False

    # 2. Validate block_sha256 and merkle_root hex format
    if not is_valid_sha256_hex(proof.block_sha256) or not is_valid_sha256_hex(proof.merkle_root):
        return False

    # 3. Derive expected proof depth consistent with tree construction
    expected_depth = 0 if proof.total_blocks == 1 else math.ceil(math.log2(proof.total_blocks))
    if not isinstance(proof.audit_path, list) or len(proof.audit_path) != expected_depth:
        return False

    # 4. Traverse and fold audit path, verifying sibling positions and hashes
    current_hash = proof.block_sha256.lower()
    curr_idx = proof.block_index

    for step in proof.audit_path:
        if not isinstance(step, dict):
            return False
        pos = step.get("position")
        sibling_hash = step.get("hash")

        if pos not in ("left", "right"):
            return False

        if not is_valid_sha256_hex(sibling_hash):
            return False

        # Verify sibling direction matches binary decomposition of block_index
        expected_pos = "left" if (curr_idx % 2 == 1) else "right"
        if pos != expected_pos:
            return False

        sibling_lower = sibling_hash.lower()
        if pos == "left":
            current_hash = combine_hashes(sibling_lower, current_hash)
        else:
            current_hash = combine_hashes(current_hash, sibling_lower)

        curr_idx = curr_idx // 2

    return hmac.compare_digest(current_hash, proof.merkle_root.lower())


def verify_inclusion_proof(block_bytes: bytes, proof: MerkleInclusionProof) -> bool:
    """
    Mathematically verifies that block_bytes exists within the target Merkle root
    using the provided cryptographic audit path.

    Returns:
        True if the reconstructed root matches proof.merkle_root, False otherwise.
    """
    if not isinstance(block_bytes, (bytes, bytearray)):
        return False

    computed_leaf_hash = sha256_hash(block_bytes)
    if not is_valid_sha256_hex(proof.block_sha256):
        return False
    if not hmac.compare_digest(computed_leaf_hash.lower(), proof.block_sha256.lower()):
        return False

    return verify_hash_inclusion_proof(proof)
