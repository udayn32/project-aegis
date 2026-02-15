"""
Project Aegis - Merkle Tree Logger
Cryptographic integrity verification for forensic chain of custody.
"""

import hashlib
from typing import Optional


class MerkleTree:
    """
    Implements a binary Merkle Tree for tamper-evident log storage.

    Each log entry is hashed. Hashes are paired and recursively hashed
    to produce a Root Hash that represents the entire dataset.
    Any modification to a single entry changes the root hash.
    """

    def __init__(self, hash_algo: str = "sha256"):
        self.hash_algo = hash_algo
        self.leaves: list[str] = []
        self.tree: list[list[str]] = []
        self._root: Optional[str] = None

    def add_leaf(self, data: str) -> str:
        """Hash a data entry and add it as a leaf node."""
        leaf_hash = self._hash(data)
        self.leaves.append(leaf_hash)
        self._root = None  # Invalidate cached root
        return leaf_hash

    def add_leaves_batch(self, data_list: list[str]) -> list[str]:
        """Add multiple leaves efficiently."""
        hashes = []
        for data in data_list:
            h = self._hash(data)
            self.leaves.append(h)
            hashes.append(h)
        self._root = None
        return hashes

    def build_tree(self) -> str:
        """Build the complete Merkle tree and return the root hash."""
        if not self.leaves:
            return self._hash("")

        # Start with leaf hashes
        current_level = self.leaves.copy()
        self.tree = [current_level.copy()]

        while len(current_level) > 1:
            next_level = []
            for i in range(0, len(current_level), 2):
                left = current_level[i]
                # If odd number of nodes, duplicate the last one
                right = current_level[i + 1] if i + 1 < len(current_level) else left
                parent = self._hash(left + right)
                next_level.append(parent)
            current_level = next_level
            self.tree.append(current_level.copy())

        self._root = current_level[0]
        return self._root

    @property
    def root(self) -> str:
        """Get the Merkle root hash."""
        if self._root is None:
            self.build_tree()
        return self._root

    def verify_leaf(self, leaf_index: int, data: str) -> bool:
        """Verify that a specific leaf matches the expected data."""
        if leaf_index >= len(self.leaves):
            return False
        expected_hash = self._hash(data)
        return self.leaves[leaf_index] == expected_hash

    def get_proof(self, leaf_index: int) -> list[dict]:
        """
        Get the Merkle proof (authentication path) for a specific leaf.
        This proof can verify a leaf's membership without the full tree.
        """
        if not self.tree:
            self.build_tree()

        proof = []
        index = leaf_index

        for level in range(len(self.tree) - 1):
            level_nodes = self.tree[level]
            is_right = index % 2 == 1

            if is_right:
                sibling_index = index - 1
            else:
                sibling_index = index + 1 if index + 1 < len(level_nodes) else index

            proof.append({
                "hash": level_nodes[sibling_index],
                "position": "left" if is_right else "right",
            })

            index = index // 2

        return proof

    def verify_proof(self, leaf_hash: str, proof: list[dict], root: str) -> bool:
        """Verify a Merkle proof against a known root hash."""
        current = leaf_hash
        for step in proof:
            sibling = step["hash"]
            if step["position"] == "left":
                current = self._hash(sibling + current)
            else:
                current = self._hash(current + sibling)
        return current == root

    def get_summary(self) -> dict:
        """Get a summary of the Merkle tree state."""
        return {
            "total_leaves": len(self.leaves),
            "tree_depth": len(self.tree) if self.tree else 0,
            "root_hash": self.root if self.leaves else None,
            "hash_algorithm": self.hash_algo,
        }

    def _hash(self, data: str) -> str:
        """Hash data using the configured algorithm."""
        h = hashlib.new(self.hash_algo)
        h.update(data.encode("utf-8"))
        return h.hexdigest()


# Global Merkle tree instance for the current session
session_merkle_tree = MerkleTree()
