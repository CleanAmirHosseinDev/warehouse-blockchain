// SPDX-License-Identifier: MIT
pragma solidity >=0.8.26 <0.9.0;

/**
 * @title LeafHasher
 * @notice TEST/REFERENCE ONLY. Never deployed by scripts/deploy.js.
 *
 * Mirrors the authoritative .NET hashing from warehouse-management-server
 * (Reporting.App: SnapshotHasher.cs / SnapshotMerkleTree.cs):
 *   leaf   = sha256(0x00 || salt || canonicalRecord)
 *   parent = sha256(0x01 || left || right)   — ORDERED, non-commutative
 * Odd levels duplicate the final node as its own right sibling (off-chain).
 * Keccak is NOT used for any Merkle hashing. Salts are arguments here, so
 * this contract MUST NEVER be called on-chain with real salts or real
 * customer records.
 */
contract LeafHasher {
    bytes1 private constant LEAF_DOMAIN = 0x00;
    bytes1 private constant PARENT_DOMAIN = 0x01;

    /**
     * @notice SHA-256 leaf hash: sha256(0x00 || salt || canonicalRecord).
     * @param salt 32-byte per-record salt.
     * @param canonical the canonical record bytes (CanonicalRecordEncoder output).
     */
    function hashLeaf(bytes32 salt, bytes calldata canonical) public pure returns (bytes32) {
        return sha256(abi.encodePacked(LEAF_DOMAIN, salt, canonical));
    }

    /**
     * @notice Ordered parent hash: sha256(0x01 || left || right).
     */
    function hashParent(bytes32 left, bytes32 right) public pure returns (bytes32) {
        return sha256(abi.encodePacked(PARENT_DOMAIN, left, right));
    }

    /**
     * @notice Verifies an ordered SHA-256 proof (bottom-up steps, siblings
     *         never sorted, isLeft=true means the computed node is the left
     *         child) against the given root.
     */
    function verifyOrderedProof(
        bytes32 root,
        bytes32 leaf,
        bytes32[] calldata siblings,
        bool[] calldata isLeft
    ) external pure returns (bool) {
        if (siblings.length != isLeft.length) return false;
        bytes32 current = leaf;
        for (uint256 i = 0; i < siblings.length; i++) {
            current = isLeft[i] ? hashParent(current, siblings[i]) : hashParent(siblings[i], current);
        }
        return current == root;
    }
}
