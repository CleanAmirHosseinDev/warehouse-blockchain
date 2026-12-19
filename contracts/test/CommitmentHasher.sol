// SPDX-License-Identifier: MIT
pragma solidity >=0.8.26 <0.9.0;

/**
 * @title CommitmentHasher
 * @notice TEST/REFERENCE ONLY — not part of the production registry, never deployed to a
 * live network by the deploy script.
 *
 * Purpose: prove that the off-chain commitment encoding implemented in src/commitment.js
 * (JavaScript) is byte-for-byte identical to a Solidity implementation of the same spec.
 * This guards the encoding spec (domain tags, abi.encode types, field order, fixed-point
 * scaling) against drift, and gives future contracts (e.g. a batch processor) a reference.
 *
 * SECURITY NOTE: these functions take the salts as arguments and therefore MUST NEVER be
 * called on-chain with real salts — calldata is public, and a public salt would allow
 * offline brute-forcing of the low-entropy national id. Legitimate verification is an
 * off-chain operation (see CustomerAssetRegistry NatSpec and README).
 */
contract CommitmentHasher {
    /// @dev Must match PSEUDONYM_DOMAIN in src/commitment.js
    bytes32 public constant PSEUDONYM_DOMAIN = keccak256("WAREHOUSE_PSEUDONYM_V2");

    /// @dev Must match SNAPSHOT_DOMAIN in src/commitment.js
    bytes32 public constant SNAPSHOT_DOMAIN = keccak256("WAREHOUSE_SNAPSHOT_V2");

    /// @notice Mirrors buildCustomerPseudonym() in src/commitment.js
    function hashCustomerPseudonym(bytes32 identitySalt, string calldata nationalId) external pure returns (bytes32) {
        return keccak256(abi.encode(PSEUDONYM_DOMAIN, identitySalt, nationalId));
    }

    /**
     * @notice Mirrors buildSnapshotCommitment() in src/commitment.js
     * @dev totalAsset/totalDebt are fixed-point integers scaled by 1e6 (micro-units),
     * produced off-chain by normalizeAmount() — never floats, never raw decimal strings.
     */
    function hashSnapshot(
        bytes32 snapshotSalt,
        string calldata nationalId,
        string calldata securitiesCode,
        string calldata symbol,
        string calldata warehouseCode,
        uint256 totalAsset,
        uint256 totalDebt,
        uint64 periodEnd,
        uint32 version
    ) external pure returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    SNAPSHOT_DOMAIN,
                    snapshotSalt,
                    nationalId,
                    securitiesCode,
                    symbol,
                    warehouseCode,
                    totalAsset,
                    totalDebt,
                    periodEnd,
                    version
                )
            );
    }
}