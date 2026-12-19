// SPDX-License-Identifier: MIT
pragma solidity >=0.8.26 <0.9.0;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/**
 * @title CustomerAssetRegistry
 * @notice On-chain anchor for customer asset/balance snapshot commitments.
 *
 * PRIVACY MODEL (read this before changing anything):
 * - NO plaintext personal or financial data is ever stored on-chain.
 * - Only keccak256 commitments (salted hashes) computed OFF-CHAIN are stored here.
 * - The mapping between a customer and their pseudonym/commitment inputs stays in the
 *   warehouse database; only the hashes live on the blockchain.
 * - Verification = recompute the commitment off-chain with the saved salts and compare.
 * - There is deliberately NO on-chain helper that hashes (salt + data): a salt passed
 *   through calldata would become public and would let anyone brute-force the low-entropy
 *   national id offline. Verification is an OFF-CHAIN operation by design.
 *
 * ACCESS MODEL:
 * - Only accounts with UPLOADER_ROLE (the warehouse backend wallet) can submit snapshots.
 * - Customers and brokers never interact with the chain directly (by design, for now).
 * - DEFAULT_ADMIN_ROLE can grant/revoke UPLOADER_ROLE.
 * - Snapshot reads are public so anyone can verify independently.
 *
 * SNAPSHOT RULES (enforced on-chain):
 * - periodEnd must be a well-formed yyyymmdd date (1970-01-01 .. 2099-12-31, leap-year aware).
 * - version must be >= 1 and strictly increasing per pseudonym (no duplicates, no downgrades).
 * - The same dataCommitment may not be re-submitted for the same pseudonym (no no-op writes).
 *
 * NOTE on admin key loss: with plain AccessControl, losing the DEFAULT_ADMIN_ROLE key
 * permanently locks role management (the registry becomes read-only). Accepted for the
 * testnet phase; a two-step admin (AccessControlDefaultAdminRules) or key management
 * (HSM/multi-sig) is a future-phase decision — see README.
 */
contract CustomerAssetRegistry is AccessControl {
    bytes32 public constant UPLOADER_ROLE = keccak256("UPLOADER_ROLE");

    /// @notice Maximum number of snapshots per batch submission (bounds gas per tx).
    uint256 public constant MAX_BATCH_SIZE = 100;

    struct Snapshot {
        bytes32 dataCommitment; // keccak256 of the off-chain data bundle (with its own salt)
        uint64 periodEnd; // snapshot period end as yyyymmdd (e.g. 20261201)
        uint64 submittedAt; // block timestamp of submission
        uint32 version; // revision number; strictly increasing per customer
        bool exists;
    }

    mapping(bytes32 customerPseudonym => Snapshot latest) private _latest;

    /// @notice Total number of snapshots ever stored (monotonic; for off-chain monitoring).
    uint256 public snapshotCount;

    event SnapshotSubmitted(
        bytes32 indexed customerPseudonym,
        bytes32 indexed dataCommitment,
        uint64 periodEnd,
        uint32 version,
        uint256 timestamp,
        uint256 snapshotCount
    );

    error ZeroPseudonym();
    error ZeroCommitment();
    error SnapshotNotFound();
    error InvalidPeriodEnd(uint64 periodEnd);
    error InvalidVersion(uint32 version);
    error VersionNotIncreasing(uint32 currentVersion, uint32 newVersion);
    error DuplicateCommitment(bytes32 dataCommitment);
    error EmptyBatch();
    error BatchTooLarge();
    error BatchLengthMismatch();

    constructor() {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(UPLOADER_ROLE, msg.sender);
    }

    /**
     * @notice Stores the latest snapshot commitment for a customer pseudonym.
     * @param customerPseudonym keccak256(domain, identitySalt, nationalId) — computed off-chain, never the national id itself
     * @param dataCommitment keccak256(domain, snapshotSalt, asset/debt/warehouse/... bundle) — computed off-chain
     * @param periodEnd yyyymmdd of the snapshot period end (validated as a real calendar date)
     * @param version revision number of this customer's snapshot; must be >= 1 and strictly greater than the stored version
     */
    function submitSnapshot(
        bytes32 customerPseudonym,
        bytes32 dataCommitment,
        uint64 periodEnd,
        uint32 version
    ) external onlyRole(UPLOADER_ROLE) {
        _submit(customerPseudonym, dataCommitment, periodEnd, version);
    }

    /**
     * @notice Submits multiple snapshots in one transaction (atomic: any invalid item reverts the whole batch).
     * @dev All four arrays must have the same length, between 1 and MAX_BATCH_SIZE.
     */
    function submitSnapshotBatch(
        bytes32[] calldata customerPseudonyms,
        bytes32[] calldata dataCommitments,
        uint64[] calldata periodEnds,
        uint32[] calldata versions
    ) external onlyRole(UPLOADER_ROLE) {
        uint256 n = customerPseudonyms.length;
        if (n == 0) revert EmptyBatch();
        if (n > MAX_BATCH_SIZE) revert BatchTooLarge();
        if (dataCommitments.length != n || periodEnds.length != n || versions.length != n) {
            revert BatchLengthMismatch();
        }
        for (uint256 i; i < n; ++i) {
            _submit(customerPseudonyms[i], dataCommitments[i], periodEnds[i], versions[i]);
        }
    }

    function _submit(
        bytes32 customerPseudonym,
        bytes32 dataCommitment,
        uint64 periodEnd,
        uint32 version
    ) private {
        if (customerPseudonym == bytes32(0)) revert ZeroPseudonym();
        if (dataCommitment == bytes32(0)) revert ZeroCommitment();
        if (!_isValidPeriodEnd(periodEnd)) revert InvalidPeriodEnd(periodEnd);
        if (version == 0) revert InvalidVersion(version);

        Snapshot storage prev = _latest[customerPseudonym];
        if (prev.exists) {
            if (version <= prev.version) revert VersionNotIncreasing(prev.version, version);
            if (dataCommitment == prev.dataCommitment) revert DuplicateCommitment(dataCommitment);
        }

        _latest[customerPseudonym] = Snapshot({
            dataCommitment: dataCommitment,
            periodEnd: periodEnd,
            submittedAt: uint64(block.timestamp),
            version: version,
            exists: true
        });

        unchecked {
            ++snapshotCount;
        }

        emit SnapshotSubmitted(customerPseudonym, dataCommitment, periodEnd, version, block.timestamp, snapshotCount);
    }

    /**
     * @notice Returns the latest snapshot stored for a customer pseudonym.
     */
    function getLatestSnapshot(bytes32 customerPseudonym) external view returns (Snapshot memory snapshot) {
        snapshot = _latest[customerPseudonym];
        if (!snapshot.exists) revert SnapshotNotFound();
    }

    /**
     * @dev Validates periodEnd as a yyyymmdd calendar date in [1970-01-01, 2099-12-31].
     * Deliberately does NOT reject future periods: comparing a yyyymmdd integer against
     * block.timestamp requires calendar arithmetic that is not worth the complexity/gas here;
     * "no future periods" is a backend convention, enforced off-chain.
     */
    function _isValidPeriodEnd(uint64 periodEnd) internal pure returns (bool) {
        if (periodEnd < 19700101 || periodEnd > 20991231) return false;

        uint64 month = (periodEnd / 100) % 100;
        uint64 day = periodEnd % 100;
        if (month < 1 || month > 12 || day < 1) return false;

        uint256 year = periodEnd / 10000;
        uint256 maxDay;
        unchecked {
            if (month == 2) {
                bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
                maxDay = leap ? 29 : 28;
            } else if (month == 4 || month == 6 || month == 9 || month == 11) {
                maxDay = 30;
            } else {
                maxDay = 31;
            }
        }
        return day <= maxDay;
    }

    function supportsInterface(bytes4 interfaceId) public view override(AccessControl) returns (bool) {
        return super.supportsInterface(interfaceId);
    }
}