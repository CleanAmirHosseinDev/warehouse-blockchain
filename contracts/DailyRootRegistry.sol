// SPDX-License-Identifier: MIT
pragma solidity >=0.8.26 <0.9.0;

import {AccessControlDefaultAdminRules} from "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";

/**
 * @title DailyRootRegistry
 * @notice Anchors one Merkle root per business date and version for daily
 *         warehouse asset and debt snapshots.
 *
 * ON-CHAIN DATA (public): businessDate, version, root, manifestHash,
 * recordCount, publishedAt, publisher, totalRoots, and events. No customer
 * data, no salts, no leaf hashes, no backup contents.
 *
 * SNAPSHOT ID: a publication is identified by (businessDate, version). The
 * off-chain .NET artifact carries its own GUID identity (SnapshotId); the
 * public manifest binds that GUID to (businessDate, version) and its
 * manifestHash is anchored here. No keccak-derived identifier is used.
 *
 * VERSIONING: version starts at 1 for each business date. Every publish
 * must use latestVersion[date] + 1. Old versions are never overwritten or
 * deleted. Corrections and late changes publish a new version.
 *
 * ACCESS CONTROL: OpenZeppelin AccessControlDefaultAdminRules.
 * - DEFAULT_ADMIN_ROLE is held by `admin` only. It manages UPLOADER_ROLE and
 *   transfers admin in two steps with a delay. It cannot publish roots.
 * - UPLOADER_ROLE is held by the operational publishers. It can publish
 *   roots. It cannot manage roles. Multiple publishers are supported.
 * - The admin cannot hold UPLOADER_ROLE and no UPLOADER may become admin
 *   without losing the publisher role first (role separation is enforced
 *   in _grantRole for every grant path, including admin transfer).
 * - The deployer receives no role unless it is set as admin or uploader.
 *
 * VERIFICATION: verifyProof() checks an ordered SHA-256 Merkle proof
 * (leaf, siblings[], isLeft[]) against the stored root using Solidity's
 * native sha256 precompile. Pairs are ORDERED (never sorted): isLeft=true
 * means the computed node is the LEFT child, mirroring the authoritative
 * .NET SnapshotMerkleTree. It is a view function for eth_call use. Do not
 * send real proofs or leaf hashes in transactions: calldata — and even
 * eth_call requests — are visible to the RPC provider.
 */
contract DailyRootRegistry is AccessControlDefaultAdminRules {
    bytes32 public constant UPLOADER_ROLE = keccak256("UPLOADER_ROLE");

    struct RootRecord {
        bytes32 root;
        bytes32 manifestHash;
        uint64 recordCount;
        uint64 publishedAt;
        address publisher;
    }

    /// @notice Highest published version for each business date (0 = none).
    mapping(uint32 businessDate => uint32) public latestVersion;

    /// @notice Root records by business date and version. Root is non-zero when set.
    mapping(uint32 businessDate => mapping(uint32 version => RootRecord)) private _roots;

    /// @notice Total number of root versions published across all dates.
    uint64 public totalRoots;

    event RootPublished(
        uint32 indexed businessDate,
        uint32 indexed version,
        bytes32 root,
        bytes32 manifestHash,
        uint64 recordCount,
        uint64 publishedAt,
        address indexed publisher
    );

    error ZeroUploader();
    error AdminEqualsUploader();
    error AdminCannotBeUploader();
    error InvalidBusinessDate(uint32 businessDate);
    error InvalidVersion(uint32 expected, uint32 got);
    error ZeroRoot();
    error ZeroManifestHash();
    error InvalidRecordCount();
    error RootNotFound(uint32 businessDate, uint32 version);

    constructor(address admin, address uploader, uint48 initialAdminDelay)
        AccessControlDefaultAdminRules(initialAdminDelay, admin)
    {
        if (uploader == address(0)) revert ZeroUploader();
        if (admin == uploader) revert AdminEqualsUploader();
        _grantRole(UPLOADER_ROLE, uploader);
    }

    /**
     * @notice Publishes the root for a business date and version.
     * @dev One transaction per date and version. Version must equal latestVersion[date] + 1.
     */
    function publishRoot(
        uint32 businessDate,
        uint32 version,
        bytes32 root,
        bytes32 manifestHash,
        uint64 recordCount
    ) external onlyRole(UPLOADER_ROLE) {
        if (!_isValidBusinessDate(businessDate)) revert InvalidBusinessDate(businessDate);

        uint32 expected = latestVersion[businessDate] + 1;
        if (version != expected) revert InvalidVersion(expected, version);
        if (root == bytes32(0)) revert ZeroRoot();
        if (manifestHash == bytes32(0)) revert ZeroManifestHash();
        if (recordCount == 0) revert InvalidRecordCount();

        uint64 publishedAt = uint64(block.timestamp);
        _roots[businessDate][version] = RootRecord({
            root: root,
            manifestHash: manifestHash,
            recordCount: recordCount,
            publishedAt: publishedAt,
            publisher: msg.sender
        });
        latestVersion[businessDate] = version;
        unchecked {
            ++totalRoots;
        }

        emit RootPublished(businessDate, version, root, manifestHash, recordCount, publishedAt, msg.sender);
    }

    /// @notice Returns the root record for a business date and version.
    function getRoot(uint32 businessDate, uint32 version) external view returns (RootRecord memory) {
        RootRecord memory record = _roots[businessDate][version];
        if (record.root == bytes32(0)) revert RootNotFound(businessDate, version);
        return record;
    }

    /// @notice Returns the latest root record for a business date.
    function getLatestRoot(uint32 businessDate) external view returns (RootRecord memory) {
        uint32 version = latestVersion[businessDate];
        RootRecord memory record = _roots[businessDate][version];
        if (record.root == bytes32(0)) revert RootNotFound(businessDate, version);
        return record;
    }

    /**
     * @notice Checks an ordered SHA-256 Merkle proof against the stored root.
     * @dev Mirrors the authoritative .NET SnapshotMerkleTree.VerifyProof:
     *      steps are processed bottom-up in order; siblings are NEVER sorted;
     *      isLeft[i] == true means the computed node is the LEFT child:
     *        current = sha256(0x01 || current  || sibling)   when isLeft
     *        current = sha256(0x01 || sibling || current)   otherwise
     *      Odd-level trees duplicate the final node as its own right sibling
     *      off-chain; on-chain verification only walks the given steps.
     *      Use eth_call only. The loop walks proof steps (log2 of the leaf
     *      count), never customer records.
     */
    function verifyProof(
        uint32 businessDate,
        uint32 version,
        bytes32 leaf,
        bytes32[] calldata siblings,
        bool[] calldata isLeft
    ) external view returns (bool) {
        bytes32 root = _roots[businessDate][version].root;
        if (root == bytes32(0)) revert RootNotFound(businessDate, version);
        if (siblings.length != isLeft.length) return false;
        bytes32 current = leaf;
        for (uint256 i = 0; i < siblings.length; i++) {
            current = isLeft[i]
                ? _orderedParentHash(current, siblings[i])
                : _orderedParentHash(siblings[i], current);
        }
        return current == root;
    }

    /**
     * @dev Ordered parent hash with the .NET parent domain separator 0x01:
     *      sha256(0x01 || left || right). Non-commutative by design; the
     *      left/right orientation must come from the proof, never sorting.
     */
    function _orderedParentHash(bytes32 left, bytes32 right) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x01), left, right));
    }

    /**
     * @dev Enforces separation of duties on every grant path: an admin can
     * never hold UPLOADER_ROLE (including via grantRole to itself) and an
     * uploader can never receive DEFAULT_ADMIN_ROLE (including via an
     * accepted admin transfer).
     */
    function _grantRole(bytes32 role, address account) internal override returns (bool) {
        if (role == UPLOADER_ROLE && hasRole(DEFAULT_ADMIN_ROLE, account)) revert AdminCannotBeUploader();
        if (role == DEFAULT_ADMIN_ROLE && hasRole(UPLOADER_ROLE, account)) revert AdminCannotBeUploader();
        return super._grantRole(role, account);
    }

    /**
     * @dev Validates businessDate as a yyyymmdd Gregorian calendar date in
     * [1970-01-01, 2099-12-31], leap-year aware.
     */
    function _isValidBusinessDate(uint32 businessDate) internal pure returns (bool) {
        if (businessDate < 19700101 || businessDate > 20991231) return false;

        uint32 month = (businessDate / 100) % 100;
        uint32 day = businessDate % 100;
        if (month < 1 || month > 12 || day < 1) return false;

        uint32 year = businessDate / 10000;
        uint32 maxDay;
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
}
