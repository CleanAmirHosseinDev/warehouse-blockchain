// SPDX-License-Identifier: MIT
pragma solidity >=0.8.26 <0.9.0;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

/**
 * @title LeafHasher
 * @notice TEST/REFERENCE ONLY. Never deployed by scripts/deploy.js.
 *
 * Mirrors the off-chain leaf format (OpenZeppelin StandardMerkleTree
 * standard-v1): leaf = keccak256(keccak256(abi.encode(types, values))).
 * Salts are arguments here, so this contract MUST NEVER be called
 * on-chain with real salts.
 */
contract LeafHasher {
    bytes32 public constant LEAF_DOMAIN = keccak256("WAREHOUSE_ASSET_LEAF_V3");

    function hashLeaf(
        bytes32 salt,
        string calldata customerId,
        string calldata securitiesCode,
        string calldata warehouseCode,
        uint256 assetQuantity,
        string calldata assetUnit,
        uint256 debtAmountRial,
        uint32 businessDate
    ) external pure returns (bytes32) {
        bytes32 inner = keccak256(
            abi.encode(
                LEAF_DOMAIN,
                salt,
                customerId,
                securitiesCode,
                warehouseCode,
                assetQuantity,
                assetUnit,
                debtAmountRial,
                businessDate
            )
        );
        return keccak256(abi.encodePacked(inner));
    }

    function verifyProof(bytes32 root, bytes32 leaf, bytes32[] calldata proof) external pure returns (bool) {
        return MerkleProof.verifyCalldata(proof, root, leaf);
    }
}
