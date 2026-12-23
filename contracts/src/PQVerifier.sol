// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title PQVerifier
/// @notice On-chain Winternitz One-Time Signature (WOTS, w=16) + Merkle Tree (XMSS-style) verifier.
/// @dev Pure hash-based (keccak256) post-quantum signature verification — resistant to Shor's algorithm.
///      Parameters:
///      - Message digest: 32 bytes = 64 4-bit nibbles (l1 = 64)
///      - Checksum: sum(15 - nibble_i) in [0, 960] -> 3 4-bit nibbles (l2 = 3)
///      - Total hash chains: L = 67, each chain length max 15 steps.
///      - Merkle tree height: 4 (16 one-time PQ keys per root, rotatable anytime).
library PQVerifier {
    uint256 internal constant WOTS_L1 = 64;
    uint256 internal constant WOTS_L2 = 3;
    uint256 internal constant WOTS_LEN = 67;
    uint256 internal constant WOTS_MAX = 15;
    uint256 internal constant TREE_HEIGHT = 4;

    error InvalidSignatureLength();
    error InvalidProofLength();
    error InvalidKeyIndex();

    /// @notice Recover the WOTS leaf public key hash from a message digest and 67 signature elements.
    function recoverWotsLeaf(
        bytes32 digest,
        bytes32[] calldata sig
    ) internal pure returns (bytes32 leaf) {
        if (sig.length != WOTS_LEN) revert InvalidSignatureLength();

        bytes32[] memory pubKeys = new bytes32[](WOTS_LEN);
        uint256 checksum = 0;

        // 1. Advance the 64 message nibble chains to their public-key tips
        for (uint256 i = 0; i < 32; ++i) {
            uint8 b = uint8(digest[i]);
            uint256 hi = b >> 4;
            uint256 lo = b & 0x0f;

            checksum += (WOTS_MAX - hi) + (WOTS_MAX - lo);

            pubKeys[i * 2] = _hashChain(sig[i * 2], WOTS_MAX - hi);
            pubKeys[i * 2 + 1] = _hashChain(sig[i * 2 + 1], WOTS_MAX - lo);
        }

        // 2. Advance the 3 checksum nibble chains (big-endian 12-bit checksum)
        uint256 c0 = (checksum >> 8) & 0x0f;
        uint256 c1 = (checksum >> 4) & 0x0f;
        uint256 c2 = checksum & 0x0f;

        pubKeys[64] = _hashChain(sig[64], WOTS_MAX - c0);
        pubKeys[65] = _hashChain(sig[65], WOTS_MAX - c1);
        pubKeys[66] = _hashChain(sig[66], WOTS_MAX - c2);

        // Compress all 67 chain tips into a single 32-byte WOTS public key leaf
        leaf = keccak256(abi.encodePacked(pubKeys));
    }

    /// @notice Verify a WOTS signature + Merkle authentication path against a registered XMSS pqRoot.
    function verifyXMSS(
        bytes32 pqRoot,
        bytes32 digest,
        uint256 keyIndex,
        bytes32[] calldata sig,
        bytes32[] calldata merkleProof
    ) internal pure returns (bool) {
        if (keyIndex >= (1 << TREE_HEIGHT)) revert InvalidKeyIndex();
        if (merkleProof.length != TREE_HEIGHT) revert InvalidProofLength();

        bytes32 node = recoverWotsLeaf(digest, sig);
        uint256 idx = keyIndex;

        for (uint256 level = 0; level < TREE_HEIGHT; ++level) {
            bytes32 sibling = merkleProof[level];
            if ((idx & 1) == 0) {
                node = keccak256(abi.encodePacked(node, sibling));
            } else {
                node = keccak256(abi.encodePacked(sibling, node));
            }
            idx >>= 1;
        }

        return node == pqRoot;
    }

    function _hashChain(bytes32 value, uint256 steps) private pure returns (bytes32 out) {
        out = value;
        for (uint256 s = 0; s < steps; ++s) {
            out = keccak256(abi.encodePacked(out));
        }
    }
}
