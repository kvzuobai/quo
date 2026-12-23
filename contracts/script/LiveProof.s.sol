// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {QuovFactory} from "../src/QuovFactory.sol";
import {QuovPQAccount} from "../src/QuovPQAccount.sol";

/// @notice Executes a real end-to-end Post-Quantum XMSS/WOTS transfer on QMS Testnet 2 (Chain ID 19480).
contract LiveProof is Script {
    address constant FACTORY = 0x93164B0a22a69a7cc4fEBBaD39dB2E1D0F0c88D1;
    address constant DEMO_RECIPIENT = 0x000000000000000000000000000000000000dEaD;
    bytes32 constant PROOF_SEED = keccak256("quov-qms-testnet-19480-live-proof-v1");

    function _secretElement(bytes32 seed, uint256 keyIndex, uint256 chainIdx) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, keyIndex, chainIdx));
    }

    function _hashChain(bytes32 v, uint256 steps) internal pure returns (bytes32) {
        for (uint256 i = 0; i < steps; ++i) v = keccak256(abi.encodePacked(v));
        return v;
    }

    function _wotsLeaf(bytes32 seed, uint256 keyIndex) internal pure returns (bytes32) {
        bytes32[] memory tips = new bytes32[](67);
        for (uint256 c = 0; c < 67; ++c) tips[c] = _hashChain(_secretElement(seed, keyIndex, c), 15);
        return keccak256(abi.encodePacked(tips));
    }

    function _buildTree(bytes32 seed)
        internal
        pure
        returns (
            bytes32[16] memory l0,
            bytes32[8] memory l1,
            bytes32[4] memory l2,
            bytes32[2] memory l3,
            bytes32 root
        )
    {
        for (uint256 i = 0; i < 16; ++i) l0[i] = _wotsLeaf(seed, i);
        for (uint256 i = 0; i < 8; ++i) l1[i] = keccak256(abi.encodePacked(l0[i * 2], l0[i * 2 + 1]));
        for (uint256 i = 0; i < 4; ++i) l2[i] = keccak256(abi.encodePacked(l1[i * 2], l1[i * 2 + 1]));
        for (uint256 i = 0; i < 2; ++i) l3[i] = keccak256(abi.encodePacked(l2[i * 2], l2[i * 2 + 1]));
        root = keccak256(abi.encodePacked(l3[0], l3[1]));
    }

    function _signWots(bytes32 seed, uint256 keyIndex, bytes32 digest) internal pure returns (bytes32[] memory sig) {
        sig = new bytes32[](67);
        uint256 checksum = 0;
        for (uint256 i = 0; i < 32; ++i) {
            uint8 b = uint8(digest[i]);
            uint256 hi = b >> 4;
            uint256 lo = b & 0x0f;
            checksum += (15 - hi) + (15 - lo);
            sig[i * 2] = _hashChain(_secretElement(seed, keyIndex, i * 2), hi);
            sig[i * 2 + 1] = _hashChain(_secretElement(seed, keyIndex, i * 2 + 1), lo);
        }
        sig[64] = _hashChain(_secretElement(seed, keyIndex, 64), (checksum >> 8) & 0x0f);
        sig[65] = _hashChain(_secretElement(seed, keyIndex, 65), (checksum >> 4) & 0x0f);
        sig[66] = _hashChain(_secretElement(seed, keyIndex, 66), checksum & 0x0f);
    }

    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        (bytes32[16] memory l0, bytes32[8] memory l1, bytes32[4] memory l2, bytes32[2] memory l3, bytes32 root) =
            _buildTree(PROOF_SEED);

        bytes32[] memory proof0 = new bytes32[](4);
        proof0[0] = l0[1];
        proof0[1] = l1[1];
        proof0[2] = l2[1];
        proof0[3] = l3[1];

        vm.startBroadcast(deployerKey);

        // 1. Deploy Strict PQ-Only (ecdsaDailyLimit = 0) standalone CREATE2 vault
        address vaultAddr = QuovFactory(FACTORY).createAccount(root, address(0), 0, bytes32(uint256(1)));
        QuovPQAccount vault = QuovPQAccount(payable(vaultAddr));

        // 2. Fund vault with 0.05 QMS
        (bool funded, ) = vaultAddr.call{value: 0.05 ether}("");
        require(funded, "FUND_FAILED");

        // 3. Sign real 67-chain WOTS + 4-level Merkle proof for Key #0 and execute on QMS Testnet 2
        bytes32 digest = vault.getPQDigest(DEMO_RECIPIENT, 0.01 ether, "", 50_000, 0, 0);
        bytes32[] memory sig = _signWots(PROOF_SEED, 0, digest);
        (bool ok, ) = vault.executeWithPQ(DEMO_RECIPIENT, 0.01 ether, "", 50_000, 0, sig, proof0);
        require(ok, "PQ_EXEC_FAILED");

        vm.stopBroadcast();

        console2.log("==================================================");
        console2.log("LIVE PQ VAULT PROOF ON QMS TESTNET 2 (19480)");
        console2.log("Standalone PQ Vault:", vaultAddr);
        console2.log("PQ Merkle Root:     ", vm.toString(root));
        console2.log("Key #0 Used:        ", vault.isKeyUsed(0));
        console2.log("Remaining PQ Keys:  ", vault.remainingKeys());
        console2.log("==================================================");
    }
}
