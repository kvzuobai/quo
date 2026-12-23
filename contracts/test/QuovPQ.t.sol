// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {PQVerifier} from "../src/PQVerifier.sol";
import {QuovPQAccount} from "../src/QuovPQAccount.sol";
import {QuovFactory} from "../src/QuovFactory.sol";

contract RevertingTarget {
    fallback() external payable {
        revert("TARGET_REVERT");
    }
}

contract QuovPQTest is Test {
    QuovFactory public factory;
    QuovPQAccount public account;

    address public alice = address(0xA11CE);
    address public bob = address(0xB0B);
    address public attacker = address(0xBAD);
    address public guardian = address(0x60A2D);

    bytes32 internal constant SEED_GEN1 = keccak256("quov-test-master-seed-gen1");
    bytes32 internal constant SEED_GEN2 = keccak256("quov-test-master-seed-gen2");
    uint256 internal constant MIN_GAS = 50_000;

    function setUp() public {
        vm.warp(1_700_000_000);
        factory = new QuovFactory();
        vm.deal(alice, 10 ether);

        bytes32 root = _computeMerkleRoot(SEED_GEN1);
        vm.prank(alice);
        address deployed = factory.createAccount(root, guardian, 0.1 ether, bytes32(uint256(1)));
        account = QuovPQAccount(payable(deployed));
        vm.deal(address(account), 10 ether);
    }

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

    function _computeMerkleRoot(bytes32 seed) internal pure returns (bytes32 root) {
        (, , , , root) = _buildTree(seed);
    }

    function _merkleProof(bytes32 seed, uint256 keyIndex) internal pure returns (bytes32[] memory proof) {
        (bytes32[16] memory l0, bytes32[8] memory l1, bytes32[4] memory l2, bytes32[2] memory l3, ) = _buildTree(seed);
        proof = new bytes32[](4);
        proof[0] = l0[keyIndex ^ 1];
        proof[1] = l1[(keyIndex >> 1) ^ 1];
        proof[2] = l2[(keyIndex >> 2) ^ 1];
        proof[3] = l3[(keyIndex >> 3) ^ 1];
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

    function test01_ExecuteWithRealPQSignatureAndMeasureGas() public {
        bytes32 digest = account.getPQDigest(bob, 2 ether, "", MIN_GAS, 0, 0);
        bytes32[] memory sig = _signWots(SEED_GEN1, 0, digest);
        bytes32[] memory proof = _merkleProof(SEED_GEN1, 0);

        uint256 gasBefore = gasleft();
        (bool ok, ) = account.executeWithPQ(bob, 2 ether, "", MIN_GAS, 0, sig, proof);
        uint256 gasUsed = gasBefore - gasleft();
        console2.log("Gas used for executeWithPQ (hardened):", gasUsed);

        assertTrue(ok);
        assertEq(bob.balance, 2 ether);
        assertEq(account.pqNonce(), 1);
        assertEq(account.remainingKeys(), 15);
        assertTrue(account.isKeyUsed(0));
    }

    function test02_RejectsSingleStepHashTamper() public {
        bytes32 digest = account.getPQDigest(bob, 1 ether, "", MIN_GAS, 1, 0);
        bytes32[] memory sig = _signWots(SEED_GEN1, 1, digest);
        bytes32[] memory proof = _merkleProof(SEED_GEN1, 1);

        sig[5] = keccak256(abi.encodePacked(sig[5]));
        vm.expectRevert(QuovPQAccount.InvalidPQSignature.selector);
        account.executeWithPQ(bob, 1 ether, "", MIN_GAS, 1, sig, proof);
    }

    function test03_RejectsChecksumTamper() public {
        bytes32 digest = account.getPQDigest(bob, 1 ether, "", MIN_GAS, 2, 0);
        bytes32[] memory sig = _signWots(SEED_GEN1, 2, digest);
        bytes32[] memory proof = _merkleProof(SEED_GEN1, 2);

        sig[66] = keccak256(abi.encodePacked(sig[66]));
        vm.expectRevert(QuovPQAccount.InvalidPQSignature.selector);
        account.executeWithPQ(bob, 1 ether, "", MIN_GAS, 2, sig, proof);
    }

    function test04_RejectsInvalidMerkleProof() public {
        bytes32 digest = account.getPQDigest(bob, 1 ether, "", MIN_GAS, 3, 0);
        bytes32[] memory sig = _signWots(SEED_GEN1, 3, digest);
        bytes32[] memory proof = _merkleProof(SEED_GEN1, 3);

        proof[2] = keccak256("wrong-sibling");
        vm.expectRevert(QuovPQAccount.InvalidPQSignature.selector);
        account.executeWithPQ(bob, 1 ether, "", MIN_GAS, 3, sig, proof);
    }

    function test05_RejectsLeafIndexReplay() public {
        bytes32 digest = account.getPQDigest(bob, 1 ether, "", MIN_GAS, 4, 0);
        bytes32[] memory sig = _signWots(SEED_GEN1, 4, digest);
        bytes32[] memory proof = _merkleProof(SEED_GEN1, 4);

        account.executeWithPQ(bob, 1 ether, "", MIN_GAS, 4, sig, proof);

        bytes32 digest2 = account.getPQDigest(bob, 0.5 ether, "", MIN_GAS, 4, 1);
        bytes32[] memory sig2 = _signWots(SEED_GEN1, 4, digest2);
        vm.expectRevert(abi.encodeWithSelector(QuovPQAccount.KeyAlreadyUsed.selector, 4));
        account.executeWithPQ(bob, 0.5 ether, "", MIN_GAS, 4, sig2, proof);
    }

    function test06_RejectsCrossContractReplay() public {
        bytes32 root = _computeMerkleRoot(SEED_GEN1);
        vm.prank(bob);
        QuovPQAccount account2 = QuovPQAccount(payable(factory.createAccount(root, guardian, 0, bytes32(uint256(2)))));
        vm.deal(address(account2), 5 ether);

        bytes32 digestAcc1 = account.getPQDigest(attacker, 1 ether, "", MIN_GAS, 0, 0);
        bytes32[] memory sig = _signWots(SEED_GEN1, 0, digestAcc1);
        bytes32[] memory proof = _merkleProof(SEED_GEN1, 0);

        vm.expectRevert(QuovPQAccount.InvalidPQSignature.selector);
        account2.executeWithPQ(attacker, 1 ether, "", MIN_GAS, 0, sig, proof);
    }

    function test07_BlocksECDSASpamDrainAndZeroValueDoS() public {
        // CRITICAL-3: value == 0 reverts and executeStandard does NOT touch pqNonce
        vm.startPrank(alice);
        vm.expectRevert(QuovPQAccount.ZeroAmount.selector);
        account.executeStandard(attacker, 0);

        account.executeStandard(attacker, 0.03 ether);
        account.executeStandard(attacker, 0.03 ether);
        account.executeStandard(attacker, 0.03 ether);
        assertEq(account.pqNonce(), 0); // Decoupled from standardNonce!
        assertEq(account.standardNonce(), 3);

        vm.expectRevert(abi.encodeWithSelector(QuovPQAccount.ExceedsDailyECDSALimit.selector, 0.12 ether, 0.1 ether));
        account.executeStandard(attacker, 0.03 ether);
        vm.stopPrank();
    }

    function test08_BlocksECDSAOwnerPrivilegeEscalation() public {
        bytes32 hackerRoot = _computeMerkleRoot(keccak256("hacker-seed"));
        vm.startPrank(alice);
        vm.expectRevert(QuovPQAccount.RequiresPQSignature.selector);
        account.setECDSADailyLimit(1000 ether);
        vm.expectRevert(QuovPQAccount.RequiresPQSignature.selector);
        account.rotatePQRoot(hackerRoot);
        vm.expectRevert(QuovPQAccount.RequiresPQSignature.selector);
        account.setGuardian(attacker);
        vm.expectRevert(QuovPQAccount.SelfCallForbidden.selector);
        account.executeStandard(address(account), 0.01 ether);
        vm.stopPrank();
    }

    function test09_BlocksDirectSelfCallBypass() public {
        vm.prank(address(account));
        vm.expectRevert(QuovPQAccount.RequiresPQSignature.selector);
        account.setECDSADailyLimit(1000 ether);
    }

    function test10_PQSignedRootRotationAndStrictMode() public {
        bytes32 newRoot = _computeMerkleRoot(SEED_GEN2);
        bytes memory rotateData = abi.encodeCall(QuovPQAccount.rotatePQRoot, (newRoot));

        bytes32 digest = account.getPQDigest(address(account), 0, rotateData, 100_000, 0, 0);
        bytes32[] memory sig = _signWots(SEED_GEN1, 0, digest);
        bytes32[] memory proof = _merkleProof(SEED_GEN1, 0);

        (bool ok, ) = account.executeWithPQ(address(account), 0, rotateData, 100_000, 0, sig, proof);
        assertTrue(ok);
        assertEq(account.pqRoot(), newRoot);
        assertEq(account.keyGeneration(), 2);
        assertEq(account.remainingKeys(), 16);

        bytes memory limitData = abi.encodeCall(QuovPQAccount.setECDSADailyLimit, (0));
        bytes32 digestGen2 = account.getPQDigest(address(account), 0, limitData, 100_000, 0, 1);
        bytes32[] memory sigGen2 = _signWots(SEED_GEN2, 0, digestGen2);
        bytes32[] memory proofGen2 = _merkleProof(SEED_GEN2, 0);

        account.executeWithPQ(address(account), 0, limitData, 100_000, 0, sigGen2, proofGen2);
        assertEq(account.ecdsaDailyLimit(), 0);

        vm.prank(alice);
        vm.expectRevert(QuovPQAccount.ECDSADisabled.selector);
        account.executeStandard(bob, 1 wei);
    }

    // HIGH-2: setGuardian() clears pending recovery AND executeRecovery() is restricted to active guardian
    function test11_SetGuardianClearsPendingRecoveryAndBlocksPermissionlessExecute() public {
        bytes32 evilRoot = _computeMerkleRoot(keccak256("compromised-guardian"));
        vm.prank(guardian);
        account.proposeRecovery(evilRoot);

        // Anyone other than guardian cannot execute even after 48h
        vm.warp(block.timestamp + 48 hours);
        vm.prank(attacker);
        vm.expectRevert(QuovPQAccount.Unauthorized.selector);
        account.executeRecovery();

        // Owner revokes guardian via PQ -> pendingRecoveryRoot MUST be cleared
        bytes memory revokeData = abi.encodeCall(QuovPQAccount.setGuardian, (address(0)));
        bytes32 digest = account.getPQDigest(address(account), 0, revokeData, 100_000, 5, 0);
        bytes32[] memory sig = _signWots(SEED_GEN1, 5, digest);
        bytes32[] memory proof = _merkleProof(SEED_GEN1, 5);
        account.executeWithPQ(address(account), 0, revokeData, 100_000, 5, sig, proof);

        assertEq(account.pendingRecoveryRoot(), bytes32(0));
        vm.prank(guardian);
        vm.expectRevert(QuovPQAccount.Unauthorized.selector);
        account.executeRecovery();
    }

    function test12_GuardianRecoverySucceedsAfterTimelock() public {
        bytes32 recoveryRoot = _computeMerkleRoot(SEED_GEN2);
        vm.prank(guardian);
        account.proposeRecovery(recoveryRoot);

        vm.warp(block.timestamp + 48 hours);
        vm.prank(guardian);
        account.executeRecovery();

        assertEq(account.pqRoot(), recoveryRoot);
        assertEq(account.keyGeneration(), 2);
    }

    // HIGH-1: Inner call failure MUST still burn usedKeyBitmap & pqNonce (prevents WOTS key reuse)
    function test13_FailedInnerCallStillBurnsKeyAndNonce() public {
        RevertingTarget target = new RevertingTarget();
        bytes32 digest = account.getPQDigest(address(target), 0, "", MIN_GAS, 7, 0);
        bytes32[] memory sig = _signWots(SEED_GEN1, 7, digest);
        bytes32[] memory proof = _merkleProof(SEED_GEN1, 7);

        (bool ok, ) = account.executeWithPQ(address(target), 0, "", MIN_GAS, 7, sig, proof);
        assertFalse(ok);
        assertTrue(account.isKeyUsed(7));
        assertEq(account.pqNonce(), 1);
    }

    // CRITICAL-2 & LOW-1: Implementation is locked; external attacker cannot front-run initialize()
    function test14_ImplementationLockedAndInitializeAuth() public {
        QuovPQAccount impl = QuovPQAccount(payable(factory.implementation()));
        assertTrue(impl.initialized());

        vm.prank(attacker);
        vm.expectRevert(QuovPQAccount.Unauthorized.selector);
        impl.initialize(attacker, _computeMerkleRoot(SEED_GEN2), attacker, type(uint256).max);
    }

    // HIGH-3 & NEW-HIGH-1: Factory predicts exact CREATE2 address, never overwrites first registration,
    // and never blocks counterfactual vault deployment even if attacker front-runs a decoy vault
    function test15_FactoryPredictsAddressAndResistsCounterfactualGriefing() public {
        bytes32 root = _computeMerkleRoot(SEED_GEN2);
        address predicted = factory.predictAccountAddress(bob, root, guardian, 0, bytes32(uint256(99)));
        vm.deal(predicted, 3 ether);

        // Attacker with stolen bob key deploys a decoy vault first
        vm.prank(bob);
        address decoy = factory.createAccount(_computeMerkleRoot(keccak256("decoy")), attacker, type(uint256).max, bytes32(uint256(1)));
        assertEq(factory.accountOf(bob), decoy);

        // Bob (or any relayer) can STILL deploy the pre-funded counterfactual vault at exact predicted address
        address deployed = factory.createAccountFor(bob, root, guardian, 0, bytes32(uint256(99)));
        assertEq(deployed, predicted);
        assertEq(deployed.balance, 3 ether);
        // Existing accountOf[bob] is not overwritten
        assertEq(factory.accountOf(bob), decoy);
    }

    // MEDIUM-1: Last remaining key (16th key) MUST invoke rotatePQRoot to prevent permanent fund lock
    function test16_LastKeyMustRotatePQRoot() public {
        (bytes32[16] memory l0, bytes32[8] memory l1, bytes32[4] memory l2, bytes32[2] memory l3, ) = _buildTree(SEED_GEN1);

        // Burn keys 0..14 on small transfers (reusing precomputed tree levels)
        for (uint256 k = 0; k < 15; ++k) {
            bytes32[] memory proof = new bytes32[](4);
            proof[0] = l0[k ^ 1];
            proof[1] = l1[(k >> 1) ^ 1];
            proof[2] = l2[(k >> 2) ^ 1];
            proof[3] = l3[(k >> 3) ^ 1];

            bytes32 d = account.getPQDigest(bob, 0.01 ether, "", MIN_GAS, k, uint64(k));
            account.executeWithPQ(bob, 0.01 ether, "", MIN_GAS, k, _signWots(SEED_GEN1, k, d), proof);
        }
        assertEq(account.remainingKeys(), 1);

        bytes32[] memory proof15 = new bytes32[](4);
        proof15[0] = l0[15 ^ 1];
        proof15[1] = l1[(15 >> 1) ^ 1];
        proof15[2] = l2[(15 >> 2) ^ 1];
        proof15[3] = l3[(15 >> 3) ^ 1];

        // Attempting a regular transfer with the 16th key (index 15) MUST revert LastKeyMustRotateRoot
        bytes32 dTransfer = account.getPQDigest(bob, 0.01 ether, "", MIN_GAS, 15, 15);
        vm.expectRevert(QuovPQAccount.LastKeyMustRotateRoot.selector);
        account.executeWithPQ(bob, 0.01 ether, "", MIN_GAS, 15, _signWots(SEED_GEN1, 15, dTransfer), proof15);

        // Rotating root with key 15 succeeds and restores 16 fresh keys
        bytes memory rotData = abi.encodeCall(QuovPQAccount.rotatePQRoot, (_computeMerkleRoot(SEED_GEN2)));
        bytes32 dRot = account.getPQDigest(address(account), 0, rotData, 100_000, 15, 15);
        (bool ok, ) = account.executeWithPQ(address(account), 0, rotData, 100_000, 15, _signWots(SEED_GEN1, 15, dRot), proof15);
        assertTrue(ok);
        assertEq(account.remainingKeys(), 16);
    }
}
