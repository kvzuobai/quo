// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {QuovPQAccount} from "../src/QuovPQAccount.sol";
import {QuovFactory} from "../src/QuovFactory.sol";

/// @notice Stateful Fuzz Handler modeling a quantum attacker who has completely compromised the ECDSA owner key.
contract ECDSACompromisedHandler is Test {
    QuovPQAccount public account;
    address public owner;
    address public attacker;
    uint256 public totalDrainedInCurrentDay;
    uint64 public trackedDay;

    constructor(QuovPQAccount _account, address _owner, address _attacker) {
        account = _account;
        owner = _owner;
        attacker = _attacker;
        trackedDay = uint64(block.timestamp / 1 days);
    }

    function attemptECDSADrain(uint256 rawAmount) external {
        uint256 amount = bound(rawAmount, 1 wei, 0.25 ether);
        uint256 balBefore = attacker.balance;

        vm.prank(owner);
        try account.executeStandard(attacker, amount) {
            uint64 today = uint64(block.timestamp / 1 days);
            if (today > trackedDay) {
                trackedDay = today;
                totalDrainedInCurrentDay = 0;
            }
            totalDrainedInCurrentDay += (attacker.balance - balBefore);
        } catch {}
    }

    function attemptPrivilegeEscalation(uint256 newLimit, bytes32 newRoot) external {
        vm.startPrank(owner);
        try account.setECDSADailyLimit(newLimit) {} catch {}
        try account.rotatePQRoot(newRoot) {} catch {}
        try account.setGuardian(attacker) {} catch {}
        vm.stopPrank();
    }

    function advanceTime(uint256 deltaSeconds) external {
        uint256 step = bound(deltaSeconds, 1, 6 hours);
        vm.warp(block.timestamp + step);
        uint64 today = uint64(block.timestamp / 1 days);
        if (today > trackedDay) {
            trackedDay = today;
            totalDrainedInCurrentDay = 0;
        }
    }
}

/// @notice Foundry Stateful Invariant Fuzzing Suite for QuovPQAccount.
contract QuovPQInvariantTest is Test {
    QuovFactory public factory;
    QuovPQAccount public account;
    ECDSACompromisedHandler public handler;

    address public owner = address(0xA11CE);
    address public attacker = address(0xBAD);
    bytes32 public constant INITIAL_ROOT = keccak256("invariant-initial-pq-root");
    uint256 public constant DAILY_LIMIT = 0.1 ether;

    function setUp() public {
        vm.warp(1_700_000_000);
        factory = new QuovFactory();
        vm.prank(owner);
        account = QuovPQAccount(payable(factory.createAccount(INITIAL_ROOT, address(0), DAILY_LIMIT, bytes32(uint256(7)))));
        vm.deal(address(account), 50 ether);

        handler = new ECDSACompromisedHandler(account, owner, attacker);
        targetContract(address(handler));
    }

    /// @notice INV-1: Even with a fully compromised ECDSA key, attacker can NEVER drain > ecdsaDailyLimit in any 24h epoch.
    function invariant_ECDSADailyDrainNeverExceedsLimit() public view {
        assertLe(handler.totalDrainedInCurrentDay(), DAILY_LIMIT);
        assertLe(account.spentToday(), DAILY_LIMIT);
    }

    /// @notice INV-2: Compromised ECDSA key can NEVER alter pqRoot, ecdsaDailyLimit, or guardian.
    function invariant_ECDSACannotMutatePQSecurityConfig() public view {
        assertEq(account.pqRoot(), INITIAL_ROOT);
        assertEq(account.ecdsaDailyLimit(), DAILY_LIMIT);
        assertEq(account.guardian(), address(0));
    }
}
