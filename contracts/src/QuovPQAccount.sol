// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PQVerifier} from "./PQVerifier.sol";

/// @title QuovPQAccount
/// @notice Hardened Post-Quantum Smart Account for QMS Network (Chain ID 19480).
/// @dev Remediates all Red-Team audit findings (CRITICAL-1..3, HIGH-1..3, MEDIUM-1, LOW-1):
///      - Zero-initialized reentrancy lock (0 = unlocked, 1 = locked) -> EIP-7702 storage safe.
///      - Decoupled pqNonce vs standardNonce + value > 0 on executeStandard -> zero ECDSA front-run DoS on PQ ops.
///      - Authenticated EIP-7702 self-initialize (msg.sender == address(this)) + constructor-initialized CREATE2 vaults.
///      - Non-reverting inner call after valid PQ signature (burns usedKeyBitmap & pqNonce permanently) + minCallGas guard.
///      - Last-key rotation guard: the 16th (final) unused key MUST invoke rotatePQRoot to prevent permanent fund lock.
///      - setGuardian() clears pendingRecoveryRoot; executeRecovery() restricted to active guardian after 48h timelock.
contract QuovPQAccount {
    uint256 public constant MAX_KEYS_PER_ROOT = 16;
    uint64 public constant RECOVERY_DELAY = 48 hours;

    address public owner;
    address public guardian;
    bytes32 public pqRoot;
    uint16 public usedKeyBitmap;
    uint32 public keyGeneration;
    uint64 public pqNonce;
    uint64 public standardNonce;
    bool public initialized;

    // 24-hour epoch daily cap for ECDSA convenience transfers
    uint256 public ecdsaDailyLimit;
    uint256 public spentToday;
    uint64 public lastSpendDay;

    // Timelocked guardian recovery
    bytes32 public pendingRecoveryRoot;
    uint64 public recoveryExecuteAfter;

    // Internal execution & zero-initialized reentrancy lock (0 = unlocked, 1 = locked)
    bool private _inPQExecution;
    uint256 private _locked;

    event PQEnabled(address indexed account, bytes32 indexed pqRoot, uint32 generation, uint256 ecdsaDailyLimit);
    event PQRootRotated(address indexed account, bytes32 indexed oldRoot, bytes32 indexed newRoot, uint32 generation);
    event GuardianUpdated(address indexed account, address indexed guardian);
    event DailyLimitUpdated(address indexed account, uint256 newDailyLimit);
    event RecoveryProposed(address indexed guardian, bytes32 indexed newRoot, uint64 executeAfter);
    event RecoveryCancelled(bytes32 indexed cancelledRoot);
    event RecoveryExecuted(bytes32 indexed oldRoot, bytes32 indexed newRoot, uint32 generation);
    event PQExecuted(
        address indexed account,
        address indexed to,
        uint256 value,
        uint256 indexed keyIndex,
        uint64 pqNonce,
        bytes32 txDigest,
        bool success
    );
    event StandardExecuted(
        address indexed account,
        address indexed to,
        uint256 value,
        uint256 spentTodayAfter,
        uint64 standardNonce
    );

    error Unauthorized();
    error RequiresPQSignature();
    error AlreadyInitialized();
    error ZeroRoot();
    error ZeroAddress();
    error ZeroAmount();
    error SelfCallForbidden();
    error PQNotEnabled();
    error KeyAlreadyUsed(uint256 keyIndex);
    error LastKeyMustRotateRoot();
    error InvalidPQSignature();
    error InsufficientCallGas(uint256 available, uint256 required);
    error ExceedsDailyECDSALimit(uint256 attemptedTotal, uint256 dailyLimit);
    error ECDSADisabled();
    error NoPendingRecovery();
    error RecoveryTimelockActive(uint64 executeAfter, uint64 currentTime);
    error ExecutionFailed();
    error Reentrancy();

    modifier nonReentrant() {
        if (_locked != 0) revert Reentrancy();
        _locked = 1;
        _;
        _locked = 0;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier onlyPQExecution() {
        if (msg.sender != address(this) || !_inPQExecution) revert RequiresPQSignature();
        _;
    }

    /// @notice Constructor supports both:
    ///         - Standalone CREATE2 vaults (_pqRoot != 0): atomically initialized in initCode (immune to front-running).
    ///         - EIP-7702 delegate implementation (_pqRoot == 0): permanently locked on the implementation instance
    ///           (LOW-1), while delegated EOAs have fresh zero storage and call initialize() with msg.sender == address(this).
    constructor(
        address _owner,
        bytes32 _pqRoot,
        address _guardian,
        uint256 _ecdsaDailyLimit
    ) {
        if (_pqRoot == bytes32(0)) {
            // Lock implementation instance so nobody can take over the singleton delegate contract
            initialized = true;
            return;
        }
        owner = _owner;
        guardian = _guardian;
        pqRoot = _pqRoot;
        ecdsaDailyLimit = _ecdsaDailyLimit;
        keyGeneration = 1;
        initialized = true;

        emit PQEnabled(address(this), _pqRoot, 1, _ecdsaDailyLimit);
        if (_guardian != address(0)) {
            emit GuardianUpdated(address(this), _guardian);
        }
    }

    receive() external payable {}

    /// @notice Self-initialize an EIP-7702 delegated EOA.
    /// @dev Enforces msg.sender == address(this) to prevent classical mempool front-running (CRITICAL-2).
    function initialize(
        address _owner,
        bytes32 _pqRoot,
        address _guardian,
        uint256 _ecdsaDailyLimit
    ) external {
        if (msg.sender != address(this)) revert Unauthorized();
        if (initialized) revert AlreadyInitialized();
        if (_pqRoot == bytes32(0)) revert ZeroRoot();

        owner = _owner == address(0) ? address(this) : _owner;
        guardian = _guardian;
        pqRoot = _pqRoot;
        ecdsaDailyLimit = _ecdsaDailyLimit;
        keyGeneration = 1;
        initialized = true;

        emit PQEnabled(address(this), _pqRoot, 1, _ecdsaDailyLimit);
        if (_guardian != address(0)) {
            emit GuardianUpdated(address(this), _guardian);
        }
    }

    /// @notice Domain-separated digest bound to chainid, account, keyGeneration, keyIndex, pqNonce, target, value, minCallGas, data.
    function getPQDigest(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 minCallGas,
        uint256 keyIndex,
        uint64 txNonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "QUOV_PQ_V1",
                block.chainid,
                address(this),
                keyGeneration,
                keyIndex,
                txNonce,
                to,
                value,
                minCallGas,
                keccak256(data)
            )
        );
    }

    /// @notice Execute any call authenticated by a verified XMSS/WOTS signature.
    /// @dev Once verified, NEVER reverts on inner call failure (HIGH-1) so usedKeyBitmap & pqNonce are permanently burned.
    ///      Enforces minCallGas before inner call to prevent relayer gas-starvation griefing.
    ///      Enforces LastKeyMustRotateRoot (MEDIUM-1) when only 1 key remains.
    function executeWithPQ(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 minCallGas,
        uint256 keyIndex,
        bytes32[] calldata sig,
        bytes32[] calldata merkleProof
    ) external nonReentrant returns (bool success, bytes memory result) {
        if (pqRoot == bytes32(0)) revert PQNotEnabled();
        if (keyIndex >= MAX_KEYS_PER_ROOT) revert PQVerifier.InvalidKeyIndex();

        uint16 bit = uint16(1 << keyIndex);
        if ((usedKeyBitmap & bit) != 0) revert KeyAlreadyUsed(keyIndex);

        // MEDIUM-1: If this is the last remaining key in the 16-key tree, it MUST rotate the PQ root
        if (_remainingKeysInternal() == 1) {
            bool isRotateCall = to == address(this) &&
                data.length >= 4 &&
                bytes4(data[:4]) == this.rotatePQRoot.selector;
            if (!isRotateCall) revert LastKeyMustRotateRoot();
        }

        uint64 currentNonce = pqNonce;
        bytes32 digest = getPQDigest(to, value, data, minCallGas, keyIndex, currentNonce);

        bool valid = PQVerifier.verifyXMSS(pqRoot, digest, keyIndex, sig, merkleProof);
        if (!valid) revert InvalidPQSignature();

        // CEI: permanently burn one-time key, increment pqNonce, and set PQ execution frame
        usedKeyBitmap |= bit;
        pqNonce = currentNonce + 1;
        _inPQExecution = true;

        // Enforce EIP-150 63/64 gas rule AFTER all cold SSTOREs so inner call receives full minCallGas (NEW-LOW-1).
        // Reverting here rolls back usedKeyBitmap/pqNonce/_inPQExecution cleanly before external call.
        uint256 availableForCall = (gasleft() * 63) / 64;
        if (availableForCall < minCallGas) {
            revert InsufficientCallGas(availableForCall, minCallGas);
        }

        (success, result) = to.call{value: value}(data);
        _inPQExecution = false;

        emit PQExecuted(address(this), to, value, keyIndex, currentNonce, digest, success);
    }

    /// @notice Convenience native-QMS-only transfer for ECDSA owner strictly bounded by 24h ecdsaDailyLimit.
    /// @dev Uses isolated standardNonce (CRITICAL-3), rejects value == 0, blocks arbitrary calldata and self-calls.
    function executeStandard(address to, uint256 value) external onlyOwner nonReentrant {
        if (ecdsaDailyLimit == 0) revert ECDSADisabled();
        if (value == 0) revert ZeroAmount();
        if (to == address(0)) revert ZeroAddress();
        if (to == address(this)) revert SelfCallForbidden();

        uint64 today = uint64(block.timestamp / 1 days);
        if (today > lastSpendDay) {
            lastSpendDay = today;
            spentToday = 0;
        }

        uint256 newSpent = spentToday + value;
        if (newSpent > ecdsaDailyLimit) {
            revert ExceedsDailyECDSALimit(newSpent, ecdsaDailyLimit);
        }

        spentToday = newSpent;
        uint64 currentStdNonce = standardNonce;
        standardNonce = currentStdNonce + 1;

        (bool ok, ) = to.call{value: value}("");
        if (!ok) revert ExecutionFailed();

        emit StandardExecuted(address(this), to, value, newSpent, currentStdNonce);
    }

    // =========================================================================
    // Privileged Security Mutations — STRICTLY PQ-ONLY
    // =========================================================================

    function rotatePQRoot(bytes32 newRoot) external onlyPQExecution {
        if (newRoot == bytes32(0)) revert ZeroRoot();
        bytes32 oldRoot = pqRoot;
        pqRoot = newRoot;
        usedKeyBitmap = 0;
        keyGeneration += 1;
        if (pendingRecoveryRoot != bytes32(0)) {
            bytes32 cancelled = pendingRecoveryRoot;
            pendingRecoveryRoot = bytes32(0);
            recoveryExecuteAfter = 0;
            emit RecoveryCancelled(cancelled);
        }
        emit PQRootRotated(address(this), oldRoot, newRoot, keyGeneration);
    }

    function setECDSADailyLimit(uint256 newLimit) external onlyPQExecution {
        ecdsaDailyLimit = newLimit;
        emit DailyLimitUpdated(address(this), newLimit);
    }

    function setGuardian(address newGuardian) external onlyPQExecution {
        guardian = newGuardian;
        // HIGH-2: Always invalidate any pending recovery proposed by a previous/revoked guardian
        if (pendingRecoveryRoot != bytes32(0)) {
            bytes32 cancelled = pendingRecoveryRoot;
            pendingRecoveryRoot = bytes32(0);
            recoveryExecuteAfter = 0;
            emit RecoveryCancelled(cancelled);
        }
        emit GuardianUpdated(address(this), newGuardian);
    }

    function cancelRecovery() external onlyPQExecution {
        bytes32 cancelled = pendingRecoveryRoot;
        if (cancelled == bytes32(0)) revert NoPendingRecovery();
        pendingRecoveryRoot = bytes32(0);
        recoveryExecuteAfter = 0;
        emit RecoveryCancelled(cancelled);
    }

    // =========================================================================
    // Timelocked Guardian Recovery
    // =========================================================================

    function proposeRecovery(bytes32 newRoot) external {
        if (guardian == address(0) || msg.sender != guardian) revert Unauthorized();
        if (newRoot == bytes32(0)) revert ZeroRoot();
        pendingRecoveryRoot = newRoot;
        recoveryExecuteAfter = uint64(block.timestamp) + RECOVERY_DELAY;
        emit RecoveryProposed(msg.sender, newRoot, recoveryExecuteAfter);
    }

    function executeRecovery() external nonReentrant {
        // HIGH-2: Restricted to active guardian
        if (guardian == address(0) || msg.sender != guardian) revert Unauthorized();
        bytes32 newRoot = pendingRecoveryRoot;
        if (newRoot == bytes32(0)) revert NoPendingRecovery();
        if (block.timestamp < recoveryExecuteAfter) {
            revert RecoveryTimelockActive(recoveryExecuteAfter, uint64(block.timestamp));
        }

        bytes32 oldRoot = pqRoot;
        pqRoot = newRoot;
        usedKeyBitmap = 0;
        keyGeneration += 1;
        pendingRecoveryRoot = bytes32(0);
        recoveryExecuteAfter = 0;

        emit RecoveryExecuted(oldRoot, newRoot, keyGeneration);
    }

    function remainingKeys() external view returns (uint256) {
        return _remainingKeysInternal();
    }

    function _remainingKeysInternal() internal view returns (uint256 count) {
        if (pqRoot == bytes32(0)) return 0;
        uint16 mask = usedKeyBitmap;
        for (uint256 i = 0; i < MAX_KEYS_PER_ROOT; ++i) {
            if ((mask & uint16(1 << i)) == 0) count++;
        }
    }

    function remainingDailyECDSALimit() external view returns (uint256) {
        if (ecdsaDailyLimit == 0) return 0;
        uint64 today = uint64(block.timestamp / 1 days);
        if (today > lastSpendDay) return ecdsaDailyLimit;
        if (spentToday >= ecdsaDailyLimit) return 0;
        return ecdsaDailyLimit - spentToday;
    }

    function isKeyUsed(uint256 keyIndex) external view returns (bool) {
        if (keyIndex >= MAX_KEYS_PER_ROOT) return true;
        return (usedKeyBitmap & uint16(1 << keyIndex)) != 0;
    }
}
