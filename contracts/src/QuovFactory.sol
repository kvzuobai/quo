// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {QuovPQAccount} from "./QuovPQAccount.sol";

/// @title QuovFactory
/// @notice Hardened CREATE2 factory for standalone QuovPQAccount vaults + locked EIP-7702 delegate implementation.
/// @dev Remediates HIGH-3 & LOW-1:
///      - Passes (owner, pqRoot, guardian, ecdsaDailyLimit) into QuovPQAccount constructor so CREATE2 initCodeHash
///        cryptographically commits to all security parameters (prevents counterfactual hijacking).
///      - Never overwrites accountOf[msg.sender] (prevents registry poisoning).
///      - Locks singleton EIP-7702 implementation in constructor (_pqRoot == 0).
contract QuovFactory {
    address public immutable implementation;
    mapping(address => address) public accountOf;
    uint256 public totalAccounts;

    event AccountDeployed(address indexed owner, address indexed account, bytes32 indexed pqRoot);

    error ZeroRoot();

    constructor() {
        // Locked singleton delegate implementation for EIP-7702
        implementation = address(new QuovPQAccount(address(0), bytes32(0), address(0), 0));
    }

    /// @notice Deploy a standalone CREATE2 QuovPQAccount for msg.sender.
    /// @dev Never reverts on existing registration (prevents counterfactual fund-lock griefing, NEW-HIGH-1)
    ///      and never overwrites the first registered accountOf[owner].
    function createAccount(
        bytes32 pqRoot,
        address guardian,
        uint256 ecdsaDailyLimit,
        bytes32 salt
    ) external returns (address account) {
        return createAccountFor(msg.sender, pqRoot, guardian, ecdsaDailyLimit, salt);
    }

    /// @notice Permissionlessly deploy a counterfactual CREATE2 QuovPQAccount whose parameters are committed in the address.
    function createAccountFor(
        address accountOwner,
        bytes32 pqRoot,
        address guardian,
        uint256 ecdsaDailyLimit,
        bytes32 salt
    ) public returns (address account) {
        if (pqRoot == bytes32(0)) revert ZeroRoot();

        bytes32 derivedSalt = keccak256(abi.encodePacked(accountOwner, pqRoot, guardian, ecdsaDailyLimit, salt));
        QuovPQAccount deployed = new QuovPQAccount{salt: derivedSalt}(
            accountOwner,
            pqRoot,
            guardian,
            ecdsaDailyLimit
        );

        account = address(deployed);
        if (msg.sender == accountOwner && accountOf[accountOwner] == address(0)) {
            accountOf[accountOwner] = account;
        }
        totalAccounts += 1;

        emit AccountDeployed(accountOwner, account, pqRoot);
    }

    /// @notice Deterministically compute the counterfactual CREATE2 address for a standalone vault.
    function predictAccountAddress(
        address accountOwner,
        bytes32 pqRoot,
        address guardian,
        uint256 ecdsaDailyLimit,
        bytes32 salt
    ) external view returns (address) {
        bytes32 derivedSalt = keccak256(abi.encodePacked(accountOwner, pqRoot, guardian, ecdsaDailyLimit, salt));
        bytes32 initCodeHash = keccak256(
            abi.encodePacked(
                type(QuovPQAccount).creationCode,
                abi.encode(accountOwner, pqRoot, guardian, ecdsaDailyLimit)
            )
        );
        return address(
            uint160(
                uint256(
                    keccak256(abi.encodePacked(bytes1(0xff), address(this), derivedSalt, initCodeHash))
                )
            )
        );
    }
}
