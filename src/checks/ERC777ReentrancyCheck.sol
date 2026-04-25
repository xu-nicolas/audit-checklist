// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../ChecklistBase.sol";
import "../examples/VulnerableERC777Vault.sol";

/// @title ERC777ReentrancyCheck — detect tokensReceived reentrancy in ERC-777 vaults
/// @notice Tests whether a vault makes external calls (via ERC-777 operatorSend/transfer)
///         before updating its own internal balance state. Override the hooks to point
///         at your vault's deposit/withdraw functions.
/// @author kcolbchain
abstract contract ERC777ReentrancyCheck is ChecklistBase {
    /// @dev Override to return the IERC777 token used by the vault
    function getToken() internal view virtual returns (IERC777);

    /// @dev Override to return calldata that triggers a withdrawal using ERC-777 send
    function getWithdrawCalldata(address withdrawer, uint256 amount)
        internal
        view
        virtual
        returns (bytes memory);

    /// @dev Override to perform a deposit for the attacker contract
    function performDeposit(address vault, address attacker, uint256 amount)
        internal
        virtual;

    function test_ERC777_tokensReceived_reentrancy() public {
        VulnerableERC777Vault vault = VulnerableERC777Vault(payable(targetContract));
        IERC777 token = getToken();

        // Deploy attacker that re-enters via tokensReceived
        address attacker = address(new ERC777ReentrantAttacker(vault, token));

        uint256 depositAmount = 10 ether;

        // Seed attacker with tokens
        token.transfer(attacker, depositAmount);

        // Approve vault to spend attacker tokens
        vm.prank(attacker);
        token.authorizeOperator(address(vault));

        // Deposit via the vault
        performDeposit(address(vault), attacker, depositAmount);

        uint256 vaultBalBefore = token.balanceOf(address(vault));
        uint256 attackerBalBefore = token.balanceOf(attacker);

        // Attempt withdrawal — if vault has the bug, attacker re-enters via tokensReceived
        bytes memory withdrawData = getWithdrawCalldata(attacker, depositAmount);
        vm.prank(attacker);
        (bool success,) = targetContract.call(withdrawData);
        success; // ignore — we check balances below

        uint256 attackerBalAfter = token.balanceOf(attacker);
        // If attacker got more tokens back than deposited, the vault is vulnerable
        if (attackerBalAfter > attackerBalBefore) {
            emit log(unicode"VULNERABILITY: ERC-777 tokensReceived reentrancy — vault sent tokens before updating balance");
            fail();
        }
    }
}

/// @dev Attacker contract that re-enters the vault via tokensReceived callback
contract ERC777ReentrantAttacker is IERC777Recipient {
    IERC777 public token;
    VulnerableERC777Vault public vault;
    bool public attacked;
    uint256 public reentrantAmount;

    constructor(VulnerableERC777Vault _vault, IERC777 _token) {
        vault = _vault;
        token = _token;
        // Register as ERC777Recipient so operatorSend triggers tokensReceived
        IERC1820Registry(0x1820a4B7618BdE71dce2cdc815C093B5bFD41207)
            .setInterfaceImplementer(address(this), keccak256("ERC777TokensRecipient"), address(this));
    }

    // @dev Called by the vault's operatorSend during withdraw.
    // If vault doesn't guard against reentrancy, we can re-enter withdraw.
    function tokensReceived(
        address,
        address,
        address,
        uint256,
        bytes calldata,
        bytes calldata
    ) external override {
        if (!attacked) {
            attacked = true;
            // Re-enter withdraw — vault state not yet updated, so we can drain more
            // Only attempt one re-entry to avoid infinite loops
            try vault.withdraw(0) {} catch {}
        }
    }
}
