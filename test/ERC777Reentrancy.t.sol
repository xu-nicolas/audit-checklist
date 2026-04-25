// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "openzeppelin-contracts/contracts/token/ERC777/ERC777.sol";
import "../src/checks/ERC777ReentrancyCheck.sol";
import "../src/examples/VulnerableERC777Vault.sol";

/// @title ERC777Reentrancy.t.sol — test ERC777ReentrancyCheck against VulnerableERC777Vault
/// @notice Run with: forge test -vvv --match-contract TestERC777ReentrancyAudit
/// @dev This test PASSES when the vault is VULNERABLE (check detects the bug).
///      After fixing the vault (add nonReentrant guard), the test should FAIL,
///      confirming the vulnerability is fixed.
///      In audit workflow: a failing check = vulnerability found.
contract TestERC777ReentrancyAudit is ERC777ReentrancyCheck {
    VulnerableERC777Vault public vault;
    ERC777 public token;

    function setUp() public {
        // Deploy a mock ERC777 token
        token = new ERC777("MockToken", "MTK", address(this));
        vault = new VulnerableERC777Vault();
        vault.initialize(address(token));
        targetContract = address(vault);
    }

    function getToken() internal view override returns (IERC777) {
        return token;
    }

    function getWithdrawCalldata(address withdrawer, uint256 amount)
        internal
        view
        override
        returns (bytes memory)
    {
        return abi.encodeWithSignature("withdraw(uint256)", amount);
    }

    function performDeposit(address vaultAddr, address attacker, uint256 amount)
        internal
        override
    {
        vm.prank(attacker);
        vault = VulnerableERC777Vault(payable(vaultAddr));
        vault.depositFor(attacker, amount);
    }
}
