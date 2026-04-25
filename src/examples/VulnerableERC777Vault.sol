// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "openzeppelin-contracts/contracts/token/ERC777/IERC777.sol";
import "openzeppelin-contracts/contracts/token/ERC777/IERC777Recipient.sol";
import "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";
import "openzeppelin-contracts/contracts/introspection/IERC1820Registry.sol";
import "openzeppelin-contracts/contracts/utils/introspection/ERC1820Implementer.sol";

/// @title VulnerableERC777Vault — intentionally vulnerable ERC-777 vault for demonstration
/// @notice DO NOT USE IN PRODUCTION. This contract has deliberate vulnerabilities
///         to demonstrate ERC-777 tokensReceived reentrancy (the same class of bug
///         that drained imBTC and Uniswap V1 in 2020).
/// @author kcolbchain
contract VulnerableERC777Vault is IERC777Recipient, ERC1820Implementer {
    // ERC1820 registry
    IERC1820Registry constant ERC1820 = IERC1820Registry(0x1820a4B7618BdE71dce2cdc815C093B5bFD41207);

    // ERC-777
    IERC777 public token;
    bytes32 constant TOKENS_RECIPIENT_HASH = keccak256("ERC777TokensRecipient");

    mapping(address => uint256) public balances;
    bool public initialized;

    // BUG: reentrancy guard is missing
    modifier nonReentrant() {
        _; // Missing: require(!reentering); reentering = true; _; reentering = false;
    }

    constructor() {
        // Register as ERC777Recipient
        ERC1820.setInterfaceImplementer(address(this), TOKENS_RECIPIENT_HASH, address(this));
    }

    function initialize(address _token) external {
        require(!initialized, "already initialized");
        token = IERC777(_token);
        initialized = true;
    }

    // @dev Deposit tokens — called via token.operatorSend()
    function depositFor(address beneficiary, uint256 amount) external {
        balances[beneficiary] += amount;
    }

    // @dev Withdraw tokens — BUG: calls operatorSend() which triggers tokensReceived
    // BEFORE state update. An attacker contract implementing IERC777Recipient can
    // re-enter withdrawFor() and drain other users' funds.
    function withdraw(uint256 amount) external nonReentrant {
        require(balances[msg.sender] >= amount, "insufficient balance");
        // External call BEFORE state update — tokensReceived will trigger on recipient
        // If msg.sender is a contract, its tokensReceived() is called, which can re-enter
        // This vault's withdraw() — balances[msg.sender] is not yet zero, so the re-entry succeeds
        balances[msg.sender] -= amount;
        token.operatorSend(payable(msg.sender), address(this), amount, "", "");
    }

    function withdrawFor(address account, uint256 amount) external nonReentrant {
        require(balances[account] >= amount, "insufficient balance");
        balances[account] -= amount;
        // operatorSend triggers tokensReceived on account (which could be an attacker contract)
        token.operatorSend(payable(account), address(this), amount, "", "");
    }

    // @dev View balance
    function balanceOf(address account) external view returns (uint256) {
        return balances[account];
    }
}
