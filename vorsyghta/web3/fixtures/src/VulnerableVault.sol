// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title VulnerableVault
/// @notice ETH vault with a classic re-entrancy bug: the ETH payout happens over
///         `call` BEFORE the share balance and `totalDeposits` are updated.
/// @dev Educational fixture for the reentrancy token-drainage class. Do not deploy
///      anywhere but a local fork/node.
contract VulnerableVault {
    uint256 public totalDeposits;
    mapping(address => uint256) public shares;

    event Deposit(address indexed user, uint256 amount, uint256 sharesMinted);
    event Withdrawal(address indexed user, uint256 shares, uint256 amount);

    error ZeroShares();
    error ZeroAmount();
    error InsufficientShares();
    error TransferFailed();

    /// @notice Deposit ETH and receive 1:1 shares.
    function deposit() external payable {
        if (msg.value == 0) revert ZeroAmount();
        shares[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposit(msg.sender, msg.value, msg.value);
    }

    /// @notice Burn `sharesAmount` worth of shares and withdraw the matching ETH.
    /// @dev BUG: the external ETH send happens before the state update, so a
    ///      receiver can re-enter `withdraw`/`withdrawAll` with stale balances.
    function withdraw(uint256 sharesAmount) public {
        if (sharesAmount == 0) revert ZeroShares();
        uint256 held = shares[msg.sender];        // read BEFORE the call
        if (held == 0) revert ZeroShares();
        if (sharesAmount > held) revert InsufficientShares();

        // BUG (intentional): the external call happens BEFORE the state write,
        // and the write below re-uses the stale `held` captured above. Every
        // re-entrant frame therefore performs the same no-op update while its
        // own ETH payout succeeds — the vault pays out N times.
        (bool ok, ) = msg.sender.call{value: sharesAmount, gas: gasleft()}("");
        if (!ok) revert TransferFailed();

        // Stale-base update: idempotent across re-entrant frames.
        shares[msg.sender] = held - sharesAmount;
        totalDeposits -= sharesAmount;

        emit Withdrawal(msg.sender, sharesAmount, sharesAmount);
    }

    /// @notice Withdraw every share the caller holds. Re-enterable by design.
    function withdrawAll() external {
        uint256 held = shares[msg.sender];
        if (held == 0) revert ZeroShares();
        withdraw(held);
    }

    /// @notice Convenience helper for PoC runners: total ETH held by the vault.
    function vaultBalance() external view returns (uint256) {
        return address(this).balance;
    }

    receive() external payable {
        totalDeposits += msg.value;
    }
}