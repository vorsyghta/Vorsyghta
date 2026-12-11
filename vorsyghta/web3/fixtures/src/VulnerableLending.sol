// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {SimpleToken} from "./SimpleToken.sol";
import {OraclePool} from "./OraclePool.sol";

/// @title VulnerableLending
/// @notice Minimal lending pool that values collateral with the manipulable
///         OraclePool spot price and lets borrowers withdraw more value than the
///         collateral they posted. Borrowed tokens accrue as a debt of the same
///         token tracked in the same balances — the classic "spot price used as
///         collateral oracle" bug.
/// @dev Educational fixture for the oracle-manipulation token-drainage class.
contract VulnerableLending {
    SimpleToken public immutable collateralToken;
    OraclePool public immutable oracle;

    /// @notice Collateral requirement, in basis points of the borrow value.
    uint256 public collateralFactorBps = 5000; // 50%
    uint256 public constant BPS = 10_000;

    struct Position {
        uint256 collateral; // collateralToken units held
        uint256 debt; // borrowedToken units owed
    }

    address public borrowedToken;
    mapping(address => Position) public positions;

    event Borrowed(address indexed borrower, address indexed token, uint256 amount, uint256 collateralAmount);
    event Repaid(address indexed borrower, uint256 amount);
    event CollateralAdded(address indexed borrower, uint256 amount);

    error TokenNotRegistered();
    error NotEnoughCollateral();
    error ZeroAmount();
    error InsufficientLiquidity();
    error BadOraclePrice();

    constructor(SimpleToken collateralToken_, OraclePool oracle_) {
        collateralToken = collateralToken_;
        oracle = oracle_;
    }

    /// @notice Register the token that borrowers take out.
    function registerBorrowToken(address token) external {
        if (token == address(0)) revert TokenNotRegistered();
        borrowedToken = token;
    }

    /// @notice Value of `collateralAmount` collateral units, in wei of debt-token value.
    function collateralValue(uint256 collateralAmount) public view returns (uint256) {
        if (borrowedToken == address(0)) revert TokenNotRegistered();
        uint256 price = oracle.getPrice(borrowedToken);
        if (price == 0) revert BadOraclePrice();
        // collateral tokens have 18 decimals, price is per-1e18 tokens in wei.
        return (collateralAmount * price) / 1e18;
    }

    /// @notice Maximum borrowable amount for a collateral position.
    function maxBorrowable(uint256 collateralAmount) public view returns (uint256) {
        return (collateralValue(collateralAmount) * collateralFactorBps) / BPS;
    }

    /// @notice Add collateral: caller must have approved this contract first.
    function addCollateral(uint256 amount) external {
        if (amount == 0) revert ZeroAmount();
        collateralToken.transferFrom(msg.sender, address(this), amount);
        Position storage p = positions[msg.sender];
        p.collateral += amount;
        emit CollateralAdded(msg.sender, amount);
    }

    /// @notice Borrow `amount` of the registered token against posted collateral.
    /// @dev Uses the OraclePool spot price directly — no TWAP, no staleness check.
    function borrow(address token, uint256 amount) external returns (uint256) {
        if (amount == 0) revert ZeroAmount();
        if (token != borrowedToken) revert TokenNotRegistered();

        Position storage p = positions[msg.sender];
        p.debt += amount;

        uint256 maxBorrow = maxBorrowable(p.collateral);
        if (p.debt > maxBorrow) revert NotEnoughCollateral();

        uint256 liquidity = SimpleToken(token).balanceOf(address(this));
        if (liquidity < amount) revert InsufficientLiquidity();

        SimpleToken(token).transfer(msg.sender, amount);
        emit Borrowed(msg.sender, token, amount, p.collateral);
        return amount;
    }

    /// @notice Repay `amount` of debt with borrowed tokens (approval required).
    function repay(uint256 amount) external {
        if (amount == 0) revert ZeroAmount();
        Position storage p = positions[msg.sender];
        require(p.debt >= amount, "debt");
        SimpleToken(borrowedToken).transferFrom(msg.sender, address(this), amount);
        p.debt -= amount;
        emit Repaid(msg.sender, amount);
    }

    /// @notice Fund the lending pool with borrowable token liquidity (approval required).
    function fundLiquidity(uint256 amount) external {
        if (amount == 0) revert ZeroAmount();
        SimpleToken(borrowedToken).transferFrom(msg.sender, address(this), amount);
    }
}