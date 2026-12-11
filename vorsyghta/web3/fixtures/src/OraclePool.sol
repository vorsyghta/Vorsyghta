// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title OraclePool
/// @notice A spot-price "oracle" whose price is derived purely from its own
///         reserves: price = reserve / tokenReserve. Anyone can `swap` to move
///         those reserves and therefore manipulate the reported price.
/// @dev Educational fixture for the oracle-manipulation token-drainage class.
contract OraclePool {
    // ETH reserve of the pool, priced against the tracked ERC20 tokens.
    uint256 public reserve;
    // token address => that token's reserve inside the pool
    mapping(address => uint256) public tokenReserve;
    // token address => whether the pool prices it
    mapping(address => bool) public listed;

    event Listed(address indexed token, uint256 tokenReserve, uint256 ethReserve);
    event Swap(address indexed token, uint256 amount, uint256 newTokenReserve, uint256 newEthReserve);

    error NotListed();
    error ZeroAmount();
    error BadReserves();

    /// @notice List `token` with `tokenReserveAmount` and pool-wide ETH `reserveAmount`.
    function list(address token, uint256 tokenReserveAmount, uint256 reserveAmount) external {
        if (token == address(0)) revert BadReserves();
        listed[token] = true;
        tokenReserve[token] = tokenReserveAmount;
        reserve = reserveAmount;
        emit Listed(token, tokenReserveAmount, reserveAmount);
    }

    /// @notice Spot price of `token` in wei, derived from the pool's own reserves.
    function getPrice(address token) public view returns (uint256) {
        if (!listed[token]) revert NotListed();
        uint256 tokenSupply = tokenReserve[token];
        if (tokenSupply == 0) revert BadReserves();
        if (reserve == 0) revert BadReserves();
        // price = ETH reserve / token reserve, 18-decimal fixed point.
        return (reserve * 1e18) / tokenSupply;
    }

    /// @notice Move the pool's reserves: selling `amount` of `token` into the pool
    ///         increases `tokenReserve` and therefore changes the spot price.
    /// @dev `increaseEth` adds ETH to the ETH reserve (moves price up), otherwise
    ///      `amount` of `token` is added to the token reserve (moves price down).
    function swap(address token, uint256 amount) external payable returns (uint256) {
        if (!listed[token]) revert NotListed();
        if (amount == 0 && msg.value == 0) revert ZeroAmount();

        if (msg.value > 0) {
            reserve += msg.value;
        } else {
            tokenReserve[token] += amount;
        }

        emit Swap(token, amount, tokenReserve[token], reserve);
        return getPrice(token);
    }

    receive() external payable {}
}