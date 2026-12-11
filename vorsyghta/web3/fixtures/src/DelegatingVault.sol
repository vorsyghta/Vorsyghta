// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title DelegatingVault
/// @notice ETH vault that routes execution through a swappable implementation
///         using `delegatecall`. The bug: `updateImplementation` has no access
///         control, so anyone can point the vault at attacker-controlled code
///         that then executes with the vault's storage and balance.
/// @dev State layout (mirrored by the malicious implementation contract, see
///      `DelegatecallAttacker` in Attackers.sol):
///        slot 0: owner
///        slot 1: implementation
///        slot 2: totalDeposits
///        slot 3: shares (mapping(address => uint256))
contract DelegatingVault {
    address public owner;
    address public implementation;
    uint256 public totalDeposits;
    mapping(address => uint256) public shares;

    event Deposit(address indexed user, uint256 amount, uint256 sharesMinted);
    event Withdrawal(address indexed user, uint256 shares, uint256 amount);
    event ImplementationUpdated(address indexed previousImplementation, address indexed newImplementation);
    event Executed(address indexed caller, bytes data, bytes result);

    error NotOwner();
    error ZeroImplementation();
    error ZeroAmount();
    error ZeroShares();
    error InsufficientShares();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address owner_, address implementation_) {
        owner = owner_;
        implementation = implementation_;
    }

    /// @notice Deposit ETH, mint 1:1 shares.
    function deposit() external payable {
        if (msg.value == 0) revert ZeroAmount();
        shares[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposit(msg.sender, msg.value, msg.value);
    }

    /// @notice Swap the implementation. NO ACCESS CONTROL — this is the vulnerability.
    function updateImplementation(address newImpl) external {
        address previous = implementation;
        implementation = newImpl;
        emit ImplementationUpdated(previous, newImpl);
    }

    /// @notice Delegatecall the current implementation with `data`. The vault
    ///         delegates its storage, balance and address to whatever the
    ///         implementation is pointed at.
    function execute(bytes memory data) public returns (bytes memory result) {
        address impl = implementation;
        if (impl == address(0)) revert ZeroImplementation();
        (bool success, bytes memory returned) = impl.delegatecall(data);
        require(success, "delegatecall failed");
        emit Executed(msg.sender, data, returned);
        return returned;
    }

    /// @notice Owner-only share minting. Reachable by an attacker once ownership
    ///         has been claimed through the implementation.
    function mintShares(address to, uint256 amount) external onlyOwner {
        if (amount == 0) revert ZeroAmount();
        shares[to] += amount;
    }

    /// @notice Burn `sharesAmount` shares and withdraw the matching ETH.
    function withdraw(uint256 sharesAmount) external {
        if (sharesAmount == 0) revert ZeroShares();
        if (shares[msg.sender] < sharesAmount) revert InsufficientShares();

        shares[msg.sender] -= sharesAmount;
        totalDeposits -= sharesAmount;

        (bool ok, ) = msg.sender.call{value: sharesAmount}("");
        require(ok, "eth transfer failed");

        emit Withdrawal(msg.sender, sharesAmount, sharesAmount);
    }

    /// @notice Total ETH held by the vault.
    function vaultBalance() external view returns (uint256) {
        return address(this).balance;
    }

    receive() external payable {
        totalDeposits += msg.value;
    }
}