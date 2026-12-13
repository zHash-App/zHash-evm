// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.28;

/// @title zHash
/// @notice Holds the assets and performs the call. The router authorizes every spend.
/// @dev Clones store nothing. `router` is read from the implementation, so every clone
///      sees the router that deployed it. There is no admin and no delegatecall.
contract zHash {
    /// @dev Return and revert data above this size is not copied.
    uint256 public constant MAX_RETURN_BYTES = 1024;

    address public immutable router;
    /// @dev The implementation address. Clones read this from the implementation bytecode.
    address public immutable self;

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    error OnlyRouter();
    error DirectDeposit();
    error BadCalls();

    constructor() {
        router = msg.sender;
        self = address(this);
    }

    /// @dev Empty on purpose. A log costs more than the 2300 gas stipend of `transfer` and `send`.
    receive() external payable {
        if (address(this) == self) revert DirectDeposit();
    }

    /// @notice ERC-721 safe transfers land here. The clone holds the token; the implementation refuses it.
    function onERC721Received(address, address, uint256, bytes calldata) external view returns (bytes4) {
        if (address(this) == self) revert DirectDeposit();
        return this.onERC721Received.selector;
    }

    /// @notice ERC-1155 safe transfers land here.
    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external view returns (bytes4) {
        if (address(this) == self) revert DirectDeposit();
        return this.onERC1155Received.selector;
    }

    /// @notice ERC-1155 batch safe transfers land here.
    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        view
        returns (bytes4)
    {
        if (address(this) == self) revert DirectDeposit();
        return this.onERC1155BatchReceived.selector;
    }

    /// @notice Call `target` from this wallet. A failed call returns; it does not revert.
    /// @dev `size` is the real return length. Past the cap, `ret` is the first 32-byte word.
    ///      The router calls this on the proxy. A revert here does not by itself undo the rotation.
    function execute(address target, uint256 value, bytes calldata data)
        external
        returns (bool ok, bytes memory ret, uint256 size)
    {
        if (address(this) == self) revert DirectDeposit();
        if (msg.sender != router) revert OnlyRouter();
        (ok, ret, size) = _call(target, value, data);
    }

    /// @notice Run each call from this wallet, in order, in this transaction.
    /// @dev A revert from one target does not stop the later calls and does not revert this function.
    ///      Each call is given the gas remaining at that point. There is no per-call gas cap.
    ///      If this function itself runs out of gas, every call in the list reverts together.
    ///      An empty list reverts here. The router has already rotated, so that revert keeps
    ///      the new controller. Past the cap, `ret` is the first 32-byte word.
    function execute(Call[] calldata calls)
        external
        returns (bool[] memory ok, bytes[] memory ret, uint256[] memory size)
    {
        if (address(this) == self) revert DirectDeposit();
        if (msg.sender != router) revert OnlyRouter();
        uint256 n = calls.length;
        if (n == 0) revert BadCalls();
        ok = new bool[](n);
        ret = new bytes[](n);
        size = new uint256[](n);
        for (uint256 i = 0; i < n; ++i) {
            (ok[i], ret[i], size[i]) = _call(calls[i].target, calls[i].value, calls[i].data);
        }
    }

    /// @dev Copy at most MAX_RETURN_BYTES. Past that cap only the first 32-byte word is kept,
    ///      so a token boolean is still visible. `size` stays the real return length.
    ///      `ok` stays the call's own result.
    function _call(address target, uint256 value, bytes calldata data)
        internal
        returns (bool ok, bytes memory ret, uint256 size)
    {
        uint256 copy;
        assembly ("memory-safe") {
            let args := mload(0x40)
            calldatacopy(args, data.offset, data.length)
            ok := call(gas(), target, value, args, data.length, 0, 0)
            size := returndatasize()
            copy := size
            if gt(copy, MAX_RETURN_BYTES) { copy := 32 }
        }
        if (copy == 0) return (ok, "", size);
        assembly ("memory-safe") {
            ret := mload(0x40)
            mstore(ret, copy)
            returndatacopy(add(ret, 32), 0, copy)
            mstore(0x40, add(add(ret, 32), and(add(copy, 31), not(31))))
        }
    }
}
