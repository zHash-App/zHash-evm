// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.28;

import {zHash} from "./zHash.sol";

/// @title zHashRouter
/// @notice Creates one wallet proxy per controller and performs every operation on it.
/// @dev The proxy address is CREATE2 of the controller, so it is known before `createWallet`.
///      Nonce, controller, and commitments live here. The wallet only makes the call.
///      That call runs after rotation. If it fails, this transaction still keeps the new controller.
///
///      A spend is two transactions. This contract does not count confirmations.
///      Transaction 1: `commit(key, fingerprint, digest)`.
///      Wait: verify the intended commitment has 20 confirmations.
///      Transaction 2: `execute(wallet, payAlice, s1)`, or `executeCalls` for several calls.
///      Several calls share one secret, one nonce, and one next controller. A revert from one
///      target does not stop the later calls. The list is one wallet call. If that call itself
///      runs out of gas, every transfer in the list rolls back and the new controller stays.
///      Broadcast the secret only after that wait. A commit and a reveal can share a block.
///      Each public state change costs `ACTION_FEE`, and `batch` costs that amount once per call.
///      A call that reverts inside `batch` is still charged. The batch keeps every fee.
///      A relayer in `feeRelayer` sends no value. Any other caller sends the exact fee.
contract zHashRouter {
    /// @dev sha256("zHash.operation.v5")
    bytes32 public constant OPERATION_TAG = 0x929c3bd968dd634bfd0b091ce603db0ecd83766883bb5aaf2309f0a12465dc55;
    /// @dev sha256("zHash.multicall.v1"). A list of calls uses this tag, so a single-call digest cannot open it.
    bytes32 public constant MULTICALL_TAG = 0x90d54cd46d5c12ea23f82402f58b95ce93921f174b0a30c7e98e7dfd75f27940;
    /// @dev sha256("zHash.slot.v2")
    bytes32 public constant SLOT_TAG = 0xfc9ea4b3acb906486de6330d0df020910833379f5c057c0a73dd025ea43dc384;
    /// @dev sha256("zHash.fingerprint.v1"). Sits in front of the secret so the public controller
    ///      cannot be length-extended into a fingerprint.
    bytes32 public constant FINGERPRINT_TAG = 0xef7d0eaa8891b9025714efaf924c659ae38d95da5b5ae7e144f13bedceed452a;
    /// @dev sha256("zHash.void.v1"). Stays in a slot whose next controller cannot rotate.
    bytes32 public constant VOID_DIGEST = 0x652e39a41bb9de577a54c9314ad4d3c5c612761c3c7d8c6b7c1d0c21d20f6e50;

    uint256 public constant MAX_RETURN_BYTES = 1024;
    bytes4 private constant TOKEN_TRANSFER = 0xa9059cbb;
    bytes4 private constant TOKEN_TRANSFER_FROM = 0x23b872dd;
    /// @dev `execute` scans this many entries itself. A match in that range is not written to `Search`.
    uint256 public constant DIRECT_SCAN = 10;
    /// @dev Charged on each public state-changing call. A whitelisted relayer pays nothing.
    ///      `batch` charges this amount once per call in the list.
    uint256 public constant ACTION_FEE = 0.0002 ether;

    struct Action {
        address target;
        uint256 value;
        bytes data;
        bytes32 nextController;
    }

    struct Account {
        bytes32 controller;
        uint256 nonce;
    }

    struct Commit {
        bytes32 fingerprint;
        bytes32 digest;
    }

    /// @dev One storage slot. `cursor` is the next index to scan. `resumeIndex` is the match once `found` is set.
    struct Search {
        uint120 cursor;
        uint120 resumeIndex;
        bool found;
    }

    address public immutable implementation;
    address public owner;
    mapping(address => bool) public feeRelayer;

    mapping(bytes32 => address) public walletOf;
    mapping(address => Account) private accounts;
    mapping(bytes32 => Commit[]) private commits;
    mapping(bytes32 => mapping(bytes32 => Search)) private searches;
    bool private entered;

    event WalletCreated(bytes32 indexed controller, address indexed wallet);
    event Committed(bytes32 indexed key, uint256 indexed index, bytes32 fingerprint, bytes32 digest);
    event Executed(
        address indexed wallet,
        uint256 indexed nonce,
        bytes32 indexed operation,
        address target,
        uint256 value,
        bytes32 nextController
    );
    event CallFailed(address indexed wallet, uint256 indexed nonce, bytes reason);
    event CallItem(address indexed wallet, uint256 indexed nonce, uint256 indexed index, bool ok, bytes result);
    event CallsExecuted(address indexed wallet, uint256 indexed nonce, bytes32 indexed operation, bytes32 nextController);
    event CommitVoided(address indexed wallet, uint256 indexed index, bytes32 operation);
    event BatchItem(uint256 indexed index, bool success, bytes result);
    event FeeRelayerSet(address indexed relayer, bool allowed);

    error UnknownWallet(address wallet);
    error CloneFailed();
    error NotCommitted(bytes32 key);
    error NotLocated(bytes32 key);
    error ZeroIterations();
    error BadSecret();
    error ZeroController();
    error ReturnTooLarge(uint256 length);
    error Reentered();
    error BadBatch();
    error NotOwner();
    error WrongFee(uint256 sent, uint256 due);

    constructor() {
        implementation = address(new zHash());
        owner = msg.sender;
    }

    /// @notice Allow `relayer` to call public actions without `ACTION_FEE`.
    function setFeeRelayer(address relayer, bool allowed) external {
        if (msg.sender != owner) revert NotOwner();
        feeRelayer[relayer] = allowed;
        emit FeeRelayerSet(relayer, allowed);
    }

    /// @notice Send the collected action fees to `to`.
    function withdrawFees(address payable to) external {
        if (msg.sender != owner) revert NotOwner();
        uint256 amount = address(this).balance;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert WrongFee(0, amount);
    }

    /// @dev A call made by this router already paid inside `batch`.
    function _pay(uint256 count) internal {
        if (msg.sender == address(this)) return;
        uint256 due = feeRelayer[msg.sender] ? 0 : ACTION_FEE * count;
        if (msg.value != due) revert WrongFee(msg.value, due);
    }

    function nonce(address wallet) external view returns (uint256) {
        return accounts[wallet].nonce;
    }

    function controller(address wallet) external view returns (bytes32) {
        return accounts[wallet].controller;
    }

    /// @notice SHA-256 of the raw 32-byte secret. This is the controller that secret can open.
    function hashSecret(bytes32 secret) public pure returns (bytes32) {
        return sha256(abi.encodePacked(secret));
    }

    /// @notice The commitment list for this secret.
    function slotHash(bytes32 secret) public pure returns (bytes32) {
        return sha256(abi.encode(SLOT_TAG, secret));
    }

    /// @notice The list key. `commit` publishes this hash, not the wallet or the slot.
    function commitmentKey(address wallet, bytes32 slot) public pure returns (bytes32) {
        return sha256(abi.encode(wallet, slot));
    }

    /// @notice Binds a digest to the secret that may open it. `commit` stores this beside the digest.
    function commitmentFingerprint(bytes32 secret, bytes32 digest) public pure returns (bytes32) {
        return sha256(abi.encode(FINGERPRINT_TAG, secret, digest));
    }

    /// @notice SHA-256 of the bound operation. The wallet address is the third word.
    function operationHash(address wallet, Action calldata action, bytes32 secret) public view returns (bytes32) {
        Account storage account = accounts[wallet];
        return sha256(
            abi.encode(
                OPERATION_TAG,
                block.chainid,
                wallet,
                account.nonce,
                account.controller,
                action.target,
                action.value,
                sha256(action.data),
                action.nextController,
                secret
            )
        );
    }

    /// @notice SHA-256 of several calls bound as one spend. The list hash is one word.
    /// @dev A failed call inside the list does not change this digest. The digest is the whole list.
    function multicallHash(address wallet, zHash.Call[] calldata calls, bytes32 nextController, bytes32 secret)
        public
        view
        returns (bytes32)
    {
        Account storage account = accounts[wallet];
        return sha256(
            abi.encode(
                MULTICALL_TAG,
                block.chainid,
                wallet,
                account.nonce,
                account.controller,
                sha256(abi.encode(calls)),
                nextController,
                secret
            )
        );
    }

    function commitmentCount(bytes32 key) external view returns (uint256) {
        return commits[key].length;
    }

    function commitments(bytes32 key, uint256 index)
        external
        view
        returns (bytes32 fingerprint, bytes32 digest, bool present)
    {
        if (index >= commits[key].length) return (bytes32(0), bytes32(0), false);
        Commit storage stored = commits[key][index];
        return (stored.fingerprint, stored.digest, stored.fingerprint != bytes32(0));
    }

    /// @notice The wallet address for `initialController`, before or after it is created.
    function predictWallet(bytes32 initialController) public view returns (address) {
        return _predict(implementation, initialController);
    }

    /// @notice Deploy the proxy for `initialController`, or return the one already deployed.
    function createWallet(bytes32 initialController) external payable returns (address wallet) {
        _pay(1);
        if (initialController == bytes32(0)) revert ZeroController();
        wallet = walletOf[initialController];
        if (wallet != address(0)) return wallet;
        wallet = _clone(initialController);
        walletOf[initialController] = wallet;
        accounts[wallet].controller = initialController;
        emit WalletCreated(initialController, wallet);
    }

    /// @notice Append a fingerprint and digest under `key`. A later commit does not replace an earlier one.
    /// @dev Transaction 1 of a spend. `key` is `commitmentKey(wallet, slot)`. The wallet address and the
    ///      secret are not in this transaction. Wait until this commitment has 20 confirmations, and
    ///      check it is the digest you intended, before `execute`.
    ///      The digest's next controller must be nonzero and different from `controller(wallet)`.
    ///      The hash of the next secret has to be saved before this transaction. Revealing a digest
    ///      that fails those checks leaves a void marker in the earliest slot, and this contract
    ///      has no later recovery key.
    function commit(bytes32 key, bytes32 fingerprint, bytes32 digest) external payable returns (uint256 index) {
        _pay(1);
        Commit[] storage list = commits[key];
        index = list.length;
        list.push(Commit({fingerprint: fingerprint, digest: digest}));
        emit Committed(key, index, fingerprint, digest);
    }

    /// @notice The index `processCommits` found for this secret, if the search has reached a verified commit.
    function resumeIndex(bytes32 key, bytes32 secret) external view returns (uint256 index, bool found) {
        Search storage search = searches[key][hashSecret(secret)];
        return (search.resumeIndex, search.found);
    }

    /// @notice Scan at most `maxIterations` entries for the earliest fingerprint that matches `secret`.
    /// @dev Junk before that commit takes one call per batch. A later commit that also matches is not selected.
    function processCommits(bytes32 key, bytes32 secret, uint256 maxIterations)
        external
        payable
        returns (bool found, uint256 index)
    {
        _pay(1);
        if (maxIterations == 0) revert ZeroIterations();
        Search storage search = searches[key][hashSecret(secret)];
        if (search.found) return (true, search.resumeIndex);

        Commit[] storage list = commits[key];
        uint256 end = search.cursor + maxIterations;
        if (end > list.length) end = list.length;
        for (uint256 i = search.cursor; i < end; ++i) {
            if (commitmentFingerprint(secret, list[i].digest) != list[i].fingerprint) continue;
            if (i < DIRECT_SCAN) return (true, i);
            search.found = true;
            search.resumeIndex = uint120(i);
            search.cursor = uint120(i + 1);
            return (true, i);
        }
        search.cursor = uint120(end);
        return (false, end);
    }

    /// @notice Run commit, processCommits, and execute calls in order, in this transaction.
    /// @dev Each call is isolated. A revert leaves the earlier calls in place and is reported in `BatchItem`.
    ///      The fee is one `ACTION_FEE` per call in the list, including a call that reverts.
    ///      A batch that returns `[true, false]` still keeps both fees.
    ///      Any other selector or an empty list reverts the whole batch.
    function batch(bytes[] calldata calls) external payable returns (bool[] memory ok) {
        uint256 n = calls.length;
        if (n == 0) revert BadBatch();
        _pay(n);
        ok = new bool[](n);
        for (uint256 i = 0; i < n; ++i) {
            bytes calldata call = calls[i];
            if (call.length < 4 || !_batchSelector(bytes4(call[:4]))) revert BadBatch();
            (bool success, bytes memory result) = address(this).call(call);
            ok[i] = success;
            emit BatchItem(i, success, result);
        }
    }

    /// @notice Reveal the secret, rotate, and run the committed call.
    /// @dev Transaction 2 of a spend, for example `execute(wallet, payAlice, s1)`. Send it only after
    ///      the intended `commit` has 20 confirmations. This function does not check that wait.
    ///      The wallet address is the proxy. Rotation happens first, then `execute` is tried.
    ///      A revert from that call emits `CallFailed` with an empty reason and the new controller stays.
    ///      `Executed` means the call returned success. A token `transfer` or
    ///      `transferFrom` whose first word is false is `CallFailed`, including when later
    ///      return bytes put the buffer over the cap. An empty token return is not that word.
    ///      Neither event is the token balance.
    ///      A committed next controller of zero or the current controller is replaced by a void
    ///      marker. That marker stays the match, and a cached search keeps its index, so a later
    ///      commitment cannot spend the revealed secret.
    function execute(address wallet, Action calldata action, bytes32 secret) public payable {
        if (entered) revert Reentered();
        _pay(1);
        entered = true;

        bytes32 operation = operationHash(wallet, action, secret);
        (uint256 executedNonce, bool live) = _consume(wallet, operation, action.nextController, secret);
        if (live) {
            try zHash(payable(wallet)).execute(action.target, action.value, action.data) returns (
                bool ok, bytes memory ret, uint256 size
            ) {
                if (ok && !_tokenReturnedFalse(action.data, ret)) {
                    emit Executed(wallet, executedNonce, operation, action.target, action.value, action.nextController);
                } else if (!ok && size > MAX_RETURN_BYTES) {
                    emit CallFailed(wallet, executedNonce, abi.encodeWithSelector(ReturnTooLarge.selector, size));
                } else {
                    emit CallFailed(wallet, executedNonce, ret);
                }
            } catch {
                emit CallFailed(wallet, executedNonce, "");
            }
        }
        entered = false;
    }

    /// @notice Reveal the secret, rotate once, and run every committed call.
    /// @dev One fee, one nonce, and one next controller for the whole list. A revert from one target
    ///      does not stop the later calls and does not undo the rotation. The list is one attempt.
    ///      If the wallet call reverts, including when it runs out of gas while running the list,
    ///      every transfer in the list rolls back and this function emits `CallFailed` with an empty
    ///      reason. The new controller stays, so that secret cannot be retried.
    ///      An empty list is that same outcome. The wallet reverts `BadCalls` after rotation.
    ///      Rejecting the list before rotation would leave the revealed secret unable to spend.
    ///      The count is checked before a commitment is submitted.
    ///      `CallsExecuted` means every call returned success. A token `transfer` that returns false,
    ///      or any failed call, is `CallFailed` for the spend and `CallItem` for that index.
    function executeCalls(address wallet, zHash.Call[] calldata calls, bytes32 nextController, bytes32 secret)
        public
        payable
    {
        if (entered) revert Reentered();
        _pay(1);
        entered = true;
        bytes32 operation = multicallHash(wallet, calls, nextController, secret);
        (uint256 executedNonce, bool live) = _consume(wallet, operation, nextController, secret);
        if (live) {
            try zHash(payable(wallet)).execute(calls) returns (
                bool[] memory ok, bytes[] memory ret, uint256[] memory size
            ) {
                bool all = true;
                for (uint256 i = 0; i < calls.length; ++i) {
                    if (!_callItem(wallet, executedNonce, i, calls[i], ok[i], ret[i], size[i])) all = false;
                }
                if (all) emit CallsExecuted(wallet, executedNonce, operation, nextController);
                else emit CallFailed(wallet, executedNonce, "");
            } catch {
                emit CallFailed(wallet, executedNonce, "");
            }
        }
        entered = false;
    }

    /// @dev Check the secret and the matching commitment, then rotate.
    ///      Balance is not checked here. A value the wallet cannot pay fails the call and keeps the new controller.
    function _consume(address wallet, bytes32 operation, bytes32 nextController, bytes32 secret)
        internal
        returns (uint256 executedNonce, bool live)
    {
        Account storage account = accounts[wallet];
        if (account.controller == bytes32(0)) revert UnknownWallet(wallet);
        if (hashSecret(secret) != account.controller) revert BadSecret();

        bytes32 key = commitmentKey(wallet, slotHash(secret));
        uint256 index = _locate(key, secret, operation);

        if (nextController == bytes32(0) || nextController == account.controller) {
            _void(key, secret, index);
            emit CommitVoided(wallet, index, operation);
            return (0, false);
        }

        executedNonce = account.nonce;
        account.controller = nextController;
        account.nonce = executedNonce + 1;
        live = true;
    }

    /// @dev The marker stays the earliest match, so a later commitment cannot spend this secret.
    ///      A match past the first 10 already has its search pinned by `processCommits`.
    function _void(bytes32 key, bytes32 secret, uint256 index) internal {
        commits[key][index] = Commit({fingerprint: commitmentFingerprint(secret, VOID_DIGEST), digest: VOID_DIGEST});
    }

    /// @dev The first stored commit whose fingerprint matches this secret is the one it opens.
    function _opened(bytes32 key, uint256 index, bytes32 secret, bytes32 operation) internal view returns (bool) {
        if (index >= commits[key].length) return false;
        Commit storage stored = commits[key][index];
        if (commitmentFingerprint(secret, stored.digest) != stored.fingerprint) return false;
        if (stored.digest != operation) revert NotCommitted(key);
        return true;
    }

    /// @dev The first 10 entries are read here. A later match is the index `processCommits` saved.
    function _locate(bytes32 key, bytes32 secret, bytes32 operation) internal view returns (uint256) {
        uint256 n = commits[key].length;
        uint256 limit = n < DIRECT_SCAN ? n : DIRECT_SCAN;
        for (uint256 i = 0; i < limit; ++i) {
            if (_opened(key, i, secret, operation)) return i;
        }
        if (n <= DIRECT_SCAN) revert NotCommitted(key);
        Search storage search = searches[key][hashSecret(secret)];
        if (!search.found) revert NotLocated(key);
        if (!_opened(key, search.resumeIndex, secret, operation)) revert NotCommitted(key);
        return search.resumeIndex;
    }

    function _batchSelector(bytes4 selector) internal pure returns (bool) {
        return selector == this.commit.selector || selector == this.processCommits.selector
            || selector == this.execute.selector || selector == this.executeCalls.selector;
    }

    function _callItem(
        address wallet,
        uint256 spentNonce,
        uint256 index,
        zHash.Call calldata call,
        bool ok,
        bytes memory ret,
        uint256 size
    ) internal returns (bool item) {
        item = ok && !_tokenReturnedFalse(call.data, ret);
        bytes memory reason =
            item ? ret : (!ok && size > MAX_RETURN_BYTES) ? abi.encodeWithSelector(ReturnTooLarge.selector, size) : ret;
        emit CallItem(wallet, spentNonce, index, item, reason);
    }

    /// @dev ERC-20 `transfer` and `transferFrom` report failure as a false boolean.
    ///      An empty return is not that boolean. The EVM call can still be a success.
    function _tokenReturnedFalse(bytes calldata data, bytes memory ret) internal pure returns (bool) {
        if (data.length < 4 || ret.length < 32) return false;
        bytes4 selector = bytes4(data[:4]);
        if (selector != TOKEN_TRANSFER && selector != TOKEN_TRANSFER_FROM) return false;
        bytes32 word;
        assembly ("memory-safe") {
            word := mload(add(ret, 32))
        }
        return word == bytes32(0);
    }

    /// @dev Minimal proxy, 62 bytes. Empty calldata stops immediately so a 2300-gas
    ///      `transfer` can deliver ETH. Every other call is delegated.
    function _initCode(address target) internal pure returns (bytes memory code) {
        code = abi.encodePacked(
            hex"3d603480600a3d3981f33615603257363d3d373d3d3d363d73",
            target,
            hex"5af43d82803e903d91603057fd5bf35b00"
        );
    }

    function _predict(address target, bytes32 salt) internal view returns (address) {
        bytes32 digest = keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, keccak256(_initCode(target))));
        return address(uint160(uint256(digest)));
    }

    function _clone(bytes32 salt) internal returns (address instance) {
        bytes memory code = _initCode(implementation);
        assembly ("memory-safe") {
            instance := create2(0, add(code, 0x20), mload(code), salt)
        }
        if (instance == address(0)) revert CloneFailed();
    }
}
