// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "../interfaces/IERC7913SignatureVerifier.sol";

/// @notice Experimental reference account with one ERC-7913 signer and sequential authorizations.
/// @dev No delegatecall, upgrade proxy, ERC-4337 or ERC-1271 claim. Relayers are untrusted.
contract PQAccount {
    bytes32 public constant CALL_TYPEHASH = keccak256(
        "Call(address target,uint256 value,bytes32 dataHash,uint256 callGas,uint256 nonce,uint256 deadline,bytes32 signerHash,uint256 signerEpoch)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    address public verifier;
    bytes public publicKey;
    uint256 public nonce;
    uint256 public signerEpoch;
    uint256 public immutable maxValue;
    bool private executing;

    /// @dev Upper bound on what the CALL opcode itself spends before forwarding gas: cold
    /// account access (2,600), EIP-7702 delegation access (2,600), value transfer (9,000)
    /// and new-account creation (25,000), with margin.
    uint256 private constant CALL_OVERHEAD = 50_000;

    error InvalidSigner();
    error InvalidNonce();
    error Expired();
    error ValueLimit();
    error InvalidSignature();
    error ReentrantExecution();
    error OnlySelf();
    error ExecutionFailed(bytes reason);
    error InsufficientGas();

    event Executed(uint256 indexed nonce, address indexed target, uint256 value, bytes32 dataHash);
    event SignerRotated(address indexed verifier, bytes publicKey);

    constructor(address verifier_, bytes memory publicKey_, uint256 maxValue_) {
        _setSigner(verifier_, publicKey_);
        maxValue = maxValue_;
    }

    receive() external payable {}

    function signerHash() public view returns (bytes32) {
        return keccak256(abi.encodePacked(verifier, publicKey));
    }

    function domainSeparator() public view returns (bytes32) {
        return
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("PQAccount"), keccak256("2"), block.chainid, address(this)));
    }

    function authorizationDigest(
        address target,
        uint256 value,
        bytes calldata data,
        uint256 callGas,
        uint256 actionNonce,
        uint256 deadline
    ) public view returns (bytes32) {
        bytes32 callHash = keccak256(
            abi.encode(
                CALL_TYPEHASH, target, value, keccak256(data), callGas, actionNonce, deadline, signerHash(), signerEpoch
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), callHash));
    }

    /// @notice Executes a call signed by the current signer. Anyone may relay it.
    /// @param callGas Gas the signer committed to the call. The relayer must supply enough
    /// for the target to receive all of it, or the whole transaction reverts.
    function execute(
        address target,
        uint256 value,
        bytes calldata data,
        uint256 callGas,
        uint256 actionNonce,
        uint256 deadline,
        bytes calldata signature
    ) external returns (bytes memory result) {
        if (executing) revert ReentrantExecution();
        if (actionNonce != nonce) revert InvalidNonce();
        if (block.timestamp > deadline) revert Expired();
        if (value > maxValue) revert ValueLimit();
        bytes32 digest = authorizationDigest(target, value, data, callGas, actionNonce, deadline);
        // The stored verifier/key are used; a relayer cannot supply substitutes.
        try IERC7913SignatureVerifier(verifier).verify(publicKey, digest, signature) returns (bytes4 magic) {
            if (magic != IERC7913SignatureVerifier.verify.selector) revert InvalidSignature();
        } catch {
            revert InvalidSignature();
        }
        executing = true;
        nonce = actionNonce + 1;
        bool success;
        (success, result) = _call(target, value, data, callGas);
        if (!success) revert ExecutionFailed(result);
        executing = false;
        emit Executed(actionNonce, target, value, keccak256(data));
    }

    /// @notice Rotate through a signed execute(address(this), 0, rotateSigner(...), callGas, ...).
    /// @dev The old signer authorizes the exact new verifier and key. Nonce never resets.
    function rotateSigner(address verifier_, bytes calldata publicKey_) external {
        if (msg.sender != address(this) || !executing) revert OnlySelf();
        _setSigner(verifier_, publicKey_);
    }

    /// @dev Calls `target` with exactly `callGas`. EIP-150 forwards at most 63/64 of the gas
    /// left, so a relayer could otherwise starve a target that catches its own failures while
    /// the nonce is still consumed. Checking before the call that 63/64 of what remains covers
    /// `callGas` guarantees the target receives all of it; otherwise everything reverts and
    /// the authorization stays unused. The call is in assembly so that no memory copy runs
    /// between the check and the CALL.
    function _call(address target, uint256 value, bytes calldata data, uint256 callGas)
        private
        returns (bool success, bytes memory result)
    {
        bytes memory payload = data;
        if (gasleft() < callGas + callGas / 63 + CALL_OVERHEAD) revert InsufficientGas();
        assembly ("memory-safe") {
            success := call(callGas, target, value, add(payload, 0x20), mload(payload), 0, 0)
            result := mload(0x40)
            mstore(result, returndatasize())
            returndatacopy(add(result, 0x20), 0, returndatasize())
            mstore(0x40, add(add(result, 0x20), and(add(returndatasize(), 0x1f), not(0x1f))))
        }
    }

    function _setSigner(address verifier_, bytes memory publicKey_) private {
        if (verifier_.code.length == 0 || publicKey_.length == 0) revert InvalidSigner();
        verifier = verifier_;
        publicKey = publicKey_;
        ++signerEpoch;
        emit SignerRotated(verifier_, publicKey_);
    }
}
