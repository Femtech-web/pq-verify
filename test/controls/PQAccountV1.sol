// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "../../contracts/interfaces/IERC7913SignatureVerifier.sol";

/// @notice Test-only copy of PQAccount before the gas fix (tag v0.1.0). Negative control:
/// it does not commit to a gas amount, so a relayer can starve a target that catches failures.
/// @dev No delegatecall, upgrade proxy, ERC-4337 or ERC-1271 claim. Relayers are untrusted.
contract PQAccountV1 {
    bytes32 public constant CALL_TYPEHASH = keccak256(
        "Call(address target,uint256 value,bytes32 dataHash,uint256 nonce,uint256 deadline,bytes32 signerHash,uint256 signerEpoch)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    address public verifier;
    bytes public publicKey;
    uint256 public nonce;
    uint256 public signerEpoch;
    uint256 public immutable maxValue;
    bool private executing;

    error InvalidSigner();
    error InvalidNonce();
    error Expired();
    error ValueLimit();
    error InvalidSignature();
    error ReentrantExecution();
    error OnlySelf();
    error ExecutionFailed(bytes reason);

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
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("PQAccount"), keccak256("1"), block.chainid, address(this)));
    }

    function authorizationDigest(
        address target,
        uint256 value,
        bytes calldata data,
        uint256 actionNonce,
        uint256 deadline
    ) public view returns (bytes32) {
        bytes32 callHash = keccak256(
            abi.encode(CALL_TYPEHASH, target, value, keccak256(data), actionNonce, deadline, signerHash(), signerEpoch)
        );
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), callHash));
    }

    function execute(
        address target,
        uint256 value,
        bytes calldata data,
        uint256 actionNonce,
        uint256 deadline,
        bytes calldata signature
    ) external returns (bytes memory result) {
        if (executing) revert ReentrantExecution();
        if (actionNonce != nonce) revert InvalidNonce();
        if (block.timestamp > deadline) revert Expired();
        if (value > maxValue) revert ValueLimit();
        bytes32 digest = authorizationDigest(target, value, data, actionNonce, deadline);
        // The stored verifier/key are used; a relayer cannot supply substitutes.
        try IERC7913SignatureVerifier(verifier).verify(publicKey, digest, signature) returns (bytes4 magic) {
            if (magic != IERC7913SignatureVerifier.verify.selector) revert InvalidSignature();
        } catch {
            revert InvalidSignature();
        }
        executing = true;
        nonce = actionNonce + 1;
        bool success;
        (success, result) = target.call{value: value}(data);
        if (!success) revert ExecutionFailed(result);
        executing = false;
        emit Executed(actionNonce, target, value, keccak256(data));
    }

    /// @notice Rotate through a signed execute(address(this), 0, rotateSigner(...), ...).
    /// @dev The old signer authorizes the exact new verifier and key. Nonce never resets.
    function rotateSigner(address verifier_, bytes calldata publicKey_) external {
        if (msg.sender != address(this) || !executing) revert OnlySelf();
        _setSigner(verifier_, publicKey_);
    }

    function _setSigner(address verifier_, bytes memory publicKey_) private {
        if (verifier_.code.length == 0 || publicKey_.length == 0) revert InvalidSigner();
        verifier = verifier_;
        publicKey = publicKey_;
        ++signerEpoch;
        emit SignerRotated(verifier_, publicKey_);
    }
}
