// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {FrameworkHarness, ResponseVerifier, ERC7913LMSVerifier, ERC7913HSSVerifier} from "../contracts/FrameworkHarness.sol";
import {OZLMSAccount} from "../contracts/OZLMSAccount.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/draft-IERC4337.sol";

contract FrameworkBoundaryTest {
    FrameworkHarness private harness = new FrameworkHarness();

    function _checkResponse(uint8 behavior) private returns (bool) {
        return harness.check(abi.encodePacked(address(new ResponseVerifier(behavior)), hex"01"), bytes32(0), "");
    }

    function _developmentKey() private pure returns (bytes memory) {
        return abi.encodePacked(uint32(6), uint32(3), bytes16(0), bytes32(0));
    }

    function testExactERC7913MagicAccepted() public { require(_checkResponse(0)); }
    function testERC1271MagicRejected() public { require(!_checkResponse(1)); }
    function testShortMagicReturnRejected() public { require(!_checkResponse(2)); }
    function testEmptyReturnRejected() public { require(!_checkResponse(3)); }
    function testVerifierRevertRejected() public { require(!_checkResponse(4)); }
    function testMagicWithDirtyPaddingRejected() public { require(!_checkResponse(5)); }
    function testTruncatedSignerRejected() public view { require(!harness.check(hex"010203", bytes32(0), "")); }
    function testMalformedLMSRejected() public {
        require(!harness.check(abi.encodePacked(address(new ERC7913LMSVerifier()), hex"01"), bytes32(0), hex"010203"));
    }
    function testMalformedHSSRejected() public {
        require(!harness.check(abi.encodePacked(address(new ERC7913HSSVerifier()), hex"01"), bytes32(0), hex"010203"));
    }
    function testUnauthorizedSignerRotationRejected() public {
        ERC7913LMSVerifier verifier = new ERC7913LMSVerifier();
        OZLMSAccount account = new OZLMSAccount(address(verifier), _developmentKey());
        (bool success, bytes memory result) = address(account).call(abi.encodeCall(account.setSigner, (abi.encodePacked(address(verifier), _developmentKey()))));
        require(!success && bytes4(result) == OZLMSAccount.OnlySelf.selector);
    }
    function testUnauthorizedBatchExecutionRejected() public {
        OZLMSAccount account = new OZLMSAccount(address(new ERC7913LMSVerifier()), _developmentKey());
        (bool success,) = address(account).call(abi.encodeCall(account.execute, (bytes32(uint256(1) << 248), "")));
        require(!success);
    }
    function testWrongLMSProfileRejected() public {
        bytes memory key = abi.encodePacked(uint32(6), uint32(4), bytes16(0), bytes32(0));
        try new OZLMSAccount(address(new ERC7913LMSVerifier()), key) { revert("accepted wrong profile"); }
        catch (bytes memory result) { require(bytes4(result) == OZLMSAccount.InvalidSignerPolicy.selector); }
    }
    function testUntestedEntryPointPathIsDisabled() public {
        OZLMSAccount account = new OZLMSAccount(address(new ERC7913LMSVerifier()), _developmentKey());
        PackedUserOperation memory op;
        (bool success, bytes memory result) = address(account).call(abi.encodeCall(account.validateUserOp, (op, bytes32(0), 0)));
        require(!success && bytes4(result) == OZLMSAccount.EntryPointDisabled.selector);
    }
}
