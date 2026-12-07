// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC2771Forwarder} from "@openzeppelin/contracts/metatx/ERC2771Forwarder.sol";

contract SlotWork {
    uint256 private cursor;
    mapping(uint256 => uint256) private data;

    function run(uint256 slots) external {
        uint256 start = cursor;
        for (uint256 i = start; i < start + slots; ++i) {
            data[i] = i + 1;
        }
        cursor = start + slots;
    }
}

/// An ERC-2771 recipient that catches its downstream failure, with a cheap catch path.
contract CatchingRecipient {
    address private immutable forwarder;
    SlotWork public immutable work;
    uint256 private completions = 1;

    constructor(address forwarder_, SlotWork work_) {
        forwarder = forwarder_;
        work = work_;
    }

    function isTrustedForwarder(address candidate) external view returns (bool) {
        return candidate == forwarder;
    }

    function completed() external view returns (bool) {
        return completions > 1;
    }

    function act(uint256 slots) external {
        try work.run(slots) {
            ++completions;
        } catch {}
    }
}

/// Comparison, not a criticism: OpenZeppelin's forwarder checks gasleft() after the call,
/// which detects a forwarded call that itself runs out of gas. It does not cover a recipient
/// that catches its own inner out-of-gas and returns normally. PQAccount therefore checks
/// before the call (as ERC-4337's EntryPoint and Safe do); see test/GasGriefing.t.sol.
contract ForwarderGasComparisonTest is Test {
    bytes32 private constant REQUEST_TYPEHASH = keccak256(
        "ForwardRequest(address from,address to,uint256 value,uint256 gas,uint256 nonce,uint48 deadline,bytes data)"
    );
    uint256 private constant SLOTS = 40;
    uint256 private constant REQUEST_GAS = 1_100_000;

    function test_postCallCheckDoesNotCoverACatchingRecipient() public {
        ERC2771Forwarder forwarder = new ERC2771Forwarder("comparison");
        CatchingRecipient recipient = new CatchingRecipient(address(forwarder), new SlotWork());
        (address from, uint256 key) = makeAddrAndKey("signer");
        bytes memory data = abi.encodeCall(CatchingRecipient.act, (SLOTS));
        uint48 deadline = uint48(block.timestamp + 1000);

        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("comparison"),
                keccak256("1"),
                block.chainid,
                address(forwarder)
            )
        );
        bytes32 structHash = keccak256(
            abi.encode(REQUEST_TYPEHASH, from, address(recipient), 0, REQUEST_GAS, 0, deadline, keccak256(data))
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, keccak256(abi.encodePacked(hex"1901", domain, structHash)));
        ERC2771Forwarder.ForwardRequestData memory request = ERC2771Forwarder.ForwardRequestData({
            from: from,
            to: address(recipient),
            value: 0,
            gas: REQUEST_GAS,
            deadline: deadline,
            data: data,
            signature: abi.encodePacked(r, s, v)
        });

        uint256 starved;
        uint256 completed;
        for (uint256 gasLimit = 900_000; gasLimit <= 1_500_000; gasLimit += 3_000) {
            uint256 snapshot = vm.snapshotState();
            try forwarder.execute{gas: gasLimit}(request) {
                if (forwarder.nonces(from) == 1 && !recipient.completed()) ++starved;
                if (recipient.completed()) ++completed;
            } catch {}
            vm.revertToState(snapshot);
        }
        emit log_named_uint("request consumed while the recipient's work was starved", starved);
        emit log_named_uint("completed the work", completed);
        assertGt(starved, 0, "the post-call check covered this case");
    }
}
