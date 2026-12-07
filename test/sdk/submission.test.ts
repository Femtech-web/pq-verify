import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  getAddress,
  keccak256,
  parseTransaction,
  serializeTransaction,
  toHex,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { anvil } from "viem/chains";
import { accountAbi, type Authorization } from "../../src/authorization.js";
import {
  persistSubmission,
  loadSubmission,
  inspectSubmission,
  broadcastSubmission,
  InvalidSubmissionError,
  SubmissionUncertainError,
  type SubmissionRecord,
} from "../../src/submission.js";

// Published Anvil development key. No network is used by these RPC-model tests.
const relayer = privateKeyToAccount(
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
);
const authorization: Authorization = {
  chainId: 31337,
  account: "0x1111111111111111111111111111111111111111",
  verifier: "0x2222222222222222222222222222222222222222",
  publicKey: `0x0000000600000003${"12".repeat(48)}`,
  signerEpoch: 1n,
  target: "0x3333333333333333333333333333333333333333",
  value: 0n,
  data: "0x12345678",
  nonce: 0n,
  deadline: 2000000000n,
};
const signature = "0x1234" as Hex; // The outbox treats a PQ signature as opaque approved bytes.
const execute = (a = authorization, sig = signature) =>
  encodeFunctionData({
    abi: accountAbi,
    functionName: "execute",
    args: [a.target, a.value, a.data, a.nonce, a.deadline, sig],
  });
async function raw(nonce = 0, changes: Record<string, unknown> = {}) {
  return relayer.signTransaction({
    chainId: 31337,
    type: "eip1559",
    nonce,
    gas: 600000n,
    maxFeePerGas: 2n,
    maxPriorityFeePerGas: 1n,
    to: authorization.account,
    value: 0n,
    data: execute(),
    ...changes,
  });
}
async function fixture(nonce = 0) {
  const dir = await mkdtemp(join(tmpdir(), "pq-outbox-"));
  const serialized = await raw(nonce);
  const record = await persistSubmission(
    dir,
    authorization,
    signature,
    serialized,
  );
  return { dir, record, serialized };
}

test("persistence requires a pre-existing durably provisioned directory", async () => {
  const parent = await mkdtemp(join(tmpdir(), "pq-outbox-parent-"));
  await assert.rejects(persistSubmission(join(parent, "missing", "outbox"), authorization, signature, await raw()), { code: "ENOENT" });
});

function model(record: SubmissionRecord) {
  const parsed = parseTransaction(record.serializedTransaction);
  const state = {
    chainId: 31337,
    latestNonce: 0,
    pendingNonce: 0,
    accountNonce: 0n,
    epoch: 1n,
    timestamp: 1000n,
    known: false,
    mined: false,
    reverted: false,
    blockHash: `0x${"ab".repeat(32)}` as Hex,
    canonicalHash: `0x${"ab".repeat(32)}` as Hex,
    receiptError: undefined as Error | undefined,
    transactionError: undefined as Error | undefined,
    lostAck: false,
    changedInput: false,
    sends: [] as Hex[],
    calls: 0,
  };
  const request = async ({
    method,
    params,
  }: {
    method: string;
    params?: readonly unknown[];
  }) => {
    state.calls++;
    switch (method) {
      case "eth_chainId":
        return toHex(state.chainId);
      case "eth_blockNumber":
        return "0x64";
      case "eth_getBlockByNumber":
        return {
          hash: state.canonicalHash,
          number: "0x64",
          timestamp: toHex(state.timestamp),
          transactions: [],
        };
      case "eth_call": {
        const call = params![0] as { data: Hex };
        const decoded = decodeFunctionData({
          abi: accountAbi,
          data: call.data,
        });
        switch (decoded.functionName) {
          case "verifier":
            return encodeAbiParameters(
              [{ type: "address" }],
              [authorization.verifier],
            );
          case "publicKey":
            return encodeAbiParameters(
              [{ type: "bytes" }],
              [authorization.publicKey],
            );
          case "nonce":
            return encodeAbiParameters(
              [{ type: "uint256" }],
              [state.accountNonce],
            );
          case "signerEpoch":
            return encodeAbiParameters([{ type: "uint256" }], [state.epoch]);
          case "maxValue":
            return encodeAbiParameters([{ type: "uint256" }], [0n]);
          default:
            throw new Error("Unexpected contract query in submission test");
        }
      }
      case "eth_getTransactionCount":
        return toHex(
          params![1] === "pending" ? state.pendingNonce : state.latestNonce,
        );
      case "eth_getTransactionReceipt": {
        if (state.receiptError) throw state.receiptError;
        if (!state.mined) return null;
        return {
          transactionHash: record.id,
          transactionIndex: "0x0",
          blockHash: state.blockHash,
          blockNumber: "0x64",
          from: record.sender,
          to: authorization.account,
          cumulativeGasUsed: "0x100",
          gasUsed: "0x100",
          effectiveGasPrice: "0x1",
          contractAddress: null,
          logs: [],
          logsBloom: `0x${"00".repeat(256)}`,
          status: state.reverted ? "0x0" : "0x1",
          type: "0x2",
        };
      }
      case "eth_getTransactionByHash": {
        if (state.transactionError) throw state.transactionError;
        if (!state.known && !state.mined) return null;
        return {
          hash: record.id,
          from: record.sender,
          to: authorization.account,
          input: state.changedInput ? "0xdeadbeef" : parsed.data,
          value: "0x0",
          nonce: toHex(record.nativeNonce),
          gas: "0x927c0",
          maxFeePerGas: "0x2",
          maxPriorityFeePerGas: "0x1",
          gasPrice: "0x2",
          chainId: toHex(31337),
          type: "0x2",
          r: parsed.r,
          s: parsed.s,
          v: toHex(parsed.v ?? 0n),
          yParity: toHex(parsed.yParity ?? 0),
          blockHash: state.mined ? state.blockHash : null,
          blockNumber: state.mined ? "0x64" : null,
          transactionIndex: state.mined ? "0x0" : null,
        };
      }
      case "eth_sendRawTransaction": {
        state.sends.push(params![0] as Hex);
        state.known = true;
        state.pendingNonce = Number(record.nativeNonce) + 1;
        if (state.lostAck)
          throw new Error(
            "Connection lost at https://secret-provider.example/API_CREDENTIAL",
          );
        return record.id;
      }
      default:
        throw new Error(`Unexpected RPC method ${method}`);
    }
  };
  const client = createPublicClient({
    chain: anvil,
    transport: custom({ request }, { retryCount: 0 }),
    cacheTime: 0,
  });
  return { client, state };
}

test("persist/load is canonical, immutable and bound to the exact pre-signed transaction", async () => {
  const { dir, record, serialized } = await fixture();
  const before = await readFile(record.file, "utf8");
  const saved = JSON.parse(before);
  assert.equal(saved.nativeNonce, "0");
  assert.equal(saved.authorization.nonce, "0");
  assert.equal(record.id, keccak256(serialized));
  assert.equal(record.sender, getAddress(relayer.address));
  assert(Object.isFrozen(record) && Object.isFrozen(record.authorization));
  assert.deepEqual(await loadSubmission(record.file), record);
  assert.deepEqual(
    await persistSubmission(dir, authorization, signature, serialized),
    record,
  );
  await assert.rejects(
    persistSubmission(
      dir,
      { ...authorization, verifier: authorization.target },
      signature,
      serialized,
    ),
    InvalidSubmissionError,
  );
  assert.equal(await readFile(record.file, "utf8"), before);
});

test("rejects alternate call, value, chain, transaction family and unsigned envelopes", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pq-outbox-invalid-"));
  const envelopes = [
    await raw(0, { to: authorization.target }),
    await raw(0, { value: 1n }),
    await raw(0, { chainId: 1 }),
    await raw(0, { data: `${execute()}00` }),
    await raw(0, { data: execute(authorization, "0x5678") }),
    await relayer.signTransaction({
      type: "eip2930",
      chainId: 31337,
      nonce: 0,
      gas: 600000n,
      gasPrice: 1n,
      accessList: [],
      to: authorization.account,
      value: 0n,
      data: execute(),
    }),
    await relayer.signTransaction({
      type: "legacy",
      nonce: 0,
      gas: 600000n,
      gasPrice: 1n,
      to: authorization.account,
      value: 0n,
      data: execute(),
    }),
    serializeTransaction({
      type: "eip1559",
      chainId: 31337,
      nonce: 0,
      gas: 600000n,
      maxFeePerGas: 2n,
      maxPriorityFeePerGas: 1n,
      to: authorization.account,
      value: 0n,
      data: execute(),
    }),
  ];
  for (const envelope of envelopes)
    await assert.rejects(
      persistSubmission(dir, authorization, signature, envelope),
      InvalidSubmissionError,
    );
  const legacy = await relayer.signTransaction({
    type: "legacy",
    chainId: 31337,
    nonce: 0,
    gas: 600000n,
    gasPrice: 1n,
    to: authorization.account,
    value: 0n,
    data: execute(),
  });
  assert.equal(
    (await persistSubmission(dir, authorization, signature, legacy)).sender,
    getAddress(relayer.address),
  );
});

test("corrupt, noncanonical or memory-tampered records fail before RPC", async () => {
  for (const mutate of [
    (s: Record<string, unknown>) => {
      s.id = `0x${"00".repeat(32)}`;
    },
    (s: Record<string, unknown>) => {
      s.nativeNonce = "00";
    },
    (s: Record<string, unknown>) => {
      s.unrecognized = true;
    },
    (s: Record<string, unknown>) => {
      s.serializedTransaction = "0x1234";
    },
  ]) {
    const { record } = await fixture();
    const { client, state } = model(record);
    const value = JSON.parse(await readFile(record.file, "utf8"));
    mutate(value);
    await writeFile(record.file, `${JSON.stringify(value, null, 2)}\n`);
    await assert.rejects(
      broadcastSubmission(client, record),
      InvalidSubmissionError,
    );
    assert.equal(state.calls, 0);
  }
  const { record } = await fixture();
  const { client, state } = model(record);
  await assert.rejects(
    broadcastSubmission(client, { ...record, nativeNonce: 2n }),
    InvalidSubmissionError,
  );
  assert.equal(state.calls, 0);
  await writeFile(record.file, '{"version":');
  await assert.rejects(loadSubmission(record.file), InvalidSubmissionError);
});

test("dropped transaction can resend only the same raw bytes; known pending avoids another send", async () => {
  const { record } = await fixture();
  const { client, state } = model(record);
  assert.deepEqual(await inspectSubmission(client, record), {
    status: "ready",
  });
  assert.deepEqual(await broadcastSubmission(client, record), {
    status: "pending",
  });
  assert.deepEqual(await broadcastSubmission(client, record), {
    status: "pending",
  });
  assert.deepEqual(state.sends, [record.serializedTransaction]);
});

test("lost acknowledgement exposes a safe known id; inspecting then retrying does not sign or resend", async () => {
  const { record } = await fixture();
  const { client, state } = model(record);
  state.lostAck = true;
  await assert.rejects(
    broadcastSubmission(client, record),
    (error: unknown) => {
      assert(error instanceof SubmissionUncertainError);
      assert.equal(error.submissionId, record.id);
      assert(!error.message.includes("secret-provider") && !("cause" in error));
      return true;
    },
  );
  assert.deepEqual(await broadcastSubmission(client, record), {
    status: "pending",
  });
  assert.deepEqual(state.sends, [record.serializedTransaction]);
});

test("consumed, replacement-pending and gap native nonces require review instead of resending", async () => {
  for (const [latest, pending, reason] of [
    [1, 1, "NATIVE_NONCE_CONSUMED"],
    [0, 1, "OTHER_PENDING_TRANSACTION"],
  ] as const) {
    const { record } = await fixture();
    const { client, state } = model(record);
    state.latestNonce = latest;
    state.pendingNonce = pending;
    assert.deepEqual(await broadcastSubmission(client, record), {
      status: "needs-review",
      reason,
    });
    assert.equal(state.sends.length, 0);
  }
  const { record } = await fixture(2);
  const { client, state } = model(record);
  assert.deepEqual(await broadcastSubmission(client, record), {
    status: "needs-review",
    reason: "NATIVE_NONCE_GAP",
  });
  assert.equal(state.sends.length, 0);
});

test("stale authorization and wrong chain stop a dropped-envelope retry", async () => {
  const cases = [
    {
      reason: "EXPIRED",
      change: (s: ReturnType<typeof model>["state"]) => {
        s.timestamp = authorization.deadline + 1n;
      },
    },
    {
      reason: "SIGNER_CHANGED",
      change: (s: ReturnType<typeof model>["state"]) => {
        s.epoch = 2n;
      },
    },
    {
      reason: "NONCE_CHANGED",
      change: (s: ReturnType<typeof model>["state"]) => {
        s.accountNonce = 1n;
      },
    },
    {
      reason: "CHAIN_MISMATCH",
      change: (s: ReturnType<typeof model>["state"]) => {
        s.chainId = 1;
      },
    },
  ];
  for (const item of cases) {
    const { record } = await fixture();
    const { client, state } = model(record);
    item.change(state);
    assert.deepEqual(await broadcastSubmission(client, record), {
      status: "needs-review",
      reason: item.reason,
    });
    assert.equal(state.sends.length, 0);
  }
});

test("mined success/revert is checked against canonical block and actual transaction every time", async () => {
  const { record } = await fixture();
  const { client, state } = model(record);
  state.mined = true;
  state.accountNonce = 1n;
  state.latestNonce = 1;
  state.pendingNonce = 1;
  const success = await inspectSubmission(client, record);
  assert.equal(success.status, "mined");
  assert.equal(success.execution, "success");
  state.reverted = true;
  assert.equal((await inspectSubmission(client, record)).execution, "reverted");
  state.canonicalHash = `0x${"cd".repeat(32)}`;
  assert.deepEqual(await broadcastSubmission(client, record), {
    status: "needs-review",
    reason: "NONCANONICAL_RECEIPT",
  });
  assert.equal(state.sends.length, 0);
});

test("receipt with altered actual transaction input is not accepted as proof", async () => {
  const { record } = await fixture();
  const { client, state } = model(record);
  state.mined = true;
  state.changedInput = true;
  assert.deepEqual(await inspectSubmission(client, record), {
    status: "needs-review",
    reason: "RECEIPT_TRANSACTION_MISMATCH",
  });
});

test("RPC failures are not treated as transaction absence or permission to resend", async () => {
  for (const field of ["receiptError", "transactionError"] as const) {
    const { record } = await fixture();
    const { client, state } = model(record);
    state[field] = new Error("offline");
    await assert.rejects(broadcastSubmission(client, record));
    assert.equal(state.sends.length, 0);
  }
});
