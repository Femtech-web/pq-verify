/** Disposable local evidence for real key replacement and subsequent control. */
import {
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  http,
  parseAbi,
  type Hex,
} from "viem";
import { anvil } from "viem/chains";
import { privateKeyToAccount } from "viem/accounts";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  accountAbi,
  authorizationDigest,
  prepareAuthorization,
} from "../../src/index.js";
import { signDigest } from "../../src/signing.js";

const rpc = process.env.LOCAL_RPC_URL ?? "http://127.0.0.1:8548";
if (!["localhost", "127.0.0.1", "[::1]"].includes(new URL(rpc).hostname))
  throw new Error("Rotation evidence is local only");
const client = createPublicClient({ chain: anvil, transport: http(rpc) });
if ((await client.getChainId()) !== 31337)
  throw new Error("Rotation evidence requires local chain 31337");
const wallet = createWalletClient({
  chain: anvil,
  transport: http(rpc),
  account: privateKeyToAccount(
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
  ),
});
const original = JSON.parse(readFileSync("evidence/local.json", "utf8"));
const state = JSON.parse(readFileSync(".secrets/local-demo.json", "utf8"));
const binary = resolve("signer/pq-lms");
const newDirectory = mkdtempSync(resolve(".secrets/local-replacement-"));
const start = performance.now();
const replacement = JSON.parse(
  execFileSync(binary, ["keygen", "--dir", newDirectory], { encoding: "utf8" }),
) as { publicKey: Hex };
const newKeyGenerationMs = performance.now() - start;
const block = await client.getBlock();
const action = await prepareAuthorization(client, original.account, {
  target: original.account,
  value: 0n,
  data: encodeFunctionData({
    abi: accountAbi,
    functionName: "rotateSigner",
    args: [original.verifier, replacement.publicKey],
  }),
  deadline: block.timestamp + 3600n,
});
if (action.publicKey !== state.publicKey)
  throw new Error("Local signing state does not match account");
const signature = signDigest(
  binary,
  state.keyDirectory,
  authorizationDigest(action),
);
const hash = await wallet.writeContract({
  address: action.account,
  abi: accountAbi,
  functionName: "execute",
  args: [
    action.target,
    action.value,
    action.data,
    action.nonce,
    action.deadline,
    signature,
  ],
});
const receipt = await client.waitForTransactionReceipt({ hash });
if (receipt.status !== "success") throw new Error("Rotation failed");
const key = await client.readContract({
  address: action.account,
  abi: accountAbi,
  functionName: "publicKey",
});
if (key !== replacement.publicKey)
  throw new Error("Replacement key not installed");
const json = (value: unknown) =>
  JSON.stringify(
    value,
    (_, item: unknown) => (typeof item === "bigint" ? item.toString() : item),
    2,
  ) + "\n";
writeFileSync(
  "evidence/local-rotation.json",
  json({
    ...action,
    signature,
    digest: authorizationDigest(action),
    transactionHash: hash,
    expected: {
      getter: encodeFunctionData({
        abi: accountAbi,
        functionName: "signerEpoch",
      }),
      before: `0x${action.signerEpoch.toString(16).padStart(64, "0")}`,
      after: `0x${(action.signerEpoch + 1n).toString(16).padStart(64, "0")}`,
    },
    replacementPublicKey: replacement.publicKey,
    measurements: { fullRotationGas: receipt.gasUsed, newKeyGenerationMs },
    environment: { network: "local-anvil", evmVersion: "cancun" },
  }),
);
// The replacement key must actually control a subsequent observable action.
const counterAbi = parseAbi([
  "function setNumber(uint256)",
  "function number() view returns (uint256)",
]);
const next = await prepareAuthorization(client, action.account, {
  target: original.target,
  value: 0n,
  data: encodeFunctionData({
    abi: counterAbi,
    functionName: "setNumber",
    args: [43n],
  }),
  deadline: action.deadline,
});
const nextSignature = signDigest(
  binary,
  newDirectory,
  authorizationDigest(next),
);
const nextHash = await wallet.writeContract({
  address: next.account,
  abi: accountAbi,
  functionName: "execute",
  args: [
    next.target,
    next.value,
    next.data,
    next.nonce,
    next.deadline,
    nextSignature,
  ],
});
const nextReceipt = await client.waitForTransactionReceipt({ hash: nextHash });
if (
  nextReceipt.status !== "success" ||
  (await client.readContract({
    address: original.target,
    abi: counterAbi,
    functionName: "number",
  })) !== 43n
)
  throw new Error("Replacement key failed to authorize the next action");
writeFileSync(
  "evidence/local-after-rotation.json",
  json({
    ...next,
    signature: nextSignature,
    digest: authorizationDigest(next),
    transactionHash: nextHash,
    expected: {
      getter: encodeFunctionData({ abi: counterAbi, functionName: "number" }),
      before: `0x${(42).toString(16).padStart(64, "0")}`,
      after: `0x${(43).toString(16).padStart(64, "0")}`,
    },
    environment: { network: "local-anvil", evmVersion: "cancun" },
  }),
);
console.log(
  `Local rotation used ${receipt.gasUsed} gas; replacement key changed counter to 43.`,
);

state.keyDirectory = newDirectory;
state.publicKey = replacement.publicKey;
writeFileSync(".secrets/local-demo.json", json(state), { mode: 0o600 });
