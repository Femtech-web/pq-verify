import { ethers, fhevm } from "hardhat";
import { FhevmType } from "@fhevm/hardhat-plugin";
import { Contract, Wallet, getBytes, hexlify } from "ethers";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve, join } from "node:path";

// Gas committed to the FHE counter call; the encrypted increment needs well under this.
const CALL_GAS = 2_000_000n;

const root = resolve(__dirname, "../../..");
const resultPath = join(root, "evidence/zama-sepolia.json");
const CAP = 20_000_000_000_000_000n;
let stage = "configuration";
// Preserve public receipts and fee reservations if an external service fails.
// This file contains no secret signing material.
const result: Record<string, unknown> = existsSync(resultPath)
  ? JSON.parse(readFileSync(resultPath, "utf8"))
  : {
      status: "incomplete",
      chainId: 11155111,
      network: "sepolia",
      fhevmMode: "live",
      auditStatus: "not professionally audited",
    };
const save = () =>
  writeFileSync(
    resultPath,
    JSON.stringify(
      result,
      (_, v) => (typeof v === "bigint" ? v.toString() : v),
      2,
    ) + "\n",
  );

async function main() {
  if ((await ethers.provider.getNetwork()).chainId !== 11155111n)
    throw new Error("Wrong chain");
  stage = "initializing live FHE client";
  await fhevm.initializeCLIApi();
  if (fhevm.isMock) throw new Error("Live script refuses a mock FHEVM network");
  stage = "configuration";
  const original = JSON.parse(
    readFileSync(join(root, "evidence/sepolia.json"), "utf8"),
  );
  const session = JSON.parse(
    readFileSync(join(root, ".secrets/sepolia-demo.json"), "utf8"),
  );
  const [relayer] = await ethers.getSigners();
  const accountAddress: string = ethers.getAddress(original.account);
  const verifierAddress: string = ethers.getAddress(original.verifier);
  const publicKey: string = original.publicKey;
  if (
    accountAddress.toLowerCase() !==
    session.deployments.PQAccount.address.toLowerCase()
  )
    throw new Error("Session/account mismatch");
  const art = JSON.parse(
    readFileSync(join(root, "out/PQAccount.sol/PQAccount.json"), "utf8"),
  );
  const account = new Contract(accountAddress, art.abi, relayer);
  if (
    (await account.publicKey()).toLowerCase() !== publicKey.toLowerCase() ||
    (await account.verifier()).toLowerCase() !== verifierAddress.toLowerCase()
  )
    throw new Error("Signer configuration changed");
  mkdirSync(join(root, ".secrets"), { recursive: true, mode: 0o700 });
  const viewerFile = join(root, ".secrets/zama-viewer.json");
  if (!existsSync(viewerFile)) {
    const fresh = Wallet.createRandom();
    writeFileSync(
      viewerFile,
      JSON.stringify({ privateKey: fresh.privateKey, address: fresh.address }) +
        "\n",
      { mode: 0o600, flag: "wx" },
    );
  }
  const viewerInfo = JSON.parse(readFileSync(viewerFile, "utf8"));
  const viewer = new Wallet(viewerInfo.privateKey, ethers.provider);
  if (
    viewer.address.toLowerCase() === relayer.address.toLowerCase() ||
    viewer.address.toLowerCase() !== viewerInfo.address.toLowerCase()
  )
    throw new Error("Viewer separation failed");
  if (
    result.account &&
    String(result.account).toLowerCase() !== accountAddress.toLowerCase()
  )
    throw new Error("Existing FHE evidence belongs to another account");
  if (result.viewer && result.viewer !== viewer.address)
    throw new Error("Existing FHE evidence belongs to another viewer");
  let maximumFees = BigInt(session.maximumFees);
  const previousFees = BigInt(String(result.maximumFees ?? "0"));
  if (previousFees > maximumFees) maximumFees = previousFees;
  const receipts = (result.receipts ?? {}) as Record<string, unknown>;
  const negatives = (result.negatives ?? []) as Record<string, unknown>[];
  result.status = "incomplete";
  result.originalEvidence = "evidence/sepolia.json";
  result.account = accountAddress;
  result.verifier = verifierAddress;
  result.publicKey = publicKey;
  result.viewer = viewer.address;
  result.relayer = relayer.address;
  result.receipts = receipts;
  result.negatives = negatives;
  result.environment = {
    compiler: "0.8.27",
    evmVersion: "cancun",
    optimizerRuns: 800,
    solidityFhevm: "0.11.1",
    hardhatPlugin: "0.4.2",
    relayerSdk: "0.4.1",
  };
  const sourceHashes = Object.fromEntries(
    [
      "contracts/ConfidentialCounter.sol",
      "hardhat.config.ts",
      "package-lock.json",
    ].map((file) => [
      file,
      createHash("sha256")
        .update(readFileSync(resolve(__dirname, "..", file)))
        .digest("hex"),
    ]),
  );
  if (
    result.sourceSha256 &&
    JSON.stringify(result.sourceSha256) !== JSON.stringify(sourceHashes)
  )
    throw new Error(
      "Example source changed after its deployment session began",
    );
  result.sourceSha256 = sourceHashes;
  save();
  async function waitForReceipt(hash: string) {
    const until = Date.now() + 180_000;
    while (Date.now() < until) {
      const receipt = await ethers.provider.getTransactionReceipt(hash);
      if (receipt) return receipt;
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
    throw new Error("Timed out waiting for the saved transaction receipt");
  }
  async function send(
    label: string,
    request: { to?: string; data?: string; value?: bigint },
  ) {
    stage = label;
    const previous = receipts[label] as { transactionHash: string } | undefined;
    let receipt;
    if (previous?.transactionHash) {
      receipt = await waitForReceipt(previous.transactionHash);
    } else {
      const estimated = await relayer.estimateGas(request);
      const gasLimit = (estimated * 12n + 9n) / 10n;
      const gasPrice = (await ethers.provider.getFeeData()).gasPrice;
      if (gasPrice === null || gasPrice > 100_000_000_000n)
        throw new Error("Unexpected gas price");
      maximumFees += gasLimit * gasPrice;
      if (maximumFees > CAP)
        throw new Error("Combined demonstration exceeds testnet fee cap");
      result.maximumFees = maximumFees;
      save();
      const tx = await relayer.sendTransaction({
        ...request,
        gasLimit,
        gasPrice,
      });
      receipts[label] = { transactionHash: tx.hash, status: "pending" };
      save();
      receipt = await waitForReceipt(tx.hash);
    }
    if (!receipt || receipt.status !== 1) throw new Error("Transaction failed");
    receipts[label] = {
      transactionHash: receipt.hash,
      blockNumber: receipt.blockNumber,
      status: "success",
      gasUsed: receipt.gasUsed,
      gasPrice: receipt.gasPrice,
    };
    save();
    return receipt;
  }
  const factory = await ethers.getContractFactory(
    "ConfidentialCounter",
    relayer,
  );
  const counterDeploy = await factory.getDeployTransaction(
    accountAddress,
    viewer.address,
  );
  const deployReceipt = await send("ConfidentialCounterDeployment", {
    data: counterDeploy.data,
  });
  if (!deployReceipt.contractAddress)
    throw new Error("Missing contract address");
  const counter = factory.attach(deployReceipt.contractAddress) as Contract;
  const counterAddress = await counter.getAddress();
  result.counter = counterAddress;
  result.runtimeCode = await ethers.provider.getCode(counterAddress);
  save();
  stage = "encrypting account-bound input";
  let data: string;
  if (result.authorization) {
    data = (result.authorization as { data: string }).data;
  } else {
    const encrypted = await fhevm
      .createEncryptedInput(counterAddress, accountAddress)
      .add64(7n)
      .encrypt();
    data = counter.interface.encodeFunctionData("increment", [
      encrypted.handles[0],
      encrypted.inputProof,
    ]);
  }
  async function prepare(payload: string) {
    const block = await ethers.provider.getBlock("latest");
    if (!block) throw new Error("Missing authorization block");
    const snapshot = { blockTag: block.number };
    const nonce: bigint = await account.nonce(snapshot);
    const signerEpoch: bigint = await account.signerEpoch(snapshot);
    const deadline = BigInt(block.timestamp) + 3600n;
    const digest: string = await account.authorizationDigest(
      counterAddress,
      0n,
      payload,
      CALL_GAS,
      nonce,
      deadline,
      snapshot,
    );
    const signed = JSON.parse(
      execFileSync(
        join(root, "signer/pq-lms"),
        ["sign", "--dir", session.keyDirectory, "--digest", digest],
        { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
      ),
    );
    return {
      account: accountAddress,
      chainId: 11155111,
      verifier: verifierAddress,
      publicKey,
      signerEpoch,
      authorizationBlock: block.number,
      target: counterAddress,
      value: 0n,
      data: payload,
      callGas: CALL_GAS,
      nonce,
      deadline,
      digest,
      signature: signed.signature,
      signingLeaf: signed.leaf,
    };
  }
  type Action = Awaited<ReturnType<typeof prepare>>;
  const encode = (a: Action) =>
    account.interface.encodeFunctionData("execute", [
      a.target,
      0n,
      a.data,
      a.callGas,
      a.nonce,
      a.deadline,
      a.signature,
    ]);
  async function denied(
    label: string,
    request: { to: string; data: string },
    expectedSelector: string,
  ) {
    if (negatives.some((item) => item.name === label)) return;
    stage = label;
    let rejected = false;
    let selector: string | undefined;
    let observedRevertData: string | undefined;
    const block = await ethers.provider.getBlock("latest");
    if (!block) throw new Error("Missing refusal observation block");
    const blockNumber = block.number;
    try {
      await ethers.provider.call({
        ...request,
        from: relayer.address,
        blockTag: blockNumber,
      });
    } catch (error) {
      rejected = true;
      const e = error as {
        data?: unknown;
        error?: { data?: unknown };
        info?: { error?: { data?: unknown } };
      };
      const data = e.data ?? e.error?.data ?? e.info?.error?.data;
      if (typeof data === "string") {
        observedRevertData = data;
        selector = data.slice(0, 10);
      }
    }
    if (!rejected || selector !== expectedSelector)
      throw new Error("Negative control did not produce the expected refusal");
    let nestedSelector: string | undefined;
    if (label === "reused-ciphertext-fresh-authorization") {
      const outer = account.interface.parseError(observedRevertData!);
      nestedSelector = String(outer?.args[0]).slice(0, 10);
      if (
        nestedSelector !==
        counter.interface.getError("InputAlreadyConsumed")!.selector
      )
        throw new Error(
          "Duplicate input refusal did not identify InputAlreadyConsumed",
        );
    }
    negatives.push({
      name: label,
      method: "eth_call",
      blockNumber,
      from: relayer.address,
      ...request,
      expectedSelector,
      observedSelector: selector,
      observedRevertData,
      nestedSelector,
      rejected,
    });
    save();
  }
  function restoreAction(value: unknown): Action {
    const prior = value as Action;
    return {
      ...prior,
      value: 0n,
      nonce: BigInt(prior.nonce),
      deadline: BigInt(prior.deadline),
    };
  }
  const a = result.authorization
    ? restoreAction(result.authorization)
    : await prepare(data);
  result.authorization = a;
  save();
  const nonceError = account.interface.getError("InvalidNonce")!.selector;
  const signatureError =
    account.interface.getError("InvalidSignature")!.selector;
  const executionError =
    account.interface.getError("ExecutionFailed")!.selector;
  if (!receipts.AuthorizedEncryptedIncrement) {
    await denied(
      "direct-relayer-call",
      { to: counterAddress, data },
      counter.interface.getError("OnlyPQAccount")!.selector,
    );
    await denied(
      "modified-calldata",
      { to: accountAddress, data: encode({ ...a, data: a.data + "00" }) },
      signatureError,
    );
    const mutated = getBytes(a.signature);
    mutated[50] ^= 1;
    await denied(
      "invalid-lms-signature",
      {
        to: accountAddress,
        data: encode({ ...a, signature: hexlify(mutated) }),
      },
      signatureError,
    );
  }
  const actionReceipt = await send("AuthorizedEncryptedIncrement", {
    to: accountAddress,
    data: encode(a),
  });
  const observation = { blockTag: actionReceipt.blockNumber };
  const handle: string = await counter.encryptedCount(observation);
  if (handle === ethers.ZeroHash) throw new Error("Uninitialized ciphertext");
  result.encryptedHandle = handle;
  result.acl = {
    viewer: await counter.canDecrypt(viewer.address, observation),
    relayer: await counter.canDecrypt(relayer.address, observation),
    blockNumber: actionReceipt.blockNumber,
  };
  save();
  if (
    !(result.acl as { viewer: boolean }).viewer ||
    (result.acl as { relayer: boolean }).relayer
  )
    throw new Error("Unexpected decryption ACL");
  await denied(
    "replayed-authorization",
    { to: accountAddress, data: encode(a) },
    nonceError,
  );
  const reused = result.reusedInputAuthorization
    ? restoreAction(result.reusedInputAuthorization)
    : await prepare(data);
  await denied(
    "reused-ciphertext-fresh-authorization",
    { to: accountAddress, data: encode(reused) },
    executionError,
  );
  result.reusedInputAuthorization = reused;
  let wrongAction: Action;
  if (result.wrongCallerAuthorization) {
    wrongAction = restoreAction(result.wrongCallerAuthorization);
  } else {
    const wrong = await fhevm
      .createEncryptedInput(counterAddress, relayer.address)
      .add64(9n)
      .encrypt();
    wrongAction = await prepare(
      counter.interface.encodeFunctionData("increment", [
        wrong.handles[0],
        wrong.inputProof,
      ]),
    );
  }
  await denied(
    "proof-bound-to-relayer",
    { to: accountAddress, data: encode(wrongAction) },
    executionError,
  );
  result.wrongCallerAuthorization = wrongAction;
  stage = "authorized viewer decryption";
  const clear = await fhevm.userDecryptEuint(
    FhevmType.euint64,
    handle,
    counterAddress,
    viewer,
  );
  if (clear !== 7n) throw new Error("Unexpected decrypted result");
  result.viewerDecryption = { value: clear, expected: "7", matches: true };
  save();
  stage = "unauthorized relayer decryption";
  let relayerDenied = false;
  try {
    await fhevm.userDecryptEuint(
      FhevmType.euint64,
      handle,
      counterAddress,
      relayer,
    );
  } catch (error) {
    const message = error instanceof Error ? error.message.toLowerCase() : "";
    const address = relayer.address.toLowerCase();
    const suffix = `${address} is not authorized to user decrypt handle ${handle.toLowerCase()}!`;
    relayerDenied =
      message.includes(`user ${suffix}`) ||
      message.includes(`user address ${suffix}`);
  }
  if (!relayerDenied)
    throw new Error(
      "Expected an explicit ACL denial for the relayer and exact handle",
    );
  result.relayerDecryption = {
    rejected: true,
    reason:
      "Explicit user-decryption ACL denial for the relayer and exact ciphertext handle",
  };
  result.accountNonceAfter = await account.nonce();
  if (result.accountNonceAfter !== a.nonce + 1n)
    throw new Error("Unexpected account nonce");
  result.sourceCommit = execFileSync("git", ["rev-parse", "HEAD"], {
    cwd: root,
    encoding: "utf8",
  }).trim();
  result.sourceDirty =
    execFileSync("git", ["status", "--porcelain"], {
      cwd: root,
      encoding: "utf8",
    }).trim().length > 0;
  delete result.failedStage;
  delete result.failedReason;
  result.status = "complete";
  result.claims = {
    authorization: "real LMS signature through the existing Sepolia account",
    computation: "live Zama encrypted uint64 addition",
    confidentiality:
      "Zama protocol assumptions; no quantum-resistance claim for FHE or decryption",
    refusals: "recorded eth_call simulations, not mined rejected transactions",
    plaintext: "disposable demo value7 intentionally published",
  };
  save();
  console.log(
    JSON.stringify({
      status: "complete",
      counter: counterAddress,
      action: (
        receipts.AuthorizedEncryptedIncrement as { transactionHash: string }
      ).transactionHash,
      viewerDecryption: "7",
      relayerDecryption: "rejected",
      evidence: "evidence/zama-sepolia.json",
    }),
  );
}
main().catch((error: unknown) => {
  const failure = error as { message?: string; cause?: { message?: string } };
  let reason = [failure?.message, failure?.cause?.message]
    .filter(Boolean)
    .join("; ")
    .split("\n")[0];
  for (const secret of [
    process.env.SEPOLIA_PRIVATE_KEY,
    process.env.SEPOLIA_RPC_URL,
  ])
    if (secret) reason = reason.replaceAll(secret, "[redacted]");
  reason = reason
    .replace(/https?:\/\/[^\s]+/g, "[service endpoint]")
    .slice(0, 350);
  result.failedReason = reason;
  result.status = "incomplete";
  result.failedStage = stage;
  save();
  console.error(
    `Live FHE demonstration incomplete at stage: ${stage}. ${reason}`,
  );
  process.exitCode = 1;
});
