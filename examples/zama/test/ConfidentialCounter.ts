import { expect } from "chai";
import { ethers, fhevm } from "hardhat";
import { FhevmType } from "@fhevm/hardhat-plugin";
import { Contract, ContractFactory, hexlify, getBytes } from "ethers";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve, join } from "node:path";
import type { ConfidentialCounter } from "../types";

const root = resolve(__dirname, "../../..");
const artifact = (name: string) =>
  JSON.parse(readFileSync(join(root, `out/${name}.sol/${name}.json`), "utf8"));
const binary = join(root, "signer/pq-lms");
const sign = (dir: string, digest: string): string =>
  JSON.parse(
    execFileSync(binary, ["sign", "--dir", dir, "--digest", digest], {
      encoding: "utf8",
    }),
  ).signature;

// Gas committed to the FHE counter call; the encrypted increment needs well under this.
const CALL_GAS = 2_000_000n;

describe("PQAccount + ConfidentialCounter (FHEVM mock)", function () {
  let keyDir: string,
    publicKey: string,
    account: Contract,
    counter: ConfidentialCounter,
    verifier: Contract;
  before(async function () {
    if (!fhevm.isMock) this.skip();
    keyDir = mkdtempSync(join(tmpdir(), "pq-zama-test-"));
    publicKey = JSON.parse(
      execFileSync(binary, ["keygen", "--dir", keyDir], { encoding: "utf8" }),
    ).publicKey;
    const [relayer] = await ethers.getSigners();
    const a = artifact("ERC7913LMSVerifier");
    verifier = (await new ContractFactory(
      a.abi,
      a.bytecode.object,
      relayer,
    ).deploy()) as Contract;
    await verifier.waitForDeployment();
  });
  beforeEach(async function () {
    const [relayer, viewer] = await ethers.getSigners();
    const a = artifact("PQAccount");
    account = (await new ContractFactory(
      a.abi,
      a.bytecode.object,
      relayer,
    ).deploy(await verifier.getAddress(), publicKey, 0n)) as Contract;
    await account.waitForDeployment();
    counter = await ethers.deployContract("ConfidentialCounter", [
      await account.getAddress(),
      viewer.address,
    ]);
    await counter.waitForDeployment();
  });
  async function encrypted(value: bigint, user?: string, target?: string) {
    return fhevm
      .createEncryptedInput(
        target ?? (await counter.getAddress()),
        user ?? (await account.getAddress()),
      )
      .add64(value)
      .encrypt();
  }
  async function prepare(data: string) {
    const nonce: bigint = await account.nonce();
    const block = await ethers.provider.getBlock("latest");
    const deadline = BigInt(block!.timestamp) + 3600n;
    const target = await counter.getAddress();
    const digest: string = await account.authorizationDigest(
      target,
      0n,
      data,
      CALL_GAS,
      nonce,
      deadline,
    );
    return { target, data, nonce, deadline, signature: sign(keyDir, digest) };
  }
  async function submit(a: Awaited<ReturnType<typeof prepare>>) {
    return account.execute(
      a.target,
      0n,
      a.data,
      CALL_GAS,
      a.nonce,
      a.deadline,
      a.signature,
    );
  }
  async function add(n: bigint) {
    const enc = await encrypted(n);
    const data = counter.interface.encodeFunctionData("increment", [
      enc.handles[0],
      enc.inputProof,
    ]);
    const a = await prepare(data);
    await (await submit(a)).wait();
    return { a, enc };
  }
  it("executes real LMS authorization and reuses encrypted state across updates", async function () {
    await add(7n);
    await add(5n);
    const [, viewer] = await ethers.getSigners();
    const value = await fhevm.userDecryptEuint(
      FhevmType.euint64,
      await counter.encryptedCount(),
      await counter.getAddress(),
      viewer,
    );
    expect(value).equal(12n);
    expect(await account.nonce()).equal(2n);
  });
  it("rejects direct relayer calls", async function () {
    const enc = await encrypted(7n);
    await expect(
      counter.increment(enc.handles[0], enc.inputProof),
    ).revertedWithCustomError(counter, "OnlyPQAccount");
  });
  it("rejects altered calldata and invalid LMS signature", async function () {
    const enc = await encrypted(7n);
    const a = await prepare(
      counter.interface.encodeFunctionData("increment", [
        enc.handles[0],
        enc.inputProof,
      ]),
    );
    const bytes = getBytes(a.signature);
    bytes[50] ^= 1;
    await expect(
      submit({ ...a, signature: hexlify(bytes) }),
    ).revertedWithCustomError(account, "InvalidSignature");
    await expect(submit({ ...a, data: a.data + "00" })).revertedWithCustomError(
      account,
      "InvalidSignature",
    );
    expect(await account.nonce()).equal(0n);
  });
  it("rejects replay of an accepted authorization", async function () {
    const { a } = await add(7n);
    await expect(submit(a)).revertedWithCustomError(account, "InvalidNonce");
  });
  it("rejects input proof bound to relayer instead of smart account", async function () {
    const [relayer] = await ethers.getSigners();
    const enc = await encrypted(7n, relayer.address);
    const a = await prepare(
      counter.interface.encodeFunctionData("increment", [
        enc.handles[0],
        enc.inputProof,
      ]),
    );
    await expect(submit(a)).revertedWithCustomError(account, "ExecutionFailed");
    expect(await account.nonce()).equal(0n);
  });
  it("rejects input proof bound to another contract", async function () {
    const [, viewer] = await ethers.getSigners();
    const other = await ethers.deployContract("ConfidentialCounter", [
      await account.getAddress(),
      viewer.address,
    ]);
    const enc = await encrypted(7n, undefined, await other.getAddress());
    const a = await prepare(
      counter.interface.encodeFunctionData("increment", [
        enc.handles[0],
        enc.inputProof,
      ]),
    );
    await expect(submit(a)).revertedWithCustomError(account, "ExecutionFailed");
  });
  it("rejects malformed proof and rolls back nonce/input consumption", async function () {
    const enc = await encrypted(7n);
    const a = await prepare(
      counter.interface.encodeFunctionData("increment", [
        enc.handles[0],
        "0x1234",
      ]),
    );
    await expect(submit(a)).revertedWithCustomError(account, "ExecutionFailed");
    expect(await account.nonce()).equal(0n);
    expect(await counter.consumedInputs(enc.handles[0])).equal(false);
  });
  it("rejects same ciphertext under a freshly signed nonce", async function () {
    const { enc } = await add(7n);
    const a = await prepare(
      counter.interface.encodeFunctionData("increment", [
        enc.handles[0],
        enc.inputProof,
      ]),
    );
    await expect(submit(a)).revertedWithCustomError(account, "ExecutionFailed");
    expect(await account.nonce()).equal(1n);
  });
  it("grants viewer decryption and denies relayer decryption", async function () {
    await add(99n);
    const [relayer, viewer] = await ethers.getSigners();
    const handle = await counter.encryptedCount();
    expect(await counter.canDecrypt(viewer.address)).equal(true);
    expect(await counter.canDecrypt(relayer.address)).equal(false);
    expect(
      await fhevm.userDecryptEuint(
        FhevmType.euint64,
        handle,
        await counter.getAddress(),
        viewer,
      ),
    ).equal(99n);
    let denied = false;
    try {
      await fhevm.userDecryptEuint(
        FhevmType.euint64,
        handle,
        await counter.getAddress(),
        relayer,
      );
    } catch (error) {
      const message = error instanceof Error ? error.message.toLowerCase() : "";
      denied = message.includes(
        `user ${relayer.address.toLowerCase()} is not authorized to user decrypt handle ${handle.toLowerCase()}!`,
      );
    }
    expect(
      denied,
      "unauthorized decryption must explicitly reject this relayer/handle through the ACL",
    ).equal(true);
  });
});
