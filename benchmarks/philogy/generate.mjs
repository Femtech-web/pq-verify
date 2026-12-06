// Public deterministic TEST material. Never use these keys for real accounts.
// Independent implementation of the Merkle signing construction, using viem's
// Keccak primitive; does not import Philogy's Solidity key-generation code.
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { performance } from "node:perf_hooks";
import { concatHex, encodeAbiParameters, keccak256, stringToHex } from "viem";

const provenance = JSON.parse(readFileSync(new URL("./provenance.json", import.meta.url), "utf8"));
for (const [path, expected] of [["Lamport.sol", provenance.sourceSha256], ["LICENSE", provenance.licenseSha256]]) {
  const actual = createHash("sha256").update(readFileSync(new URL(path, import.meta.url))).digest("hex");
  if (actual !== expected) throw new Error(`Pinned upstream file changed: ${path}`);
}
const gasCorpus = JSON.parse(readFileSync(new URL("../../test/vectors/lmsgo/gas.json", import.meta.url), "utf8"));
const lms = gasCorpus.sets.find((s) => s.lmsType === 6 && s.otsType === 3);
if (!lms || lms.digests.length !== 32) throw new Error("Expected 32 LMS H10/W4 digests");
const samples = [];
let preparationMs = 0;
let signingMs = 0;
for (let sample = 0; sample < lms.digests.length; sample++) {
  const digest = lms.digests[sample];
  if (!/^0x[0-9a-fA-F]{64}$/.test(digest)) throw new Error("Digest must contain 32 bytes");
  const started = performance.now();
  const seed = keccak256(concatHex([stringToHex("pq-verify/philogy/public-test-key/"), stringToHex(String(sample))]));
  const roots = [];
  const trees = [];
  const secrets = [];
  for (let tree = 0; tree < 32; tree++) {
    const secretRow = [];
    for (let value = 0; value < 256; value++) {
      secretRow.push(keccak256(encodeAbiParameters(
        [{ type: "bytes32" }, { type: "uint256" }, { type: "uint256" }, { type: "uint256" }],
        [seed, 0n, BigInt(tree), BigInt(value)],
      )));
    }
    secrets.push(secretRow);
    const layers = [secretRow.map((s) => keccak256(s))];
    while (layers.at(-1).length > 1) {
      const previous = layers.at(-1);
      const next = [];
      for (let j = 0; j < previous.length; j += 2) next.push(keccak256(concatHex([previous[j], previous[j + 1]])));
      layers.push(next);
    }
    trees.push(layers);
    roots.push(layers.at(-1)[0]);
  }
  const key = keccak256(concatHex(roots));
  preparationMs += performance.now() - started;
  const signingStarted = performance.now();
  const proof = [];
  for (let tree = 0; tree < 32; tree++) {
    let index = Number.parseInt(digest.slice(2 + 2 * tree, 4 + 2 * tree), 16);
    proof.push(secrets[tree][index]);
    let recovered = keccak256(secrets[tree][index]);
    for (let level = 0; level < 8; level++) {
      const sibling = trees[tree][level][index ^ 1];
      proof.push(sibling);
      recovered = keccak256(concatHex(index % 2 === 0 ? [recovered, sibling] : [sibling, recovered]));
      index >>= 1;
    }
    if (recovered !== roots[tree]) throw new Error("Independent signature recovery mismatch");
  }
  signingMs += performance.now() - signingStarted;
  samples.push({ digest, lmsKey: lms.publicKey, lmsSignature: lms.signatures[sample], philogyKey: key, philogySignature: concatHex(proof) });
}
const corpus = {
  generator: "benchmarks/philogy/generate.mjs",
  sourceCommit: "0e6a37a13bb872163135a56ec34506532b3183b2",
  purpose: "Public deterministic test keys; each Philogy key signs exactly one digest",
  samples,
};
const output = `${JSON.stringify(corpus, null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(new URL("../../test/vectors/philogy.json", import.meta.url), "utf8") !== output) {
    throw new Error("Committed Philogy fixture differs from independent regeneration");
  }
  console.log(`Reproduced ${samples.length} independently generated Philogy signatures and public keys`);
  process.exit(0);
}
writeFileSync(new URL("../../test/vectors/philogy.json", import.meta.url), output);
const timing = {
  node: process.version,
  samples: samples.length,
  preparationTotalMs: preparationMs,
  signingWithCachedTreesTotalMs: signingMs,
  fixtureSha256: createHash("sha256").update(output).digest("hex"),
  note: "One local run; independent JavaScript TEST generator, cached-tree signing; not upstream CLI timings or hardware-wallet claims",
};
writeFileSync(new URL("../../evidence/philogy-preparation.json", import.meta.url), `${JSON.stringify(timing, null, 2)}\n`);
console.log(JSON.stringify(timing));
