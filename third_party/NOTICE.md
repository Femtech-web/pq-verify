# Attribution and provenance

LMS.sol, HSS.sol, VerifyStatus.sol, the ERC-7913 interface, test signer, core tests, vector extraction script and fixture corpus are derived from Femtech-web/Bedrock, MIT license, commit `69ea4b2e1044322dc72c3c702e29fcea08f30b97`. Original copyright is preserved in the root LICENSE. The crypto core is initially ported without algorithm changes.

RFC text and Appendix F vectors: RFC 8554, IETF Trust, https://www.rfc-editor.org/rfc/rfc8554.txt; copyright and terms remain in the text. The local copy is SHA-256 pinned by scripts/rfc8554_vectors.py. RFC example private seeds are public test material.

Differential fixtures: Bedrock generated these with Trail of Bits lms-go, pinned by signer/go.mod; independently recheck them with examiner. Imported fixture verdicts alone are historical evidence, not a fresh differential run.

forge-std is vendored from the Bedrock checkout (licenses alongside source); it is a test-only dependency. Source identity is recorded in evidence/source-provenance.json.
