import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { evaluate, jcs } from "../check-fixtures.mjs";
import { verifyHttpRecord } from "../draft-2/replay.mjs";

const read = (name) => readFileSync(new URL(name, import.meta.url));
const keys = JSON.parse(read("../fixtures/key-set.json"));
const httpFixture = JSON.parse(read("fixtures/pass-complete-accounting.json"));
const evidence = Object.fromEntries(["population", "method", "observations"].map((name) => [name, read("../draft-2/" + name + ".json")]));
const hash = (input) => createHash("sha256").update(input).digest("hex");

// Sign each altered synthetic record with an isolated, disposable test key.
function replayVariant(change) {
  const fixture = structuredClone(httpFixture);
  const bytes = { ...evidence };
  change(fixture.record, bytes);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  fixture.record.kid = "did:example:test#temporary";
  delete fixture.record.signature;
  fixture.record.signature = "ed25519:" + sign(null, Buffer.from(jcs(fixture.record)), privateKey).toString("base64");
  fixture.pointer.sha256 = hash(jcs(fixture.record));
  return verifyHttpRecord(fixture, { keys: [{ kid: fixture.record.kid, ...publicKey.export({ format: "jwk" }) }] }, bytes);
}

test("the positive unpaid record reproduces all its measured counts from the pinned bytes", () => {
  const result = verifyHttpRecord(httpFixture, keys, evidence);
  assert.equal(result.verdict, "reproduced");
  assert.deepEqual(result.summary.checks.map(({ checked, failed, not_measured }) => [checked, failed, not_measured]), [[3, 1, 0], [2, 1, 1]]);
  assert.deepEqual(result.summary.terms_source_counts, { header: 1, body: 0, both: 0, none: 1, unobserved: 1 });
  assert.deepEqual(httpFixture.record.not_measured.find((check) => check.id === "x402.payto-nonzero"),
    { id: "x402.payto-nonzero", level: "passive", reason: "out_of_scope" });
  const wrong = replayVariant((record) => { record.checks[0].failed = 0; });
  assert.deepEqual(wrong, { verdict: "invalid_evidence", reason: "counts_mismatch", check: "x402.availability" });
});

test("the HTTP replay declines a signed payee-address result and permissioned records", () => {
  const extra = replayVariant((record) => {
    record.not_measured = record.not_measured.filter((check) => check.id !== "x402.payto-nonzero");
    record.checks.push({ id: "x402.payto-nonzero", level: "passive", checked: 2, failed: 0 });
  });
  const outside = { verdict: "not_evaluated", reason: "outside_http_method" };
  assert.deepEqual(extra, outside);
  assert.deepEqual(verifyHttpRecord(JSON.parse(read("fixtures/pass-permissioned-grant.json")), keys, evidence), outside);
});

test("zero observations reproduce only as unmeasured coverage", () => {
  const result = replayVariant((record, bytes) => {
    bytes.observations = Buffer.from("[]");
    record.definition.observations.sha256 = hash(bytes.observations);
    record.definition.terms_source = "unobserved";
    record.not_measured.push(...record.checks.map(({ id, level }) => ({ id, level, reason: "fetch_failed" })));
    record.checks = [];
  });
  assert.equal(result.verdict, "reproduced");
  assert(result.summary.checks.every((check) => check.checked === 0 && check.not_measured === 3 && check.coverage === "unmeasured"));
});

test("all prior draft-1 and draft-2 fixture bytes and key-set remain byte-for-byte unchanged", () => {
  const history = JSON.parse(read("history.json"));
  assert.equal(history.files.length, 19);
  for (const entry of history.files) {
    const bytes = read("../../../../" + entry.path);
    assert.equal(bytes.length, entry.bytes, entry.path);
    assert.equal(createHash("sha256").update(bytes).digest("hex"), entry.sha256, entry.path);
  }
});

for (const file of readdirSync(new URL("fixtures", import.meta.url))
  .filter((f) => f.endsWith(".json"))
  .sort()) {
  test(`draft-3 fixture: ${file}`, () => {
    const fixture = JSON.parse(read(`fixtures/${file}`));
    const reason = evaluate(fixture.pointer, fixture.record, keys);
    const actual = reason === null ? { verdict: "valid" } : { verdict: "invalid", reason };
    assert.deepEqual(actual, fixture.expect);
  });
}
