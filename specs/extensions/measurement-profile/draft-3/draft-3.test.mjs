import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { evaluate } from "../check-fixtures.mjs";

const read = (name) => readFileSync(new URL(name, import.meta.url));
const keys = JSON.parse(read("../fixtures/key-set.json"));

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
