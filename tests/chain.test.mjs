// Checks docs/chain.js against the vector the Python tests check against src/audit_log.py.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { append, verify, importKey, canonicalJson } from "../docs/chain.js";

const V = JSON.parse(readFileSync(new URL("./audit_chain_vector.json", import.meta.url), "utf8"));
const key = await importKey(Uint8Array.from(Buffer.from(V.key_hex, "hex")));

async function build() {
  const log = [];
  for (const { prev_hash, entry_hmac, ...e } of V.entries) await append(key, log, e);
  return log;
}

test("appended entries match the Python HMACs byte for byte", async () => {
  const log = await build();
  assert.deepEqual(log.map((r) => [r.prev_hash, r.entry_hmac]), V.entries.map((r) => [r.prev_hash, r.entry_hmac]));
  assert.equal((await verify(key, log)).message, `Audit log OK (${V.entries.length} entries verified)`);
});

test("editing an entry breaks the chain at that entry", async () => {
  const log = await build();
  log.find((r) => r.seq === 12).outcome = "success";
  assert.equal((await verify(key, log)).message, "Chain broken at seq=12 (action=decrypt)");
});

test("deleting an entry breaks the chain at the next one", async () => {
  const log = (await build()).filter((r) => r.seq !== 9);
  assert.equal((await verify(key, log)).message, "Chain broken at seq=10 (action=publish_finding)");
});

test("canonical JSON escapes non-ASCII like Python", () => {
  assert.equal(canonicalJson({ b: null, a: "Charité" }), '{"a":"Charit\\u00e9","b":null}');
});
