// HMAC-SHA-256 chained audit log, byte-compatible with src/audit_log.py.
// Each entry's HMAC covers its fields plus SHA-256 of the previous entry's HMAC.
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
export const GENESIS = new Uint8Array(32);

export const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (b) => new Uint8Array(await subtle.digest("SHA-256", b));

// Same bytes as Python json.dumps(obj, sort_keys=True, separators=(",", ":")), ensure_ascii on.
export function canonicalJson(obj) {
  const sorted = Object.fromEntries(Object.keys(obj).sort().map((k) => [k, obj[k]]));
  return JSON.stringify(sorted).replace(/[\u0080-￿]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

const payload = (e, prev) => enc.encode(canonicalJson({
  ts: e.ts, actor_id: e.actor_id, action: e.action, resource: e.resource,
  outcome: e.outcome, detail: e.detail, prev_hash: hex(prev),
}));

const mac = async (key, e, prev) => hex(await subtle.sign("HMAC", key, payload(e, prev)));

export const importKey = (raw) =>
  subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
export const newKey = () =>
  subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign"]);

const fromHex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));

// Append like AuditLog.record(): chain from the current tail, or from genesis.
export async function append(key, log, entry) {
  const prev = log.length ? await sha256(fromHex(log.at(-1).entry_hmac)) : GENESIS;
  const row = { ...entry, prev_hash: hex(prev) };
  row.entry_hmac = await mac(key, row, prev);
  log.push(row);
  return row;
}

// Like AuditLog.verify_chain(): recompute every HMAC, stop at the first mismatch.
export async function verify(key, log) {
  let prev = GENESIS;
  for (let i = 0; i < log.length; i++) {
    const row = log[i];
    if ((await mac(key, row, prev)) !== row.entry_hmac) {
      return { ok: false, index: i, message: `Chain broken at seq=${row.seq} (action=${row.action})` };
    }
    prev = await sha256(fromHex(row.entry_hmac));
  }
  return { ok: true, index: -1, message: `Audit log OK (${log.length} entries verified)` };
}
