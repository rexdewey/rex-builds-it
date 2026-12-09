// Mom's Care Log: shared storage for the /care/ page.
// Everything is kept in Netlify Blobs (store "care"). Every request except "status"
// and the one-time "setup" must carry the family PIN. The PIN itself is never stored,
// only a salted SHA-256 hash, and too many wrong PINs lock the log for 15 minutes.
import { getStore } from "@netlify/blobs";
import { createHash, randomBytes } from "node:crypto";

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });

const DAY = /^\d{4}-\d{2}-\d{2}$/;
const ID = /^[a-z0-9]{6,40}$/;
const PIN = /^\d{4,8}$/;
const hash = (salt, pin) => createHash("sha256").update(salt + ":" + pin).digest("hex");

async function checkPin(store, pin) {
  const cfg = await store.get("config/pin", { type: "json" });
  if (!cfg) return { ok: false, code: "no_pin" };
  const fails = (await store.get("config/fails", { type: "json" })) || { n: 0, since: 0 };
  const now = Date.now();
  if (fails.n >= 10 && now - fails.since < 15 * 60 * 1000) return { ok: false, code: "locked" };
  if (typeof pin === "string" && PIN.test(pin) && hash(cfg.salt, pin) === cfg.hash) {
    if (fails.n) await store.setJSON("config/fails", { n: 0, since: 0 });
    return { ok: true };
  }
  const reset = now - fails.since >= 15 * 60 * 1000;
  await store.setJSON("config/fails", { n: reset ? 1 : fails.n + 1, since: reset ? now : fails.since });
  return { ok: false, code: "bad_pin" };
}

async function listDay(store, day) {
  const { blobs } = await store.list({ prefix: "e/" + day + "/" });
  const items = await Promise.all(blobs.map((b) => store.get(b.key, { type: "json" })));
  return items.filter(Boolean);
}

export default async (req) => {
  if (req.method !== "POST") return json({ error: "method" }, 405);
  let body;
  try {
    body = await req.json();
  } catch {
    return json({ error: "bad_request" }, 400);
  }
  const store = getStore({ name: "care", consistency: "strong" });
  const action = body && body.action;

  if (action === "status") {
    const cfg = await store.get("config/pin", { type: "json" });
    return json({ pinSet: !!cfg });
  }

  if (action === "setup") {
    const cfg = await store.get("config/pin", { type: "json" });
    if (cfg) return json({ error: "already_set" }, 409);
    if (typeof body.newPin !== "string" || !PIN.test(body.newPin)) return json({ error: "pin_format" }, 400);
    const salt = randomBytes(16).toString("hex");
    await store.setJSON("config/pin", { salt, hash: hash(salt, body.newPin), at: Date.now() });
    return json({ ok: true });
  }

  const chk = await checkPin(store, body.pin);
  if (!chk.ok) return json({ error: chk.code }, chk.code === "locked" ? 429 : 401);

  if (action === "check") return json({ ok: true });

  if (action === "list") {
    const days = Array.isArray(body.days) ? body.days.filter((d) => DAY.test(d)).slice(0, 31) : [];
    const out = {};
    for (const d of days) out[d] = await listDay(store, d);
    return json({ days: out });
  }

  if (action === "add") {
    const e = body.entry;
    if (!e || !DAY.test(e.day) || !ID.test(e.id)) return json({ error: "bad_entry" }, 400);
    const text = JSON.stringify(e);
    if (text.length > 20000) return json({ error: "too_big" }, 400);
    e.serverAt = Date.now();
    await store.setJSON("e/" + e.day + "/" + e.id, e);
    return json({ ok: true, entry: e });
  }

  if (action === "undo") {
    if (!DAY.test(body.day) || !ID.test(body.id)) return json({ error: "bad_entry" }, 400);
    const key = "e/" + body.day + "/" + body.id;
    const e = await store.get(key, { type: "json" });
    if (!e) return json({ error: "not_found" }, 404);
    e.undone = true;
    e.undoneAt = Date.now();
    e.undoneBy = String(body.who || "").slice(0, 60);
    await store.setJSON(key, e);
    return json({ ok: true });
  }

  if (action === "changePin") {
    if (typeof body.newPin !== "string" || !PIN.test(body.newPin)) return json({ error: "pin_format" }, 400);
    const salt = randomBytes(16).toString("hex");
    await store.setJSON("config/pin", { salt, hash: hash(salt, body.newPin), at: Date.now() });
    return json({ ok: true });
  }

  return json({ error: "unknown_action" }, 400);
};

export const config = { path: "/api/care" };
