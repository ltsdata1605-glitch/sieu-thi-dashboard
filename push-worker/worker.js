// Cloudflare Worker: gửi thông báo đẩy khi Google Sheet có giờ cập nhật mới.
// Đồng thời là cầu nối dữ liệu: gộp mọi tab Google Sheet thành 1 file /data để app tải nhanh.
// Cần: KV namespace gắn tên SUBS; biến VAPID_PUBLIC, VAPID_PRIVATE (base64url), VAPID_SUBJECT,
//   SHEET_ID, SHEETS (JSON {"tên tab": gid}), SK_ID, SK_GID (sheet Sức khoẻ siêu thị).
// Cron (*/5 * * * *) gọi scheduled() để làm mới dữ liệu và gửi thông báo khi có giờ cập nhật mới.

const enc = new TextEncoder();
const b64u = {
  enc: buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
  dec: s => { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return Uint8Array.from(atob(s), c => c.charCodeAt(0)) },
};
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length } return o };
const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "content-type" };
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", ...CORS } });

async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, k, len * 8));
}

// RFC 8291 (aes128gcm). asKeys/salt chỉ truyền vào khi kiểm thử.
export async function encryptPayload(sub, plaintext, asKeys, salt) {
  const uaPublic = b64u.dec(sub.keys.p256dh), auth = b64u.dec(sub.keys.auth);
  salt = salt || crypto.getRandomValues(new Uint8Array(16));
  const kp = asKeys || await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, kp.privateKey, 256));
  const ikm = await hkdf(auth, shared, concat(enc.encode("WebPush: info\0"), uaPublic, asPublic), 32);
  const cek = await hkdf(salt, ikm, enc.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, enc.encode("Content-Encoding: nonce\0"), 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, concat(enc.encode(plaintext), new Uint8Array([2]))));
  const rs = new Uint8Array([0, 0, 16, 0]); // 4096
  return concat(salt, rs, new Uint8Array([asPublic.length]), asPublic, ct);
}

async function vapidKey(env) {
  const pub = b64u.dec(env.VAPID_PUBLIC);
  const jwk = { kty: "EC", crv: "P-256", d: env.VAPID_PRIVATE, x: b64u.enc(pub.slice(1, 33)), y: b64u.enc(pub.slice(33, 65)) };
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
}
export async function vapidHeader(endpoint, env) {
  const aud = new URL(endpoint).origin;
  const h = b64u.enc(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const p = b64u.enc(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: env.VAPID_SUBJECT || "mailto:admin@example.com" })));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, await vapidKey(env), enc.encode(h + "." + p));
  return `vapid t=${h}.${p}.${b64u.enc(sig)}, k=${env.VAPID_PUBLIC}`;
}
async function sendPush(sub, data, env) {
  const body = await encryptPayload(sub, JSON.stringify(data));
  return fetch(sub.endpoint, { method: "POST", headers: { Authorization: await vapidHeader(sub.endpoint, env), "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", TTL: "86400", Urgency: "high" }, body });
}

// Đọc giờ "Cập nhật lúc / Chụp lúc hh:mm[:ss] dd/mm/yyyy" mới nhất trong các tab.
const RX = /(?:Chụp lúc|Cập nhật(?: lúc)?)\s*([0-9:]+)(?:\s*[–-]\s*([0-9:]+))?\s+(\d{1,2})\/(\d{1,2})\/(\d{4})/g;
function stampOf(texts) {
  let best = null;
  for (const t of texts) for (const m of String(t || "").slice(0, 4000).matchAll(RX)) {
    const hm = (m[2] || m[1]).split(":").map(Number), p2 = x => String(x || 0).padStart(2, "0");
    const key = `${m[5]}${p2(m[4])}${p2(m[3])}${p2(hm[0])}${p2(hm[1])}${p2(hm[2])}`;
    if (!best || key > best.key) best = { key, label: `${p2(hm[0])}:${p2(hm[1])} ${p2(m[3])}/${p2(m[4])}` };
  }
  return best;
}
const csvUrl = (id, gid) => `https://docs.google.com/spreadsheets/d/${id}/export?format=csv&gid=${gid}`;
async function getCSV(id, gid) { const r = await fetch(csvUrl(id, gid), { cf: { cacheTtl: 0 } }); if (!r.ok) throw new Error("HTTP " + r.status); return r.text() }
// Tải lại toàn bộ sheet, lưu vào KV nếu có thay đổi. Trả về gói dữ liệu.
async function refreshData(env) {
  const sheets = JSON.parse(env.SHEETS || "{}"); const csv = {}; const errors = {};
  await Promise.all([
    ...Object.entries(sheets).map(async ([name, gid]) => { try { csv[name] = await getCSV(env.SHEET_ID, gid) } catch (e) { errors[name] = String(e.message || e) } }),
    (async () => { if (!env.SK_ID) return; try { csv["__SKST"] = await getCSV(env.SK_ID, env.SK_GID || 0) } catch (e) { errors.__SKST = String(e.message || e) } })(),
  ]);
  const old = await env.SUBS.get("data", "json");
  for (const k in errors) if (old?.csv?.[k]) csv[k] = old.csv[k]; // giữ bản cũ nếu tab lỗi
  const sig = b64u.enc(await crypto.subtle.digest("SHA-256", enc.encode(JSON.stringify(csv))));
  const pack = { t: Date.now(), sheetId: env.SHEET_ID, skId: env.SK_ID, csv, errors, sig };
  if (!old || old.sig !== sig) await env.SUBS.put("data", JSON.stringify(pack));
  return pack;
}
async function broadcast(env, data) {
  const list = await env.SUBS.list({ prefix: "s:" }); let ok = 0, gone = 0;
  for (const k of list.keys) {
    const sub = await env.SUBS.get(k.name, "json"); if (!sub) continue;
    try { const r = await sendPush(sub, data, env); if (r.status === 404 || r.status === 410) { await env.SUBS.delete(k.name); gone++ } else if (r.ok) ok++ } catch {}
  }
  return { ok, gone, total: list.keys.length };
}
async function check(env, force) {
  const pack = await refreshData(env);
  const st = stampOf(Object.entries(pack.csv).filter(([k]) => k !== "__SKST").map(([, v]) => v)); if (!st) return { stamp: null };
  const last = await env.SUBS.get("last");
  if (st.key > (last || "")) await env.SUBS.put("last", st.key);
  if (!force && (!last || st.key <= last)) return { stamp: st, sent: false };
  const res = await broadcast(env, { title: "Báo cáo siêu thị", body: `Dữ liệu mới · cập nhật lúc ${st.label}. Mở app để xem.`, tag: "stdash-new" });
  return { stamp: st, sent: true, ...res };
}
const subKey = async ep => "s:" + b64u.enc(await crypto.subtle.digest("SHA-256", enc.encode(ep))).slice(0, 32);

export default {
  async fetch(req, env) {
    const u = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
    if (u.pathname === "/vapid") return json({ key: env.VAPID_PUBLIC });
    if (u.pathname === "/subscribe" && req.method === "POST") {
      const sub = await req.json(); if (!sub?.endpoint || !sub?.keys?.p256dh || !sub?.keys?.auth) return json({ error: "bad subscription" }, 400);
      if (!/^https:\/\/([a-z0-9-]+\.)*(push\.apple\.com|fcm\.googleapis\.com|googleapis\.com|push\.services\.mozilla\.com|notify\.windows\.com)\//.test(sub.endpoint)) return json({ error: "endpoint not allowed" }, 400);
      await env.SUBS.put(await subKey(sub.endpoint), JSON.stringify({ endpoint: sub.endpoint, keys: sub.keys }));
      return json({ ok: true });
    }
    if (u.pathname === "/unsubscribe" && req.method === "POST") { const sub = await req.json(); if (sub?.endpoint) await env.SUBS.delete(await subKey(sub.endpoint)); return json({ ok: true }) }
    if (u.pathname === "/test" && req.method === "POST") {
      const sub = await req.json(); if (!sub?.endpoint) return json({ error: "no sub" }, 400);
      const k = await subKey(sub.endpoint); const saved = await env.SUBS.get(k, "json"); if (!saved) return json({ error: "not subscribed" }, 404);
      const r = await sendPush(saved, { title: "Báo cáo siêu thị", body: "Thông báo đẩy đã hoạt động ✅", tag: "stdash-test" }, env);
      return json({ status: r.status });
    }
    if (u.pathname === "/data") {
      let body = u.searchParams.get("fresh") ? JSON.stringify(await refreshData(env)) : await env.SUBS.get("data");
      if (!body) body = JSON.stringify(await refreshData(env));
      return new Response(body, { headers: { "content-type": "application/json", "cache-control": "no-store", ...CORS } });
    }
    if (u.pathname === "/status") { const d = await env.SUBS.get("data", "json"); const n = (await env.SUBS.list({ prefix: "s:" })).keys.length;
      return json({ dataAt: d && new Date(d.t).toISOString(), latest: d && stampOf(Object.values(d.csv)), last: await env.SUBS.get("last"), subscribers: n, errors: d?.errors }) }
    return json({ ok: true, service: "stdash-push" });
  },
  async scheduled(ev, env, ctx) { ctx.waitUntil(check(env, false)) },
};
