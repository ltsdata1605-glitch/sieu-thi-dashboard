// Cloudflare Worker: gửi thông báo đẩy khi Google Sheet có giờ cập nhật mới.
// Cần: KV namespace gắn tên SUBS; biến VAPID_PUBLIC, VAPID_PRIVATE (base64url), VAPID_SUBJECT (mailto: hoặc https:), SHEET_ID, GIDS (danh sách gid, cách nhau dấu phẩy).
// Cron (ví dụ */5 * * * *) gọi scheduled() để kiểm tra sheet.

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
const RX = /(?:Chụp lúc|Cập nhật(?: lúc)?)\s*([0-9:]+)(?:\s*[–-]\s*([0-9:]+))?\s+(\d{1,2})\/(\d{1,2})\/(\d{4})/;
async function latestStamp(env) {
  let best = null;
  for (const gid of String(env.GIDS || "").split(",").map(s => s.trim()).filter(Boolean)) {
    try {
      const r = await fetch(`https://docs.google.com/spreadsheets/d/${env.SHEET_ID}/export?format=csv&gid=${gid}`, { cf: { cacheTtl: 0 } });
      if (!r.ok) continue;
      const head = (await r.text()).slice(0, 4000);
      for (const m of head.matchAll(new RegExp(RX, "g"))) {
        const hm = (m[2] || m[1]).split(":").map(Number);
        const key = `${m[5]}${m[4].padStart(2, "0")}${m[3].padStart(2, "0")}${String(hm[0]).padStart(2, "0")}${String(hm[1] || 0).padStart(2, "0")}${String(hm[2] || 0).padStart(2, "0")}`;
        if (!best || key > best.key) best = { key, label: `${String(hm[0]).padStart(2, "0")}:${String(hm[1] || 0).padStart(2, "0")} ${m[3].padStart(2, "0")}/${m[4].padStart(2, "0")}` };
      }
    } catch {}
  }
  return best;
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
  const st = await latestStamp(env); if (!st) return { stamp: null };
  const last = await env.SUBS.get("last");
  await env.SUBS.put("last", st.key > (last || "") ? st.key : last);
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
    if (u.pathname === "/status") { const st = await latestStamp(env); const n = (await env.SUBS.list({ prefix: "s:" })).keys.length; return json({ latest: st, last: await env.SUBS.get("last"), subscribers: n }) }
    return json({ ok: true, service: "stdash-push" });
  },
  async scheduled(ev, env, ctx) { ctx.waitUntil(check(env, false)) },
};
