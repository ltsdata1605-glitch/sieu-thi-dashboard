const C = "stdash-v3";
const SHELL = ["./", "index.html", "manifest.webmanifest", "apple-touch-icon.png", "icon-192.png", "icon-512.png"];
self.addEventListener("install", e => { e.waitUntil(caches.open(C).then(c => c.addAll(SHELL))); self.skipWaiting() });
self.addEventListener("activate", e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== C).map(k => caches.delete(k))))); self.clients.claim() });
self.addEventListener("fetch", e => {
  if (e.request.method !== "GET") return;
  // Mạng trước, lỗi mạng thì dùng bản đã lưu (kể cả dữ liệu sheet lần tải gần nhất)
  e.respondWith(fetch(e.request).then(r => { if (r.ok) { const cp = r.clone(); caches.open(C).then(c => c.put(e.request, cp)) } return r })
    .catch(() => caches.match(e.request, { ignoreSearch: false })));
});
self.addEventListener("notificationclick", e => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(cs => {
    for (const c of cs) { if ("focus" in c) return c.focus() }
    return self.clients.openWindow("./");
  }));
});
self.addEventListener("push", e => {
  let d = {}; try { d = e.data ? e.data.json() : {} } catch { d = { body: e.data && e.data.text() } }
  e.waitUntil(Promise.all([
    self.registration.showNotification(d.title || "Báo cáo siêu thị", { body: d.body || "Có dữ liệu mới.", tag: d.tag || "stdash-new", renotify: true, icon: "icon-192.png", badge: "icon-192.png" }),
    self.navigator && self.navigator.setAppBadge ? self.navigator.setAppBadge(1).catch(() => {}) : null,
  ]));
});
