/* VOGLIV VPN — shared core: site content, encryption, vault, helpers */
(function (global) {
  "use strict";

  var SITE_KEY = "vogliv_site_v1";
  var VAULT_KEY = "vogliv_vault_v1";
  var SALT = "vogliv::vault::v1::7f3a";
  var ITER = 150000;
  // SHA-256("GL66HJ44") — сам код в исходниках не хранится
  var ADMIN_HASH = "a541536563d808d549bbbb74ab1480ff2d71e4e1414ff2686598e8523c4fc293";

  var DEFAULT_SITE = {
    brand: "VOGLIV",
    brandSuffix: "VPN",
    badge: "Безлимитный трафик <b>без скрытых лимитов</b>",
    heroLines: ["Интернет", "без границ", "и слежки"],
    heroGradLine: 1,
    sub: "VPN, который не мешает жить: весь трафик без ограничений всего за 20 ₽ в месяц. Один тариф — ноль компромиссов.",
    about: "Мы убрали всё, что раздражает в других VPN, и оставили только то, за что платят.",
    support: {
      tg: "https://t.me/vogliv_support",
      tgLabel: "@vogliv_support",
      email: "help@vogliv.ru",
      hours: "Круглосуточно, без выходных",
      avg: "5 минут"
    },
    payment: {
      title: "Оплата из России",
      details: "Карта РФ · СБП\nПосле оформления заявки реквизиты пришлёт поддержка."
    },
    apps: {
      happ: { name: "HAPP", desc: "Популярный клиент для Android и iOS. Быстрый импорт конфигурации по коду." },
      incy: { name: "INCY", desc: "Лёгкий клиент с поддержкой современных протоколов. Код активируется в пару тапов." }
    },
    tariffs: [
      {
        id: "t_standard",
        name: "Стандарт",
        price: 20,
        days: 30,
        devices: 1,
        popular: true,
        features: [
          "Безлимитный трафик",
          "1 устройство на тариф",
          "Политика 0 логов",
          "Поддержка 24/7",
          "Возврат в течение 3 дней"
        ]
      }
    ],
    news: []
  };

  function clone(o) { return JSON.parse(JSON.stringify(o)); }

  function deepFill(dst, src) {
    if (Array.isArray(src)) return Array.isArray(dst) ? dst : clone(src);
    if (src && typeof src === "object") {
      dst = dst && typeof dst === "object" ? dst : {};
      Object.keys(src).forEach(function (k) {
        dst[k] = deepFill(dst[k], src[k]);
      });
      return dst;
    }
    return dst === undefined ? src : dst;
  }

  function loadSite() {
    try {
      var raw = localStorage.getItem(SITE_KEY);
      if (!raw) return clone(DEFAULT_SITE);
      return deepFill(JSON.parse(raw), DEFAULT_SITE);
    } catch (e) {
      return clone(DEFAULT_SITE);
    }
  }

  function saveSite(site) {
    localStorage.setItem(SITE_KEY, JSON.stringify(site));
  }

  function b64(buf) {
    var bytes = new Uint8Array(buf);
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }

  function unb64(str) {
    var s = atob(str);
    var bytes = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
    return bytes;
  }

  async function sha256Hex(text) {
    var data = new TextEncoder().encode(text);
    var hash = await crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(hash)).map(function (b) {
      return b.toString(16).padStart(2, "0");
    }).join("");
  }

  async function deriveKey(code) {
    var enc = new TextEncoder();
    var base = await crypto.subtle.importKey("raw", enc.encode(code), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: enc.encode(SALT), iterations: ITER, hash: "SHA-256" },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encryptJson(key, obj) {
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv },
      key,
      new TextEncoder().encode(JSON.stringify(obj))
    );
    return { v: 1, iv: b64(iv), ct: b64(ct) };
  }

  async function decryptJson(key, payload) {
    var pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64(payload.iv) },
      key,
      unb64(payload.ct)
    );
    return JSON.parse(new TextDecoder().decode(pt));
  }

  async function verifyCode(code) {
    var h = await sha256Hex(String(code || "").trim());
    return h === ADMIN_HASH;
  }

  async function loadVault(key) {
    var raw = localStorage.getItem(VAULT_KEY);
    if (!raw) return null;
    var payload = JSON.parse(raw);
    return await decryptJson(key, payload);
  }

  async function saveVault(key, data) {
    var payload = await encryptJson(key, data);
    localStorage.setItem(VAULT_KEY, JSON.stringify(payload));
  }

  function emptyVault() {
    return { orders: [], clients: [], audit: [], createdAt: Date.now() };
  }

  var CODE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

  function genCode(app) {
    var prefix = String(app || "VPN").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 6) || "VPN";
    var bytes = crypto.getRandomValues(new Uint8Array(12));
    var out = [];
    for (var i = 0; i < 12; i++) out.push(CODE_CHARS[bytes[i] % CODE_CHARS.length]);
    return prefix + "-" + out.slice(0, 4).join("") + "-" + out.slice(4, 8).join("") + "-" + out.slice(8, 12).join("");
  }

  function uid(prefix) {
    var raw = Array.from(crypto.getRandomValues(new Uint8Array(6))).map(function (b) {
      return b.toString(16).padStart(2, "0");
    }).join("").toUpperCase();
    return (prefix || "ID") + "-" + raw;
  }

  function pad(n) { return n < 10 ? "0" + n : "" + n; }

  function fmtDate(ts) {
    if (!ts) return "—";
    var d = new Date(ts);
    return pad(d.getDate()) + "." + pad(d.getMonth() + 1) + "." + d.getFullYear();
  }

  function fmtDateTime(ts) {
    if (!ts) return "—";
    var d = new Date(ts);
    return pad(d.getDate()) + "." + pad(d.getMonth() + 1) + "." + d.getFullYear() + " " + pad(d.getHours()) + ":" + pad(d.getMinutes());
  }

  function daysBetween(a, b) {
    if (!a) return 0;
    return Math.max(0, Math.floor((b - a) / 86400000));
  }

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function plural(n, one, few, many) {
    var m10 = n % 10, m100 = n % 100;
    if (m10 === 1 && m100 !== 11) return one;
    if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return few;
    return many;
  }

  function popularTariff(site) {
    var list = (site && site.tariffs) || [];
    return list.find(function (t) { return t.popular; }) || list[0] || DEFAULT_SITE.tariffs[0];
  }

  global.VG = {
    SITE_KEY: SITE_KEY,
    VAULT_KEY: VAULT_KEY,
    DEFAULT_SITE: DEFAULT_SITE,
    clone: clone,
    loadSite: loadSite,
    saveSite: saveSite,
    sha256Hex: sha256Hex,
    deriveKey: deriveKey,
    encryptJson: encryptJson,
    decryptJson: decryptJson,
    verifyCode: verifyCode,
    loadVault: loadVault,
    saveVault: saveVault,
    emptyVault: emptyVault,
    genCode: genCode,
    uid: uid,
    fmtDate: fmtDate,
    fmtDateTime: fmtDateTime,
    daysBetween: daysBetween,
    esc: esc,
    plural: plural,
    popularTariff: popularTariff
  };
})(window);
