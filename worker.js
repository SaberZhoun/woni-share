// wo 与 ni 的共享空间 — data layer v4 (rich text + inline images)
// v3 -> v4 changes:
// - Shared content is rich text: the text record carries {text, html}.
//   Inline images are <img data-img="<id>"> in the html; the image bytes
//   live in the same chunk store as files but in a separate "images"
//   list with its own quota (30), so they never eat the 10 file slots.
// - Uploads take kind:"image" to land in the images list.
// - Traffic routes to RoomDO3; RoomDO2 rooms are bridged on first
//   contact (sessions do not carry over, re-enter the code once).
//
// Cloudflare Worker + one Durable Object per room code.
//
// v2 -> v3 changes:
// - Single-file limit raised to 500 MB. Uploads are chunked: the client
//   creates an upload, sends raw binary chunks (8 MB each), then
//   completes it. Chunks are stored as BLOB rows in the room DO's
//   SQLite storage, so no base64 overhead and no huge request bodies.
// - A room holds at most 10 files.
// - Downloads use short-lived grant links (/api/dl/<CODE>.<gid>, 10 min)
//   so the browser can stream big files straight to disk.
// - DELETE /api/files clears every file in the room at once.
//
// Kept from v2: one strongly consistent Durable Object per room code
// (KV was eventually consistent across regions and made sync take
// ~20s); session token format "<CODE>.<randomhex>" validated by the
// room's own DO; lazy migration of v1 KV data (legacy file blobs stay
// in KV; v2 base64-chunked files keep working, enc = "b64").

const SESSION_TTL_MS = 7 * 24 * 3600 * 1000; // 7 days
const MAX_FILE_BYTES = 500 * 1024 * 1024;
const MAX_FILES = 10;
const MAX_TEXT_CHARS = 500000;
const MAX_HTML_CHARS = 1000000;
const MAX_IMAGES = 30;
const MAX_IMAGE_BYTES = 20 * 1024 * 1024;
const CHUNK_BYTES = 8 * 1024 * 1024; // raw bytes per upload chunk
const GRANT_TTL_MS = 10 * 60 * 1000;
const IMG_GRANT_TTL_MS = 24 * 3600 * 1000; // copy-to-Word/Teams image links

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,Authorization,X-Name,X-Type",
  "Access-Control-Max-Age": "86400",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS },
  });
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function randomHex(bytes) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return [...arr].map(b => b.toString(16).padStart(2, "0")).join("");
}

function normalizeCode(raw) {
  if (typeof raw !== "string") return null;
  const code = raw.trim().toUpperCase();
  return /^[A-Z0-9]{5}$/.test(code) ? code : null;
}

const PW_RE = /^[!-~]{4,64}$/; // 4+ chars, ASCII letters/digits/symbols only
const PBKDF2_ITER = 60000;
async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey("raw",
    new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: new TextEncoder().encode(salt),
      iterations: PBKDF2_ITER }, key, 256);
  return [...new Uint8Array(bits)].map(b => b.toString(16).padStart(2, "0")).join("");
}
async function legacyHashPassword(password, salt) {
  const data = new TextEncoder().encode(salt + ":" + password);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function bytesToB64(bytes) {
  let s = "";
  const STEP = 32768;
  for (let i = 0; i < bytes.length; i += STEP) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + STEP));
  }
  return btoa(s);
}

function stripInternal(f) {
  const { src, enc, ...rest } = f;
  return rest;
}

/* ================= Durable Object: one per room =================
   The implementation lives in RoomImpl, exported under two names:
   RoomDO (the original class — objects created under it keep running
   the code version they were born with, so it stays as the legacy
   source) and RoomDO2 (the current class all traffic is routed to).
   The Worker bridges data from RoomDO objects into RoomDO2 objects
   on first contact. */

class RoomImpl {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS chunks (fid TEXT, idx INTEGER, data, PRIMARY KEY (fid, idx))");
  }

  get(k) {
    const rows = [...this.sql.exec("SELECT v FROM kv WHERE k = ?", k)];
    return rows.length ? rows[0].v : null;
  }
  put(k, v) {
    this.sql.exec("INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)", k, v);
  }
  del(k) {
    this.sql.exec("DELETE FROM kv WHERE k = ?", k);
  }
  files() {
    const raw = this.get("files");
    return raw ? JSON.parse(raw) : [];
  }
  images() {
    const raw = this.get("images");
    return raw ? JSON.parse(raw) : [];
  }
  // Drop inline images no longer referenced by the saved html, with a
  // grace period so an image another device just inserted (not yet
  // saved) is never swept from under it.
  sweepOrphanImages(html) {
    const referenced = new Set();
    for (const m of String(html || "").matchAll(/data-img="([A-Za-z0-9]+)"/g)) referenced.add(m[1]);
    const cutoff = Date.now() - 10 * 60 * 1000;
    const all = this.images();
    const keep = [];
    for (const img of all) {
      if (!referenced.has(img.id) && (img.uploadedAt || 0) < cutoff) this.dropChunks(img.id);
      else keep.push(img);
    }
    if (keep.length !== all.length) this.put("images", JSON.stringify(keep));
  }
  hasSessions() {
    // Only unexpired sessions claim a room; expired rows are cleaned up
    // here so an abandoned room code is eventually released.
    const rows = [...this.sql.exec("SELECT k, v FROM kv WHERE k LIKE 'sess:%'")];
    let live = false;
    for (const r of rows) {
      if (parseInt(r.v, 10) > Date.now()) live = true;
      else this.del(r.k);
    }
    return live;
  }
  claimed() {
    const rows = [...this.sql.exec(
      "SELECT EXISTS(SELECT 1 FROM kv WHERE k IN ('password','text')) AS x")];
    if (rows.length && rows[0].x) return true;
    return this.files().length > 0 || this.images().length > 0 || this.hasSessions();
  }
  async setPassword(password) {
    const salt = randomHex(16);
    this.put("password", JSON.stringify(
      { salt, hash: await hashPassword(password, salt), algo: "pbkdf2" }));
  }
  async checkPassword(password, code) {
    const raw = this.get("password");
    if (!raw) return password === code; // pre-password rooms: default = code (uppercase)
    const rec = JSON.parse(raw);
    if (rec.algo === "pbkdf2")
      return (await hashPassword(password, rec.salt)) === rec.hash;
    // Legacy single-round SHA-256 record: verify, then upgrade in place.
    if ((await legacyHashPassword(password, rec.salt)) !== rec.hash) return false;
    await this.setPassword(password);
    return true;
  }
  async wipe() {
    this.sql.exec("DELETE FROM kv");
    this.sql.exec("DELETE FROM chunks");
    try { await this.ctx.storage.deleteAlarm(); } catch (e) {}
  }
  async alarm() {
    const at = parseInt(this.get("dissolveAt") || "0", 10);
    if (at && at <= Date.now()) {
      const code = this.get("code");
      await this.wipe();
      if (code && this.env) await wipeLegacy(this.env, code);
    }
  }
  /* Brute-force guard, persisted in the room DO so refresh / new
     browser / new device cannot reset it. 10 attempts; from the 5th
     failure the remaining count is shown. Exhausting them locks the
     room 2 min (even the correct password is rejected unchecked),
     then each further failure locks 5m,10m,30m,1h,3h,6h,12h,24h;
     one more failure after the 24h lock permanently locks the room
     until an admin unlocks it. Any successful entry resets all. */
  guardState() {
    const raw = this.get("authguard");
    return raw ? JSON.parse(raw) : { fails: 0, stage: 0, lockUntil: 0, permanent: false };
  }
  guardLockMessage(lockUntil) {
    const mins = Math.max(1, Math.ceil((lockUntil - Date.now()) / 60000));
    const when = mins >= 60
      ? "约 " + Math.ceil(mins / 60) + " 小时"
      : "约 " + mins + " 分钟";
    return "抱歉，密码错误次数过多，房间已暂时锁定，请在" + when + "后再试。";
  }
  guardPermanentMessage() {
    return "抱歉，该房间已被永久锁定，无法再通过密码进入。如需解锁，请发送邮件至 yueluoguizi@gmail.com 联系管理员，并耐心等候回复。";
  }
  guardFail(legacyHint) {
    const g = this.guardState();
    const durations = [2, 5, 10, 30, 60, 180, 360, 720, 1440]; // minutes
    if (g.stage > 0 || g.fails + 1 >= 10) {
      if (g.stage >= durations.length) {
        g.permanent = true; g.lockUntil = 0;
        this.put("authguard", JSON.stringify(g));
        return json({ error: this.guardPermanentMessage() }, 403);
      }
      g.lockUntil = Date.now() + durations[g.stage] * 60000;
      g.stage += 1; g.fails = 0;
      this.put("authguard", JSON.stringify(g));
      return json({ error: this.guardLockMessage(g.lockUntil) }, 429);
    }
    g.fails += 1;
    this.put("authguard", JSON.stringify(g));
    let msg = "抱歉，您输入的密码不正确，请重新输入。";
    if (g.fails >= 5) {
      msg += "您还可尝试 " + (10 - g.fails) + " 次，次数用尽后房间将暂时锁定。";
    }
    return json({ error: msg }, 401);
  }
  validSession(token) {
    if (!token) return false;
    const raw = this.get("sess:" + token);
    if (!raw) return false;
    const exp = parseInt(raw, 10);
    if (!exp || exp < Date.now()) {
      this.del("sess:" + token);
      return false;
    }
    return true;
  }
  chunkCount(fid) {
    const rows = [...this.sql.exec("SELECT COUNT(*) AS n FROM chunks WHERE fid = ?", fid)];
    return rows.length ? rows[0].n : 0;
  }
  dropChunks(fid) {
    this.sql.exec("DELETE FROM chunks WHERE fid = ?", fid);
  }
  sweepStaleUploads() {
    const rows = [...this.sql.exec("SELECT k FROM kv WHERE k LIKE 'up:%'")];
    const cutoff = Date.now() - 24 * 3600 * 1000;
    for (const r of rows) {
      try {
        const up = JSON.parse(this.get(r.k) || "null");
        if (up && up.createdAt < cutoff) {
          this.dropChunks(r.k.slice(3));
          this.del(r.k);
        }
      } catch (e) { /* ignore */ }
    }
  }

  streamFile(rec, inline) {
    const cursor = this.sql.exec("SELECT data FROM chunks WHERE fid = ? ORDER BY idx", rec.id);
    const isRaw = rec.enc === "raw";
    const stream = new ReadableStream({
      pull(controller) {
        const next = cursor.next();
        if (next.done) {
          controller.close();
          return;
        }
        const d = next.value.data;
        let bytes;
        if (isRaw) bytes = d instanceof Uint8Array ? d : new Uint8Array(d);
        else bytes = b64ToBytes(d);
        controller.enqueue(bytes);
      },
      cancel() { try { cursor.return && cursor.return(); } catch (e) {} },
    });
    return new Response(stream, {
      status: 200,
      headers: {
        "Content-Type": rec.type || "application/octet-stream",
        "Content-Length": String(rec.size || 0),
        "Content-Disposition": (inline ? "inline" : "attachment") + "; filename*=UTF-8''" + encodeURIComponent(rec.name),
        ...CORS,
      },
    });
  }

  serveFile(rec, inline) {
    if (!rec) return json({ error: "抱歉，该文件不存在或已被删除。" }, 404);
    if (rec.src === "kv") return json({ redirect: "kv", kvId: rec.id, name: rec.name, type: rec.type });
    if (!this.chunkCount(rec.id)) return json({ error: "抱歉，该文件不存在或已被删除。" }, 404);
    return this.streamFile(rec, inline);
  }

  async handleAuth(request) {
    const body = await request.json().catch(() => null);
      const code = normalizeCode(body && body.code);
      const password = body && typeof body.password === "string" ? body.password : "";
      if (!code) return json({ error: "房间号为 5 位字母或数字，请完整输入。" }, 400);
      if (!PW_RE.test(password)) return json({ error: "密码长度至少为 4 位，且仅可包含英文、数字和符号。" }, 400);
      const guard = this.guardState();
      if (guard.permanent) return json({ error: this.guardPermanentMessage() }, 403);
      if (guard.lockUntil > Date.now()) {
        return json({ error: this.guardLockMessage(guard.lockUntil) }, 429);
      }
      let created = false;
      if (this.get("password") !== null) {
        if (body.mode === "create") return json({ error: "该房间号已被占用，请更换后重试。" }, 409);
        if (!await this.checkPassword(password, code)) return this.guardFail(false);
      } else if (this.claimed()) {
        // Room from before passwords existed: default password = code.
        if (body.mode === "create") return json({ error: "该房间号已被占用，请更换后重试。" }, 409);
        if (password !== code) return this.guardFail(true);
        await this.setPassword(code);
      } else {
        if (password.toUpperCase() === code) {
          return json({ error: "密码不得与房间号相同，请重新设置。" }, 400);
        }
        await this.setPassword(password);
        created = true;
      }
      this.del("authguard"); this.del("authfail");
      this.put("code", code);
      const token = code + "." + randomHex(24);
      this.put("sess:" + token, String(Date.now() + SESSION_TTL_MS));
      return json({ ok: true, token, code, created, expiresAt: Date.now() + SESSION_TTL_MS });
  }

  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      // Timed dissolve: alarm normally fires, this is the lazy backstop.
      const dissolveAt = parseInt(this.get("dissolveAt") || "0", 10);
      if (dissolveAt && dissolveAt <= Date.now() && path !== "/__wipe") {
        const c = this.get("code");
        await this.wipe();
        if (c && this.env) await wipeLegacy(this.env, c);
      }
      if (path === "/__wipe" && request.method === "POST") {
        await this.wipe();
        return json({ ok: true });
      }
      if (path === "/__auth" && request.method === "POST") {
        // Serialize auth so parallel attempts cannot slip past the
        // brute-force guard before failures are counted.
        return await this.ctx.blockConcurrencyWhile(() => this.handleAuth(request));
      }
      if (path === "/__seed-chunk" && request.method === "POST") {
        const fid = url.searchParams.get("fid") || "";
        const idx = parseInt(url.searchParams.get("i") || "-1", 10);
        if (!/^[A-Za-z0-9]+$/.test(fid) || !(idx >= 0))
          return json({ error: "请求参数不正确。" }, 400);
        const buf = new Uint8Array(await request.arrayBuffer());
        if (buf.length > CHUNK_BYTES + 1024)
          return json({ error: "文件分片大小超出限制，上传已终止。" }, 400);
        this.sql.exec("INSERT OR REPLACE INTO chunks (fid, idx, data) VALUES (?, ?, ?)",
          fid, idx, buf);
        return json({ ok: true });
      }
      if (path === "/__admin-unlock" && request.method === "POST") {
        this.del("authguard"); this.del("authfail");
        return json({ ok: true });
      }
      if (path === "/__state" && request.method === "GET") {
        const c = this.claimed(); return json({ empty: !c, claimed: c });
      }

      if (path === "/__seed" && request.method === "POST") {
        if (this.get("password") !== null || this.get("text") !== null ||
            this.files().length || this.images().length) {
          return json({ ok: true, skipped: true });
        }
        const body = await request.json().catch(() => null);
        if (body) {
          if (body.code) this.put("code", body.code);
          if (body.text) this.put("text", JSON.stringify(body.text));
          if (body.passwordRec) this.put("password", body.passwordRec);
          if (body.authguard) this.put("authguard", body.authguard);
          if (body.dissolveAt && body.dissolveAt > Date.now()) {
            this.put("dissolveAt", String(body.dissolveAt));
            try { await this.ctx.storage.setAlarm(body.dissolveAt); } catch (e) {}
          }
          const seedList = (items, key) => {
            const records = [];
            for (const item of items || []) {
              records.push(item.record);
              if (item.chunksB64) {
                if (!item.chunksB64.length) {
                  this.sql.exec("INSERT OR REPLACE INTO chunks (fid, idx, data) VALUES (?, ?, ?)",
                    item.record.id, 0, new Uint8Array(0));
                }
                item.chunksB64.forEach((b64, i) => {
                  this.sql.exec("INSERT OR REPLACE INTO chunks (fid, idx, data) VALUES (?, ?, ?)",
                    item.record.id, i, b64ToBytes(b64));
                });
              }
            }
            if (records.length) this.put(key, JSON.stringify(records));
          };
          seedList(body.images, "images");
          const records = [];
          for (const item of body.files || []) {
            records.push(item.record);
            if (item.chunksB64) {
              if (!item.chunksB64.length) {
                this.sql.exec("INSERT OR REPLACE INTO chunks (fid, idx, data) VALUES (?, ?, ?)",
                  item.record.id, 0, new Uint8Array(0));
              }
              item.chunksB64.forEach((b64, i) => {
                this.sql.exec("INSERT OR REPLACE INTO chunks (fid, idx, data) VALUES (?, ?, ?)",
                  item.record.id, i, b64ToBytes(b64));
              });
            }
          }
          if (records.length) this.put("files", JSON.stringify(records));
        }
        return json({ ok: true });
      }

      if (path === "/__migrate" && request.method === "POST") {
        if (this.get("migrated") || this.get("text") !== null || this.files().length) {
          return json({ ok: true, skipped: true });
        }
        const body = await request.json().catch(() => null);
        if (body) {
          if (body.text) this.put("text", JSON.stringify(body.text));
          if (body.files) this.put("files", JSON.stringify(body.files));
        }
        this.put("migrated", "1");
        return json({ ok: true });
      }

      if (path === "/__join" && request.method === "POST") {
        const body = await request.json().catch(() => null);
        if (!body || !body.token) return json({ error: "请求参数不正确。" }, 400);
        this.put("sess:" + body.token, String(Date.now() + SESSION_TTL_MS));
        return json({ ok: true });
      }

      // Grant downloads are capability-based: no session needed.
      const dlMatch = path.match(/^\/dl\/([A-Za-z0-9]+)$/);
      if (dlMatch && request.method === "GET") {
        const raw = this.get("grant:" + dlMatch[1]);
        if (!raw) return json({ error: "抱歉，该下载链接不存在或已过期。" }, 404);
        const g = JSON.parse(raw);
        if (!g.exp || g.exp < Date.now()) {
          this.del("grant:" + dlMatch[1]);
          return json({ error: "该下载链接已过期，请重新生成后下载。" }, 404);
        }
        const rec = this.files().find(f => f.id === g.fid) || this.images().find(f => f.id === g.fid);
        return this.serveFile(rec, g.kind === "image");
      }

      if (!this.validSession(request.headers.get("X-Session") || "")) {
        return json({ error: "您的登录状态已过期，请重新输入房间号和密码。" }, 401);
      }

      if (path === "/room" && request.method === "GET") {
        const raw = this.get("text");
        const rec = raw ? JSON.parse(raw) : { text: "", updatedAt: 0 };
        return json({
          text: rec.text || "",
          html: rec.html || "",
          textUpdatedAt: rec.updatedAt || 0,
          files: this.files(),
          images: this.images(),
          dissolveAt: parseInt(this.get("dissolveAt") || "0", 10) || null,
          passwordRec: this.get("password"),
          authguard: this.get("authguard"),
        });
      }

      if (path === "/text" && request.method === "PUT") {
        const body = await request.json().catch(() => null);
        const text = body && typeof body.text === "string" ? body.text : "";
        const html = body && typeof body.html === "string" ? body.html : "";
        if (text.length > MAX_TEXT_CHARS || html.length > MAX_HTML_CHARS) return json({ error: "内容长度超出上限，请删减后重试。" }, 400);
        const curRaw = this.get("text");
        const cur = curRaw ? JSON.parse(curRaw) : null;
        if (body && typeof body.baseUpdatedAt === "number" && cur &&
            body.baseUpdatedAt < (cur.updatedAt || 0) && html !== (cur.html || "")) {
          return json({ error: "内容已被其他设备更新，为避免覆盖，已为您刷新至最新内容。",
            conflict: true, textUpdatedAt: cur.updatedAt || 0 }, 409);
        }
        const updatedAt = Date.now();
        this.put("text", JSON.stringify({ text, html, updatedAt }));
        this.sweepOrphanImages(html);
        return json({ ok: true, textUpdatedAt: updatedAt });
      }

      if (path === "/password" && request.method === "POST") {
        const body = await request.json().catch(() => null);
        const code = normalizeCode(body && body.code);
        const oldPw = body && typeof body.oldPassword === "string" ? body.oldPassword : "";
        const newPw = body && typeof body.newPassword === "string" ? body.newPassword : "";
        if (!PW_RE.test(newPw)) return json({ error: "新密码长度至少为 4 位，且仅可包含英文、数字和符号。" }, 400);
        if (code && newPw.toUpperCase() === code) return json({ error: "密码不得与房间号相同，请重新设置。" }, 400);
        if (!await this.checkPassword(oldPw, code)) return json({ error: "抱歉，您输入的原密码不正确，请重新输入。" }, 403);
        await this.setPassword(newPw);
        // Revoke other devices; they re-enter with the new password.
        const current = request.headers.get("X-Session") || "";
        const rows = [...this.sql.exec("SELECT k FROM kv WHERE k LIKE 'sess:%'")];
        rows.forEach(r => { if (r.k !== "sess:" + current) this.del(r.k); });
        return json({ ok: true });
      }

      if (path === "/dissolve" && request.method === "POST") {
        const body = await request.json().catch(() => null);
        const code = normalizeCode(body && body.code);
        const password = body && typeof body.password === "string" ? body.password : "";
        if (!await this.checkPassword(password, code)) return json({ error: "抱歉，您输入的密码不正确，请重新输入。" }, 403);
        if (body.at) {
          const at = Number(body.at);
          const min = Date.now() + 5 * 60 * 1000;
          const max = Date.now() + 30 * 24 * 3600 * 1000;
          if (!(at >= min - 60000 && at <= max)) {
            return json({ error: "定时解散时间须在 5 分钟至 1 个月之间，请重新设置。" }, 400);
          }
          this.put("dissolveAt", String(at));
          try { await this.ctx.storage.setAlarm(at); } catch (e) {}
          return json({ ok: true, dissolveAt: at });
        }
        await this.wipe();
        return json({ ok: true, dissolved: true });
      }

      if (path === "/dissolve" && request.method === "DELETE") {
        const body = await request.json().catch(() => null);
        const code = normalizeCode(body && body.code);
        const password = body && typeof body.password === "string" ? body.password : "";
        if (!await this.checkPassword(password, code)) return json({ error: "抱歉，您输入的密码不正确，请重新输入。" }, 403);
        this.del("dissolveAt");
        try { await this.ctx.storage.deleteAlarm(); } catch (e) {}
        return json({ ok: true });
      }

      /* ----- chunked upload ----- */
      if (path === "/uploads" && request.method === "POST") {
        const body = await request.json().catch(() => null);
        if (!body || !body.name || typeof body.size !== "number") return json({ error: "上传信息不完整，请重新选择文件后重试。" }, 400);
        const kind = body.kind === "image" ? "image" : "file";
        if (body.size < 0) return json({ error: "文件大小异常，上传已终止。" }, 400);
        if (kind === "image") {
          if (body.size > MAX_IMAGE_BYTES) return json({ error: "图片大小超出 20 MB 上限，请压缩后重试。" }, 400);
          if (!String(body.type || "").startsWith("image/")) return json({ error: "所选文件不是图片格式，请重新选择。" }, 400);
          if (String(body.type).includes("svg")) return json({ error: "暂不支持 SVG 图片，请转换为 PNG 或 JPG 后重试。" }, 400);
          if (this.images().length >= MAX_IMAGES) return json({ error: "该房间图片数量已达上限（30 张），请删除部分图片后再添加。" }, 400);
        } else {
          if (body.size > MAX_FILE_BYTES) return json({ error: "文件大小超出 500 MB 上限，无法上传。" }, 400);
          if (this.files().length >= MAX_FILES) return json({ error: "该房间文件数量已达上限（10 个），请删除部分文件后再上传。" }, 400);
        }
        this.sweepStaleUploads();
        const id = Date.now().toString(36) + randomHex(8);
        const chunks = Math.max(1, Math.ceil(body.size / CHUNK_BYTES));
        this.put("up:" + id, JSON.stringify({
          name: String(body.name).slice(0, 200),
          type: String(body.type || "application/octet-stream").slice(0, 100),
          size: body.size,
          chunks,
          kind,
          createdAt: Date.now(),
        }));
        return json({ ok: true, fileId: id, chunkBytes: CHUNK_BYTES, chunks });
      }

      const upMatch = path.match(/^\/uploads\/([A-Za-z0-9]+)\/(chunk|complete)$/);
      if (upMatch && request.method === "POST") {
        const fid = upMatch[1];
        const upRaw = this.get("up:" + fid);
        if (!upRaw) return json({ error: "上传会话已失效，请重新上传。" }, 404);
        const up = JSON.parse(upRaw);
        if (upMatch[2] === "chunk") {
          const idx = parseInt(url.searchParams.get("i") || "-1", 10);
          if (!(idx >= 0 && idx < up.chunks)) return json({ error: "文件分片序号不正确，上传已终止。" }, 400);
          const buf = new Uint8Array(await request.arrayBuffer());
          const expected = Math.min(CHUNK_BYTES, up.size - idx * CHUNK_BYTES);
          if (buf.length !== Math.max(0, expected) && !(up.size === 0 && buf.length === 0))
            return json({ error: "文件分片大小不正确，上传已终止，请重新上传。" }, 400);
          this.sql.exec("INSERT OR REPLACE INTO chunks (fid, idx, data) VALUES (?, ?, ?)", fid, idx, buf);
          return json({ ok: true, received: this.chunkCount(fid) });
        }
        // complete: re-check quota and actual stored bytes here, not
        // only at creation, so parallel upload sessions cannot bypass
        // the per-room limits.
        if (this.chunkCount(fid) !== up.chunks) {
          return json({ error: "文件尚未上传完成，请重试。" }, 400);
        }
        const sumRows = [...this.sql.exec(
          "SELECT COALESCE(SUM(length(data)),0) AS n FROM chunks WHERE fid = ?", fid)];
        const actualBytes = sumRows.length ? sumRows[0].n : 0;
        if (actualBytes !== up.size) {
          this.dropChunks(fid); this.del("up:" + fid);
          return json({ error: "文件数据不完整，上传已终止，请重新上传。" }, 400);
        }
        if (up.kind === "image" && this.images().length >= MAX_IMAGES) {
          this.dropChunks(fid); this.del("up:" + fid);
          return json({ error: "该房间图片数量已达上限（30 张），请删除部分图片后再添加。" }, 400);
        }
        if (up.kind !== "image" && this.files().length >= MAX_FILES) {
          this.dropChunks(fid); this.del("up:" + fid);
          return json({ error: "该房间文件数量已达上限（10 个），请删除部分文件后再上传。" }, 400);
        }
        const record = {
          id: fid,
          name: up.name,
          size: up.size,
          type: up.type,
          uploadedAt: Date.now(),
          src: "do",
          enc: "raw",
        };
        if (up.kind === "image") {
          const images = this.images();
          images.unshift(record);
          this.put("images", JSON.stringify(images));
        } else {
          const files = this.files();
          files.unshift(record);
          this.put("files", JSON.stringify(files));
        }
        this.del("up:" + fid);
        return json({ ok: true, file: record });
      }

      /* ----- clear all files ----- */
      if (path === "/files" && request.method === "DELETE") {
        const files = this.files();
        const kvIds = [];
        for (const f of files) {
          if (f.src === "kv") kvIds.push(f.id);
          this.dropChunks(f.id);
        }
        this.put("files", JSON.stringify([]));
        return json({ ok: true, kvIds });
      }

      /* ----- inline images ----- */
      const imGrant = path.match(/^\/images\/([A-Za-z0-9]+)\/grant$/);
      if (imGrant && request.method === "POST") {
        const rec = this.images().find(f => f.id === imGrant[1]);
        if (!rec) return json({ error: "抱歉，该图片不存在或已被删除。" }, 404);
        const gid = randomHex(16);
        this.put("grant:" + gid, JSON.stringify({ fid: rec.id, kind: "image", exp: Date.now() + IMG_GRANT_TTL_MS }));
        return json({ ok: true, gid });
      }
      const im = path.match(/^\/images\/([A-Za-z0-9]+)$/);
      if (im && request.method === "GET") {
        return this.serveFile(this.images().find(f => f.id === im[1]));
      }
      if (im && request.method === "DELETE") {
        this.dropChunks(im[1]);
        this.put("images", JSON.stringify(this.images().filter(f => f.id !== im[1])));
        return json({ ok: true });
      }

      /* ----- single file ----- */
      const grantMatch = path.match(/^\/files\/([A-Za-z0-9]+)\/grant$/);
      if (grantMatch && request.method === "POST") {
        const rec = this.files().find(f => f.id === grantMatch[1]);
        if (!rec) return json({ error: "抱歉，该文件不存在或已被删除。" }, 404);
        const gid = randomHex(16);
        this.put("grant:" + gid, JSON.stringify({ fid: rec.id, exp: Date.now() + GRANT_TTL_MS }));
        return json({ ok: true, gid });
      }

      const fm = path.match(/^\/files\/([A-Za-z0-9]+)$/);
      if (fm && request.method === "GET") {
        return this.serveFile(this.files().find(f => f.id === fm[1]));
      }
      if (fm && request.method === "DELETE") {
        const rec = this.files().find(f => f.id === fm[1]);
        this.dropChunks(fm[1]);
        this.put("files", JSON.stringify(this.files().filter(f => f.id !== fm[1])));
        return json({ ok: true, src: rec ? rec.src : null });
      }

      return json({ error: "抱歉，您访问的服务不存在。" }, 404);
    } catch (e) {
      console.error("room DO error", path, e && e.stack || e);
      return json({ error: "抱歉，服务器暂时出现异常，请稍后重试。" }, 500);
    }
  }
}

export { RoomImpl as RoomDO, RoomImpl as RoomDO2, RoomImpl as RoomDO3, RoomImpl as RoomDO4, RoomImpl as RoomDO5, RoomImpl as RoomDO6, RoomImpl as RoomDO7, RoomImpl as RoomDO8, RoomImpl as RoomDO9 };

/* ================= Worker front door ================= */

async function roomStubV2(env, code) {
  const stub = env.ROOMS.get(env.ROOMS.idFromName(code));
  // One-time lazy migration from the v1 KV layout (best effort — a
  // failure here must never block the actual request).
  try {
    const flag = await env.SHARE.get("migrated:" + code);
    if (!flag) {
      const [textRaw, filesRaw] = await Promise.all([
        env.SHARE.get("code:" + code + ":text"),
        env.SHARE.get("code:" + code + ":files"),
      ]);
      if (textRaw || filesRaw) {
        const files = filesRaw ? JSON.parse(filesRaw).map(f => ({ ...f, src: "kv" })) : [];
        const text = textRaw ? JSON.parse(textRaw) : null;
        await stub.fetch("https://do/__migrate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text, files }),
        });
      }
      await env.SHARE.put("migrated:" + code, "1");
    }
  } catch (e) { /* best effort */ }
  return stub;
}

// The RoomDO2 stub for a room, bridging v1 KV / RoomDO data into it
// first if that never happened.
async function roomStub2(env, code) {
  const stub = env.ROOMS2.get(env.ROOMS2.idFromName(code));
  try {
    const flag = await env.SHARE.get("seeded2:" + code);
    if (!flag) {
      const st = await stub.fetch("https://do/__state").then(r => r.json()).catch(() => null);
      if (st && st.empty) await seedFromOld(env, code, stub);
      await env.SHARE.put("seeded2:" + code, "1");
    }
  } catch (e) { /* best effort */ }
  return stub;
}

// Copy a room's content from its legacy object into the new one, using
// only the legacy object's own public endpoints. `source` is "v1"
// (RoomDO, via roomStubV2) or "v2" (RoomDO2, via roomStub2).
async function seedFromOld(env, code, newStub, source = "v1") {
  // Fast path: check every legacy class in parallel and copy from the
  // newest one that actually holds the room. The old recursive chain
  // (seed v7 from v6 from v5 ...) took tens of seconds on cold DOs.
  const namespaces = [env.ROOMS8, env.ROOMS7, env.ROOMS6, env.ROOMS5,
    env.ROOMS4, env.ROOMS3, env.ROOMS2, env.ROOMS];
  const stubs = namespaces.map(ns => ns.get(ns.idFromName(code)));
  const states = await Promise.all(stubs.map(st =>
    st.fetch("https://do/__state").then(r => r.json()).catch(() => null)));
  let old = null;
  for (let i = 0; i < stubs.length; i++) {
    if (states[i] && states[i].claimed) { old = stubs[i]; break; }
  }
  if (!old) {
    // Nothing in any DO: only a pre-DO KV room could still exist.
    const [kvText, kvFiles, kvText2, kvFiles2] = await Promise.all([
      env.SHARE.get("text:" + code), env.SHARE.get("files:" + code),
      env.SHARE.get("code:" + code + ":text"), env.SHARE.get("code:" + code + ":files")]);
    if (!kvText && !kvFiles && !kvText2 && !kvFiles2) return;
    old = await roomStubV2(env, code);
  }
  const wtoken = code + "." + randomHex(24);
  await old.fetch("https://do/__join", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: wtoken }),
  });
  const roomRes = await old.fetch("https://do/room", { headers: { "X-Session": wtoken } });
  if (!roomRes.ok) return;
  const room = await roomRes.json().catch(() => null);
  if (!room) return;
  const files = (room.files || []).map(f => ({
    record: f.src === "kv" ? { ...f, src: "kv" } : { ...f, src: "do", enc: "raw" },
    chunksB64: null,
  }));
  const images = (room.images || []).map(f => ({
    record: { ...f, src: "do", enc: "raw" }, chunksB64: null,
  }));
  const text = room.textUpdatedAt
    ? { text: room.text || "", html: room.html || "", updatedAt: room.textUpdatedAt }
    : null;
  await newStub.fetch("https://do/__seed", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code, text, files, images,
      passwordRec: room.passwordRec || null,
      dissolveAt: room.dissolveAt || null, authguard: room.authguard || null }),
  });
  // Stream each file/image across in 8 MB pieces: buffering a whole
  // 500 MB file (plus base64) in memory made bridging large rooms fail.
  const transfer = async (rec, kind) => {
    if (rec.src === "kv") return;
    const fr = await old.fetch("https://do/" + kind + "/" + rec.id,
      { headers: { "X-Session": wtoken } });
    if (!fr.ok || !fr.body) return;
    const reader = fr.body.getReader();
    let buf = new Uint8Array(0), idx = 0;
    const flush = async (piece) => {
      await newStub.fetch("https://do/__seed-chunk?fid=" + rec.id + "&i=" + idx, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: piece,
      });
      idx++;
    };
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const merged = new Uint8Array(buf.length + value.length);
      merged.set(buf); merged.set(value, buf.length);
      buf = merged;
      while (buf.length >= CHUNK_BYTES) {
        await flush(buf.subarray(0, CHUNK_BYTES));
        buf = buf.slice(CHUNK_BYTES);
      }
    }
    if (buf.length || idx === 0) await flush(buf);
  };
  for (const item of files) await transfer(item.record, "files");
  for (const item of images) await transfer(item.record, "images");
}

async function roomStub3(env, code) {
  const stub = env.ROOMS3.get(env.ROOMS3.idFromName(code));
  try {
    const flag = await env.SHARE.get("seeded3:" + code);
    if (!flag) {
      const st = await stub.fetch("https://do/__state").then(r => r.json()).catch(() => null);
      if (st && st.empty) await seedFromOld(env, code, stub, "v2");
      await env.SHARE.put("seeded3:" + code, "1");
    await env.SHARE.put("seeded4:" + code, "1");
    }
  } catch (e) { /* best effort */ }
  return stub;
}

async function roomStub4(env, code) {
  const stub = env.ROOMS4.get(env.ROOMS4.idFromName(code));
  try {
    const flag = await env.SHARE.get("seeded4:" + code);
    if (!flag) {
      const st = await stub.fetch("https://do/__state").then(r => r.json()).catch(() => null);
      if (st && st.empty) await seedFromOld(env, code, stub, "v3");
      await env.SHARE.put("seeded4:" + code, "1");
    }
  } catch (e) { /* best effort */ }
  return stub;
}

async function roomStub5(env, code) {
  const stub = env.ROOMS5.get(env.ROOMS5.idFromName(code));
  try {
    const flag = await env.SHARE.get("seeded5:" + code);
    if (!flag) {
      const st = await stub.fetch("https://do/__state").then(r => r.json()).catch(() => null);
      if (st && st.empty) await seedFromOld(env, code, stub, "v4");
      await env.SHARE.put("seeded5:" + code, "1");
    }
  } catch (e) { /* best effort */ }
  return stub;
}

async function roomStub6(env, code) {
  const stub = env.ROOMS6.get(env.ROOMS6.idFromName(code));
  try {
    const flag = await env.SHARE.get("seeded6:" + code);
    if (!flag) {
      const st = await stub.fetch("https://do/__state").then(r => r.json()).catch(() => null);
      if (st && st.empty) await seedFromOld(env, code, stub, "v5");
      await env.SHARE.put("seeded6:" + code, "1");
    }
  } catch (e) { /* best effort */ }
  return stub;
}

async function roomStub7(env, code) {
  const stub = env.ROOMS7.get(env.ROOMS7.idFromName(code));
  try {
    const flag = await env.SHARE.get("seeded7:" + code);
    if (!flag) {
      const st = await stub.fetch("https://do/__state").then(r => r.json()).catch(() => null);
      if (st && st.empty) await seedFromOld(env, code, stub, "v6");
      await env.SHARE.put("seeded7:" + code, "1");
    }
  } catch (e) { /* best effort */ }
  return stub;
}

// Current class RoomDO9 (audit fixes 2026-12-13: serialized auth,
 // PBKDF2, quota re-check at complete, timed-dissolve legacy wipe,
 // streamed seeding). Existing DO instances keep running the code they
 // were created under until evicted, so a class bump is how new DO
 // routes reliably reach existing rooms. Sessions do not carry over:
 // each device re-enters once.
const seededFlagCache = new Map(); // code -> expiry ts (isolate-local)
async function roomStub(env, code) {
  const stub = env.ROOMS9.get(env.ROOMS9.idFromName(code));
  try {
    const cachedUntil = seededFlagCache.get(code) || 0;
    if (cachedUntil < Date.now()) {
      const flag = await env.SHARE.get("seeded9:" + code);
      if (!flag) {
        const st = await stub.fetch("https://do/__state").then(r => r.json()).catch(() => null);
        if (st && st.empty) await seedFromOld(env, code, stub, "v8");
        await env.SHARE.put("seeded9:" + code, "1");
      }
      seededFlagCache.set(code, Date.now() + 5 * 60 * 1000);
    }
  } catch (e) { console.error("seed check failed", code, e); }
  return stub;
}

// Dissolve must also erase legacy copies, or bridging would resurrect
// the room from RoomDO/RoomDO2/KV on next contact.
async function wipeLegacy(env, code) {
  /* All legacy copies wiped in parallel: sequential cold-DO wipes
     made dissolve take 4-5 seconds. */
  const namespaces = [env.ROOMS, env.ROOMS2, env.ROOMS3, env.ROOMS4,
    env.ROOMS5, env.ROOMS6, env.ROOMS7, env.ROOMS8];
  const jobs = namespaces.map(ns =>
    ns.get(ns.idFromName(code)).fetch("https://do/__wipe", { method: "POST" })
      .catch(() => null));
  jobs.push((async () => {
    const keys = [];
    let cursor;
    do {
      const list = await env.SHARE.list({ prefix: "file:" + code + ":", cursor });
      keys.push(...list.keys.map(k => k.name));
      cursor = list.list_complete ? null : list.cursor;
    } while (cursor);
    await Promise.all([
      ...keys.map(k => env.SHARE.delete(k)),
      env.SHARE.delete("code:" + code + ":text"),
      env.SHARE.delete("code:" + code + ":files"),
      env.SHARE.delete("text:" + code),
      env.SHARE.delete("files:" + code),
      env.SHARE.put("migrated:" + code, "1"),
      ...[2,3,4,5,6,7,8,9].map(n => env.SHARE.put("seeded" + n + ":" + code, "1")),
    ]);
  })().catch(() => null));
  await Promise.all(jobs);
}

async function kvFileResponse(env, code, kvId) {
  const raw = await env.SHARE.get("file:" + code + ":" + kvId);
  if (!raw) return json({ error: "抱歉，该文件不存在或已被删除。" }, 404);
  const f = JSON.parse(raw);
  const bytes = b64ToBytes(f.data);
  return new Response(bytes, {
    status: 200,
    headers: {
      "Content-Type": f.type || "application/octet-stream",
      "Content-Length": String(bytes.length),
      "Content-Disposition": "attachment; filename*=UTF-8''" + encodeURIComponent(f.name),
      ...CORS,
    },
  });
}

async function roomExists(env, code) {
  // Once a room is seeded into RoomDO9, only that class can hold it;
  // checking all 9 classes woke 9 DOs per keystroke-debounce.
  const flag = await env.SHARE.get("seeded9:" + code).catch(() => null);
  if (flag) {
    const st = await env.ROOMS9.get(env.ROOMS9.idFromName(code))
      .fetch("https://do/__state").then(r => r.json()).catch(() => null);
    return !!(st && st.claimed);
  }
  const namespaces = [env.ROOMS9, env.ROOMS8, env.ROOMS7, env.ROOMS6,
    env.ROOMS5, env.ROOMS4, env.ROOMS3, env.ROOMS2, env.ROOMS];
  const checks = await Promise.all([
    ...namespaces.map(ns => ns.get(ns.idFromName(code))
      .fetch("https://do/__state").then(r => r.json()).catch(() => null)),
    env.SHARE.get("text:" + code).then(v => v ? { claimed: true } : null),
    env.SHARE.get("files:" + code).then(v => v ? { claimed: true } : null),
    env.SHARE.get("code:" + code + ":text").then(v => v ? { claimed: true } : null),
    env.SHARE.get("code:" + code + ":files").then(v => v ? { claimed: true } : null),
  ]);
  return checks.some(c => c && c.claimed);
}

function withSafeHeaders(res, cacheControl) {
  const headers = new Headers(res.headers);
  headers.set("Content-Security-Policy", "sandbox");
  headers.set("X-Content-Type-Options", "nosniff");
  if (cacheControl) headers.set("Cache-Control", cacheControl);
  return new Response(res.body, { status: res.status, headers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS });
    }

    try {
      if (path === "/api/ping" && request.method === "GET") {
        return json({ ok: true });
      }

      if (path === "/api/join" && request.method === "POST") {
        const body = await request.json().catch(() => null);
        const code = normalizeCode(body && body.code);
        if (!code) return json({ error: "房间号为 5 位字母或数字，请完整输入。" }, 400);
        const stub = await roomStub(env, code);
        const r = await stub.fetch("https://do/__auth", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            code,
            password: body && body.password,
            mode: body && body.mode === "create" ? "create" : "join",
          }),
        });
        const data = await r.json().catch(() => null);
        return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
      }

      if (path === "/api/admin/unlock" && request.method === "POST") {
        const key = request.headers.get("X-Admin-Key") || "";
        if (!env.ADMIN_KEY || key !== env.ADMIN_KEY) {
          return json({ error: "抱歉，您无权执行此操作。" }, 403);
        }
        const body = await request.json().catch(() => null);
        const code = normalizeCode(body && body.code);
        if (!code) return json({ error: "房间号为 5 位字母或数字，请完整输入。" }, 400);
        const stub = await roomStub(env, code);
        const r = await stub.fetch("https://do/__admin-unlock", { method: "POST" });
        const data = await r.json().catch(() => null);
        return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
      }

      if (path === "/api/room-exists" && request.method === "POST") {
        const body = await request.json().catch(() => null);
        const code = normalizeCode(body && body.code);
        if (!code) return json({ error: "房间号为 5 位字母或数字，请完整输入。" }, 400);
        return json({ ok: true, exists: await roomExists(env, code) });
      }

      if (path === "/api/random-code" && request.method === "POST") {
        const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
        for (let i = 0; i < 20; i++) {
          const arr = new Uint8Array(5);
          crypto.getRandomValues(arr);
          const code = [...arr].map(b => alphabet[b % alphabet.length]).join("");
          if (!await roomExists(env, code)) return json({ ok: true, code });
        }
        return json({ error: "抱歉，房间号生成失败，请稍后重试。" }, 500);
      }

      // Grant download: /api/dl/<CODE>.<gid> — no session header needed.
      const dlMatch = path.match(/^\/api\/dl\/([A-Za-z0-9]+)\.([A-Za-z0-9]+)$/);
      if (dlMatch && request.method === "GET") {
        const code = normalizeCode(dlMatch[1]);
        if (!code) return json({ error: "抱歉，该下载链接不正确。" }, 404);
        const stub = await roomStub(env, code);
        const r = await stub.fetch("https://do/dl/" + dlMatch[2]);
        const ct = r.headers.get("Content-Type") || "";
        if (ct.includes("application/json")) {
          const data = await r.json().catch(() => null);
          if (data && data.redirect === "kv") return await kvFileResponse(env, code, data.kvId);
          return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
        }
        return withSafeHeaders(r, "private, max-age=86400");
      }

      // Auth: the room code travels inside the token.
      const auth = request.headers.get("Authorization") || "";
      const bearer = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      const dot = bearer.indexOf(".");
      const code = dot > 0 ? normalizeCode(bearer.slice(0, dot)) : null;
      if (!code) return json({ error: "您的登录状态已过期，请重新输入房间号和密码。" }, 401);
      const stub = await roomStub(env, code);
      const sess = { "X-Session": bearer };

      // Single-request image upload: create + chunks + complete are
      // done server-side so the client makes one round trip instead
      // of three (each extra trip hurt badly on slow links).
      if (path === "/api/images/upload" && request.method === "POST") {
        let name = "image";
        try { name = decodeURIComponent(request.headers.get("X-Name") || "image"); }
        catch (e) { /* malformed encoding: keep default name */ }
        const type = request.headers.get("X-Type") || "application/octet-stream";
        const declared = parseInt(request.headers.get("Content-Length") || "0", 10);
        if (declared > MAX_IMAGE_BYTES)
          return json({ error: "图片大小超出 20 MB 上限，请压缩后重试。" }, 400);
        const buf = new Uint8Array(await request.arrayBuffer());
        if (buf.length > MAX_IMAGE_BYTES)
          return json({ error: "图片大小超出 20 MB 上限，请压缩后重试。" }, 400);
        const createdRes = await stub.fetch("https://do/uploads", {
          method: "POST",
          headers: { ...sess, "Content-Type": "application/json" },
          body: JSON.stringify({ name, type, size: buf.length, kind: "image" }),
        });
        const created = await createdRes.json().catch(() => null);
        if (!createdRes.ok || !created) {
          return json(created || { error: "抱歉，操作失败，请稍后重试。" }, createdRes.status);
        }
        const chunkBytes = created.chunkBytes || 8 * 1024 * 1024;
        const total = Math.max(1, Math.ceil(buf.length / chunkBytes));
        for (let i = 0; i < total; i++) {
          const part = buf.subarray(i * chunkBytes, Math.min(buf.length, (i + 1) * chunkBytes));
          const cr = await stub.fetch(
            "https://do/uploads/" + created.fileId + "/chunk?i=" + i,
            { method: "POST", headers: { ...sess, "Content-Type": "application/octet-stream" }, body: part });
          if (!cr.ok) {
            const d = await cr.json().catch(() => null);
            return json(d || { error: "上传已中断，请重试。" }, cr.status);
          }
        }
        const doneRes = await stub.fetch(
          "https://do/uploads/" + created.fileId + "/complete",
          { method: "POST", headers: sess });
        const done = await doneRes.json().catch(() => null);
        return json(done || { error: "抱歉，操作失败，请稍后重试。" }, doneRes.status);
      }

      if (path === "/api/room" && request.method === "GET") {
        const r = await stub.fetch("https://do/room", { headers: sess });
        const data = await r.json().catch(() => null);
        if (!r.ok || !data) return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
        return json({
          code,
          text: data.text,
          html: data.html || "",
          textUpdatedAt: data.textUpdatedAt,
          files: (data.files || []).map(stripInternal),
          images: (data.images || []).map(stripInternal),
          dissolveAt: data.dissolveAt || null,
        });
      }

      if (path === "/api/room/password" && request.method === "POST") {
        const body = await request.json().catch(() => null);
        const r = await stub.fetch("https://do/password", {
          method: "POST",
          headers: { ...sess, "Content-Type": "application/json" },
          body: JSON.stringify({ ...(body || {}), code }),
        });
        const data = await r.json().catch(() => null);
        return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
      }

      if (path === "/api/room/dissolve" && (request.method === "POST" || request.method === "DELETE")) {
        const body = await request.json().catch(() => null);
        const r = await stub.fetch("https://do/dissolve", {
          method: request.method,
          headers: { ...sess, "Content-Type": "application/json" },
          body: JSON.stringify({ ...(body || {}), code }),
        });
        const data = await r.json().catch(() => null);
        if (r.ok && data && data.dissolved) await wipeLegacy(env, code);
        return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
      }

      if (path === "/api/text" && request.method === "PUT") {
        return await stub.fetch("https://do/text", {
          method: "PUT",
          headers: { ...sess, "Content-Type": "application/json" },
          body: await request.text(),
        });
      }

      if (path === "/api/uploads" && request.method === "POST") {
        const r = await stub.fetch("https://do/uploads", {
          method: "POST",
          headers: { ...sess, "Content-Type": "application/json" },
          body: await request.text(),
        });
        const data = await r.json().catch(() => null);
        return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
      }

      const upMatch = path.match(/^\/api\/uploads\/([A-Za-z0-9]+)\/(chunk|complete)$/);
      if (upMatch && request.method === "POST") {
        if (upMatch[2] === "chunk") {
          const idx = url.searchParams.get("i") || "0";
          const declared = parseInt(request.headers.get("Content-Length") || "0", 10);
          if (declared > CHUNK_BYTES + 1024)
            return json({ error: "文件分片大小超出限制，上传已终止。" }, 400);
          const r = await stub.fetch("https://do/uploads/" + upMatch[1] + "/chunk?i=" + encodeURIComponent(idx), {
            method: "POST",
            headers: { ...sess, "Content-Type": "application/octet-stream" },
            body: request.body,
            duplex: "half",
          });
          const data = await r.json().catch(() => null);
          return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
        }
        const r = await stub.fetch("https://do/uploads/" + upMatch[1] + "/complete", {
          method: "POST",
          headers: sess,
        });
        const data = await r.json().catch(() => null);
        if (data && data.file) data.file = stripInternal(data.file);
        return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
      }

      if (path === "/api/files" && request.method === "DELETE") {
        const r = await stub.fetch("https://do/files", { method: "DELETE", headers: sess });
        const data = await r.json().catch(() => null);
        if (!r.ok) return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
        if (data && Array.isArray(data.kvIds)) {
          for (const id of data.kvIds) {
            try { await env.SHARE.delete("file:" + code + ":" + id); } catch (e) {}
          }
        }
        return json({ ok: true });
      }

      const imMatch = path.match(/^\/api\/images\/([A-Za-z0-9]+)$/);
      if (imMatch && (request.method === "GET" || request.method === "DELETE")) {
        const r = await stub.fetch("https://do/images/" + imMatch[1], {
          method: request.method,
          headers: sess,
        });
        if (request.method === "DELETE") {
          const data = await r.json().catch(() => null);
          return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
        }
        // Image ids are immutable, so the browser may cache them hard.
        return withSafeHeaders(r, "private, max-age=604800, immutable");
      }

      const imGrantMatch = path.match(/^\/api\/images\/([A-Za-z0-9]+)\/grant$/);
      if (imGrantMatch && request.method === "POST") {
        const r = await stub.fetch("https://do/images/" + imGrantMatch[1] + "/grant", {
          method: "POST",
          headers: sess,
        });
        const data = await r.json().catch(() => null);
        if (!r.ok || !data || !data.gid) return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
        return json({ ok: true, url: "/api/dl/" + code + "." + data.gid });
      }

      const grantMatch = path.match(/^\/api\/files\/([A-Za-z0-9]+)\/grant$/);
      if (grantMatch && request.method === "POST") {
        const r = await stub.fetch("https://do/files/" + grantMatch[1] + "/grant", {
          method: "POST",
          headers: sess,
        });
        const data = await r.json().catch(() => null);
        if (!r.ok || !data || !data.gid) return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
        return json({ ok: true, url: "/api/dl/" + code + "." + data.gid });
      }

      const fm = path.match(/^\/api\/files\/([A-Za-z0-9]+)$/);
      if (fm && request.method === "GET") {
        const r = await stub.fetch("https://do/files/" + fm[1], { headers: sess });
        const ct = r.headers.get("Content-Type") || "";
        if (ct.includes("application/json")) {
          const data = await r.json().catch(() => null);
          if (data && data.redirect === "kv") return await kvFileResponse(env, code, data.kvId || fm[1]);
          return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
        }
        return r;
      }
      if (fm && request.method === "DELETE") {
        const r = await stub.fetch("https://do/files/" + fm[1], { method: "DELETE", headers: sess });
        const data = await r.json().catch(() => null);
        if (!r.ok) return json(data || { error: "抱歉，操作失败，请稍后重试。" }, r.status);
        if (data && data.src === "kv") {
          try { await env.SHARE.delete("file:" + code + ":" + fm[1]); } catch (e) {}
        }
        return json({ ok: true });
      }

      return json({ error: "抱歉，您访问的服务不存在。" }, 404);
    } catch (e) {
      console.error("front door error", path, e && e.stack || e);
      return json({ error: "抱歉，服务器暂时出现异常，请稍后重试。" }, 500);
    }
  },
};
