import { DurableObject } from "cloudflare:workers";
const CATS = [5,4,8,3,5,4,4,3,3,5,6,8,3,4,4,4,5,5,10], ADMIN = "safe";
const enc = new TextEncoder();
const CHUNK = 1 << 20, MAX = 20 * CHUNK, TYPES = ["image/jpeg", "video/mp4", "video/quicktime", "video/webm"];
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const hash = async (pw, salt) => hex(await crypto.subtle.deriveBits(
  { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 100000 },
  await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]), 256));
const fail = (m, s = 400) => { throw Object.assign(new Error(m), { status: s }); };
const today = () => new Date(Date.now() + 7 * 36e5).toISOString().slice(0, 10);

export class Store extends DurableObject {
  async run(b, token, ip) {
    try { return await this.act(b, token, ip); }
    catch (e) { return { status: e.status || 500, body: { error: e.status ? e.message : "ระบบผิดพลาด" } }; }
  }
  async who(token) {
    const s = token && await this.ctx.storage.get("s:" + token);
    if (!s || s.exp < Date.now()) return null;
    return s.key === ADMIN ? { name: "Safe", role: "admin" } : await this.ctx.storage.get("u:" + s.key);
  }
  async putMedia(token, id, type, buf) {
    const db = this.ctx.storage, me = await this.who(token), d = id.startsWith("d:") && await db.get(id);
    if (!me || !d || d.by !== me.name.toLowerCase() || d.status !== "wait" || d.media) return 403;
    if (!TYPES.includes(type) || !buf.byteLength || buf.byteLength > MAX) return 400;
    for (let i = 0; i * CHUNK < buf.byteLength; i++) await db.put(`m:${id}:${i}`, buf.slice(i * CHUNK, (i + 1) * CHUNK));
    d.media = { type, size: buf.byteLength }; await db.put(id, d); return 200;
  }
  async getMedia(token, id, range) {
    const db = this.ctx.storage, me = await this.who(token), d = me && id.startsWith("d:") && await db.get(id);
    if (!d?.media || (me.role === "student" && d.by !== me.name.toLowerCase()) || (me.role === "teacher" && me.room && d.room !== me.room)) return null;
    const { type, size } = d.media, m = /^bytes=(\d*)-(\d*)$/.exec(range || "");
    let a = 0, z = size - 1;
    if (m && m[1]) { a = +m[1]; if (m[2]) z = Math.min(+m[2], z); } else if (m && m[2]) a = Math.max(0, size - +m[2]);
    if (a > z) return null;
    const out = new Uint8Array(z - a + 1);
    for (let i = Math.floor(a / CHUNK); i * CHUNK <= z; i++) {
      const c = new Uint8Array(await db.get(`m:${id}:${i}`)), from = Math.max(a - i * CHUNK, 0);
      out.set(c.subarray(from, z - i * CHUNK + 1), i * CHUNK + from - a);
    }
    return { type, size, a, z, partial: !!m, body: out };
  }
  async dropDeed(id) {
    await this.ctx.storage.delete(id);
    for (const k of (await this.ctx.storage.list({ prefix: `m:${id}:` })).keys()) await this.ctx.storage.delete(k);
  }
  async act(b, token, ip) {
    const db = this.ctx.storage, ok = (body = {}, cookie) => ({ status: 200, body, cookie });
    const name = String(b.name || "").trim(), key = name.toLowerCase(), pw = String(b.password || "");
    const newUser = async (role, room) => {
      if (name.length < 2 || name.length > 30) fail("ชื่อต้องยาว 2-30 ตัว");
      if (pw.length < 8 || pw.length > 64) fail("รหัสต้องมีอย่างน้อย 8 ตัว");
      if (role === "student" && !/^ม\.([1-3]\/([1-9]|1[01])|[4-6]\/([1-9]|1[0-2]))$/.test(room)) fail("กรุณาเลือกชั้นและห้อง");
      if (key === ADMIN || await db.get("u:" + key)) fail("ชื่อนี้ใช้ไม่ได้");
      const salt = crypto.randomUUID();
      await db.put("u:" + key, { name, full: String(b.full || "").trim().slice(0, 60), role, room: role === "admin" ? "" : String(room || ""), salt, hash: await hash(pw, salt) });
    };
    if (b.action === "register") { const code = await db.get("code"); if (!code || b.code !== code) fail("รหัสโรงเรียนไม่ถูกต้อง หรือยังไม่เปิดรับสมัคร", 403); await newUser("student", b.room); return ok(); }
    if (b.action === "login") {
      const fk = `f:${key}|${ip}`, f = await db.get(fk) || { n: 0, until: 0 };
      if (f.until > Date.now()) fail("ใส่ผิดหลายครั้ง รอ 15 นาที", 429);
      let user = null;
      if (key === ADMIN) {
        if (!this.env.ADMIN_PASSWORD) fail("ยังไม่ได้ตั้ง ADMIN_PASSWORD ใน Cloudflare", 503);
        if (pw === this.env.ADMIN_PASSWORD) user = { name: "Safe", role: "admin" };
      } else {
        const u = await db.get("u:" + key);
        if (u && await hash(pw, u.salt) === u.hash) user = u;
      }
      if (!user) { f.n++; if (f.n >= 5) { f.until = Date.now() + 9e5; f.n = 0; } await db.put(fk, f); fail("ชื่อหรือรหัสไม่ถูกต้อง", 401); }
      await db.delete(fk);
      const t = crypto.randomUUID();
      await db.put("s:" + t, { key, exp: Date.now() + 288e5 });
      return ok({}, t);
    }
    const me = await this.who(token);
    if (!me) fail("กรุณาเข้าสู่ระบบ", 401);
    const mine = me.name.toLowerCase(), staff = me.role !== "student", admin = me.role === "admin";
    const cap = await db.get("cap") || 20;
    const deeds = async () => [...(await db.list({ prefix: "d:" })).values()];
    switch (b.action) {
      case "logout": await db.delete("s:" + token); return ok({}, "");
      case "state": {
        const all = await deeds();
        const users = admin ? [...(await db.list({ prefix: "u:" })).values()].map(u => ({ name: u.name, role: u.role, room: u.room })) : [];
        const studs = [...(await db.list({ prefix: "u:" })).values()].filter(u => u.role === "student");
        const pts = new Map(studs.map(u => [u.name.toLowerCase(), 0])), rm = {};
        for (const d of all) if (d.status === "ok" && pts.has(d.by)) pts.set(d.by, pts.get(d.by) + d.points);
        for (const u of studs) rm[u.room] = (rm[u.room] || 0) + pts.get(u.name.toLowerCase());
        const pos = (list, v) => 1 + list.filter(x => x > v).length;
        const rooms = Object.entries(rm).filter(r => r[1] > 0).sort((a, b) => b[1] - a[1]).map(([room, p]) => ({ room, p, pos: pos(Object.values(rm), p) }));
        let rank = null;
        if (!staff) {
          const total = pts.get(mine) || 0, mates = studs.filter(u => u.room === me.room).map(u => pts.get(u.name.toLowerCase()));
          rank = { total, pos: pos([...pts.values()], total), count: studs.length, inRoom: pos(mates, total), mates: mates.length,
            roomPos: pos(Object.values(rm), rm[me.room] || 0), roomTotal: rm[me.room] || 0, roomCount: Object.keys(rm).length };
        }
        const scope = x => admin || (me.role === "teacher" ? !me.room || x.room === me.room : x.by === mine);
        const orders = [...(await db.list({ prefix: "x:" })).values()].filter(scope);
        const rewards = [...(await db.list({ prefix: "r:" })).values()];
        return ok({ orders, rewards, students: staff ? studs.filter(u => admin || !me.room || u.room === me.room).map(u => ({ name: u.name, room: u.room })) : [],
          code: admin ? await db.get("code") || "" : undefined, rank, rooms, me: { name: me.name, full: me.full, bio: me.bio, avatar: me.avatar, role: me.role, room: me.room }, cap, users, deeds: all.filter(scope) });
      }
      case "submit": {
        const what = String(b.what || "").trim().slice(0, 200), cat = Number(b.cat), lv = Number(b.lv);
        if (me.role !== "student" || !what || !(cat in CATS) || ![1, 1.5, 2].includes(lv)) fail("ข้อมูลไม่ถูกต้อง");
        if ((await deeds()).filter(d => d.by === mine && d.date === today()).length >= 5) fail("ส่งได้วันละไม่เกิน 5 รายการ", 429);
        const id = `d:${Date.now()}-${crypto.randomUUID().slice(0, 6)}`;
        await db.put(id, { id, by: mine, name: me.name, room: me.room, what, where: String(b.where || "").trim().slice(0, 80), cat, lv, date: today(), status: "wait", points: 0 });
        return ok({ id });
      }
      case "cancel": {
        const d = String(b.id).startsWith("d:") && await db.get(b.id);
        if (!d || d.by !== mine || d.status !== "wait" || d.media) fail("ยกเลิกไม่ได้", 403);
        await this.dropDeed(d.id); return ok();
      }
      case "profile": {
        const u = !admin && await db.get("u:" + mine), av = String(b.avatar || "");
        if (!u || (av && (av.length > 150000 || !/^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/.test(av)))) fail("บันทึกโปรไฟล์ไม่ได้");
        u.bio = String(b.bio || "").trim().slice(0, 120);
        if (!u.full) u.full = String(b.full || "").trim().slice(0, 60);
        if (av) u.avatar = av;
        await db.put("u:" + mine, u); return ok();
      }
      case "changePw": {
        const u = !admin && await db.get("u:" + mine), np = String(b.next || "");
        if (!u || np.length < 8 || np.length > 64 || await hash(pw, u.salt) !== u.hash) fail("รหัสเดิมไม่ถูก หรือรหัสใหม่สั้นกว่า 8 ตัว");
        u.salt = crypto.randomUUID(); u.hash = await hash(np, u.salt); await db.put("u:" + mine, u); return ok();
      }
      case "give": {
        const u = staff && await db.get("u:" + key), cat = Number(b.cat);
        if (!u || u.role !== "student" || !(cat in CATS) || (!admin && me.room && u.room !== me.room)) fail("ให้แต้มไม่ได้", 403);
        const used = (await deeds()).filter(x => x.by === key && x.date === today() && x.status === "ok").reduce((a, x) => a + x.points, 0);
        const points = Math.max(0, Math.min(CATS[cat], cap - used));
        if (!points) fail("นักเรียนได้แต้มครบเพดานวันนี้แล้ว");
        const id = `d:${Date.now()}-${crypto.randomUUID().slice(0, 6)}`;
        await db.put(id, { id, by: key, name: u.name, room: u.room, what: String(b.what || "ครูให้แต้ม").slice(0, 200), cat, lv: 1, date: today(), status: "ok", points, checker: me.name });
        return ok();
      }
      case "redeem": {
        const r = me.role === "student" && String(b.id).startsWith("r:") && await db.get(b.id);
        const earned = (await deeds()).filter(x => x.by === mine && x.status === "ok").reduce((a, x) => a + x.points, 0);
        const spent = [...(await db.list({ prefix: "x:" })).values()].filter(x => x.by === mine && x.status !== "no").reduce((a, x) => a + x.cost, 0);
        if (!r || r.stock < 1 || earned - spent < r.cost) fail("แต้มไม่พอหรือของหมด");
        r.stock--; await db.put(r.id, r);
        const id = `x:${Date.now()}-${crypto.randomUUID().slice(0, 6)}`;
        await db.put(id, { id, rid: r.id, item: r.name, cost: r.cost, by: mine, name: me.name, room: me.room, status: "wait", date: today() });
        return ok();
      }
      case "order": {
        const x = staff && String(b.id).startsWith("x:") && await db.get(b.id);
        if (!x || x.status !== "wait" || (!admin && me.room && x.room !== me.room)) fail("ทำรายการไม่ได้", 403);
        x.status = b.done ? "ok" : "no"; await db.put(x.id, x);
        if (!b.done) { const r = await db.get(x.rid); if (r) { r.stock++; await db.put(r.id, r); } }
        return ok();
      }
      case "decide": {
        const d = staff && await db.get(String(b.id));
        if (!d || d.status !== "wait" || (!admin && me.room && d.room !== me.room)) fail("ทำรายการไม่ได้", 403);
        if (b.approve) {
          const used = (await deeds()).filter(x => x.by === d.by && x.date === d.date && x.status === "ok").reduce((a, x) => a + x.points, 0);
          d.points = Math.max(0, Math.min(Math.round(CATS[d.cat] * d.lv), cap - used)); d.status = "ok";
        } else { d.status = "no"; d.reason = String(b.reason || "").slice(0, 100); }
        d.checker = me.name; await db.put(d.id, d); return ok();
      }
    }
    if (!admin) fail("เฉพาะแอดมิน", 403);
    if (b.action === "addUser") await newUser(b.role === "teacher" ? "teacher" : "student", b.room);
    else if (b.action === "setCode") await db.put("code", String(b.code || "").trim().slice(0, 30));
    else if (b.action === "addReward" && name && b.cost >= 1 && b.stock >= 0) { const id = "r:" + crypto.randomUUID().slice(0, 8); await db.put(id, { id, name: name.slice(0, 60), cost: Math.floor(b.cost), stock: Math.floor(b.stock) }); }
    else if (b.action === "delReward" && String(b.id).startsWith("r:")) await db.delete(b.id);
    else if (b.action === "delUser") await db.delete("u:" + key);
    else if (b.action === "resetPw") {
      const u = await db.get("u:" + key);
      if (!u || pw.length < 8) fail("รหัสต้องมีอย่างน้อย 8 ตัว");
      u.salt = crypto.randomUUID(); u.hash = await hash(pw, u.salt); await db.put("u:" + key, u);
    }
    else if (b.action === "delDeed" && String(b.id).startsWith("d:")) await this.dropDeed(b.id);
    else if (b.action === "setCap" && b.cap >= 1 && b.cap <= 100) await db.put("cap", Math.floor(b.cap));
    else fail("คำสั่งไม่ถูกต้อง");
    if (b.action === "delUser" || b.action === "resetPw")
      for (const [k, v] of await db.list({ prefix: "s:" })) if (v.key === key) await db.delete(k);
    return ok();
  }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), token = req.headers.get("cookie")?.match(/(?:^|; )s=([\w-]+)/)?.[1];
    const store = () => env.STORE.get(env.STORE.idFromName("main"));
    if (url.pathname === "/media") {
      const id = url.searchParams.get("id") || "";
      if (req.method === "PUT") {
        if (!token || +req.headers.get("content-length") > MAX) return new Response("", { status: 413 });
        return new Response("", { status: await store().putMedia(token, id, req.headers.get("content-type"), await req.arrayBuffer()) });
      }
      const m = await store().getMedia(token, id, req.headers.get("range"));
      if (!m) return new Response("Not found", { status: 404 });
      return new Response(m.body, { status: m.partial ? 206 : 200, headers: {
        "content-type": m.type, "accept-ranges": "bytes", "cache-control": "private, no-store", "x-content-type-options": "nosniff",
        ...(m.partial && { "content-range": `bytes ${m.a}-${m.z}/${m.size}` }) } });
    }
    if (url.pathname !== "/api") return env.ASSETS ? env.ASSETS.fetch(req) : new Response("Not found", { status: 404 });
    if (req.method !== "POST" || !req.headers.get("content-type")?.startsWith("application/json")) return new Response("Bad request", { status: 400 });
    const body = await req.json().catch(() => ({}));
    const r = await store().run(body || {}, token, req.headers.get("cf-connecting-ip") || "local");
    const res = Response.json(r.body, { status: r.status });
    if (r.cookie !== undefined) res.headers.set("set-cookie", `s=${r.cookie}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${r.cookie ? 28800 : 0}`);
    return res;
  }
};
