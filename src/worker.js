import { DurableObject } from "cloudflare:workers";
const CATS = [5, 4, 8, 3, 5], ADMIN = "safe";
const enc = new TextEncoder();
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
  async act(b, token, ip) {
    const db = this.ctx.storage, ok = (body = {}, cookie) => ({ status: 200, body, cookie });
    const name = String(b.name || "").trim(), key = name.toLowerCase(), pw = String(b.password || "");
    const newUser = async (role, room) => {
      if (name.length < 2 || name.length > 30) fail("ชื่อต้องยาว 2-30 ตัว");
      if (pw.length < 8 || pw.length > 64) fail("รหัสต้องมีอย่างน้อย 8 ตัว");
      if (role === "student" && !/^ม\.([1-3]\/([1-9]|1[01])|[4-6]\/([1-9]|1[0-2]))$/.test(room)) fail("กรุณาเลือกชั้นและห้อง");
      if (key === ADMIN || await db.get("u:" + key)) fail("ชื่อนี้ใช้ไม่ได้");
      const salt = crypto.randomUUID();
      await db.put("u:" + key, { name, role, room: role === "student" ? room : "", salt, hash: await hash(pw, salt) });
    };
    if (b.action === "register") { await newUser("student", b.room); return ok(); }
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
    const s = token && await db.get("s:" + token);
    const me = s && s.exp > Date.now() && (s.key === ADMIN ? { name: "Safe", role: "admin" } : await db.get("u:" + s.key));
    if (!me) fail("กรุณาเข้าสู่ระบบ", 401);
    const mine = me.name.toLowerCase(), staff = me.role !== "student", admin = me.role === "admin";
    const cap = await db.get("cap") || 20;
    const deeds = async () => [...(await db.list({ prefix: "d:" })).values()];
    switch (b.action) {
      case "logout": await db.delete("s:" + token); return ok({}, "");
      case "state": {
        const all = await deeds();
        const users = admin ? [...(await db.list({ prefix: "u:" })).values()].map(u => ({ name: u.name, role: u.role, room: u.room })) : [];
        return ok({ me: { name: me.name, role: me.role, room: me.room }, cap, users, deeds: staff ? all : all.filter(d => d.by === mine) });
      }
      case "submit": {
        const what = String(b.what || "").trim().slice(0, 200), cat = Number(b.cat), lv = Number(b.lv);
        if (me.role !== "student" || !what || !(cat in CATS) || ![1, 1.5, 2].includes(lv)) fail("ข้อมูลไม่ถูกต้อง");
        const id = `d:${Date.now()}-${crypto.randomUUID().slice(0, 6)}`;
        await db.put(id, { id, by: mine, name: me.name, room: me.room, what, cat, lv, date: today(), status: "wait", points: 0 });
        return ok();
      }
      case "decide": {
        const d = staff && await db.get(String(b.id));
        if (!d || d.status !== "wait") fail("ทำรายการไม่ได้", 403);
        if (b.approve) {
          const used = (await deeds()).filter(x => x.by === d.by && x.date === d.date && x.status === "ok").reduce((a, x) => a + x.points, 0);
          d.points = Math.max(0, Math.min(Math.round(CATS[d.cat] * d.lv), cap - used)); d.status = "ok";
        } else { d.status = "no"; d.reason = String(b.reason || "").slice(0, 100); }
        d.checker = me.name; await db.put(d.id, d); return ok();
      }
    }
    if (!admin) fail("เฉพาะแอดมิน", 403);
    if (b.action === "addUser") await newUser(b.role === "teacher" ? "teacher" : "student", b.room);
    else if (b.action === "delUser") await db.delete("u:" + key);
    else if (b.action === "resetPw") {
      const u = await db.get("u:" + key);
      if (!u || pw.length < 8) fail("รหัสต้องมีอย่างน้อย 8 ตัว");
      u.salt = crypto.randomUUID(); u.hash = await hash(pw, u.salt); await db.put("u:" + key, u);
    }
    else if (b.action === "delDeed" && String(b.id).startsWith("d:")) await db.delete(b.id);
    else if (b.action === "setCap" && b.cap >= 1 && b.cap <= 100) await db.put("cap", Math.floor(b.cap));
    else fail("คำสั่งไม่ถูกต้อง");
    if (b.action === "delUser" || b.action === "resetPw")
      for (const [k, v] of await db.list({ prefix: "s:" })) if (v.key === key) await db.delete(k);
    return ok();
  }
}

export default {
  async fetch(req, env) {
    if (new URL(req.url).pathname !== "/api") return env.ASSETS ? env.ASSETS.fetch(req) : new Response("Not found", { status: 404 });
    if (req.method !== "POST" || !req.headers.get("content-type")?.startsWith("application/json")) return new Response("Bad request", { status: 400 });
    const body = await req.json().catch(() => ({}));
    const token = req.headers.get("cookie")?.match(/(?:^|; )s=([\w-]+)/)?.[1];
    const r = await env.STORE.get(env.STORE.idFromName("main")).run(body || {}, token, req.headers.get("cf-connecting-ip") || "local");
    const res = Response.json(r.body, { status: r.status });
    if (r.cookie !== undefined) res.headers.set("set-cookie", `s=${r.cookie}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${r.cookie ? 28800 : 0}`);
    return res;
  }
};
