const express = require("express");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false }));
app.use(cookieParser());
app.use(express.static("public"));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false
});
const PORT = process.env.PORT || 3000;
const API_BASE = "https://shirazsocial.com/shiz/api/v1";
const JWT_SECRET = process.env.JWT_SECRET || "change-this-before-production";

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY, phone VARCHAR(30) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, role VARCHAR(10) NOT NULL DEFAULT 'user',
      wallet_toman BIGINT NOT NULL DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS services (
      service_id TEXT PRIMARY KEY, name TEXT NOT NULL, category TEXT,
      rate_usd NUMERIC(18,8) NOT NULL DEFAULT 0, min_qty BIGINT DEFAULT 1,
      max_qty BIGINT DEFAULT 1000000, service_type TEXT DEFAULT 'default',
      description TEXT, dripfeed BOOLEAN DEFAULT FALSE,
      markup_toman BIGINT NOT NULL DEFAULT 10000,
      enabled BOOLEAN NOT NULL DEFAULT TRUE, synced_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS orders (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT REFERENCES users(id),
      provider_order_id TEXT, service_id TEXT, service_name TEXT,
      link TEXT, quantity BIGINT, price_toman BIGINT,
      status TEXT DEFAULT 'pending', created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS wallet_ledger (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT REFERENCES users(id),
      amount_toman BIGINT NOT NULL, balance_after BIGINT NOT NULL,
      note TEXT, admin_phone TEXT, created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  const adminPhone = process.env.ADMIN_PHONE;
  const adminPassword = process.env.ADMIN_PASSWORD;
  if (adminPhone && adminPassword) {
    const hash = await bcrypt.hash(adminPassword, 12);
    await pool.query(
      `INSERT INTO users(phone,password_hash,role) VALUES($1,$2,'admin')
       ON CONFLICT(phone) DO UPDATE SET role='admin'`,
      [adminPhone, hash]
    );
  }
  await pool.query(`INSERT INTO settings(key,value) VALUES('usd_toman','0') ON CONFLICT(key) DO NOTHING`);
}

function sign(user) {
  return jwt.sign({ id: user.id, phone: user.phone, role: user.role }, JWT_SECRET, { expiresIn: "7d" });
}
function auth(req, res, next) {
  try {
    const token = req.cookies.nex_token || (req.headers.authorization || "").replace(/^Bearer /, "");
    if (!token) return res.status(401).json({ error: "ابتدا وارد حساب شوید" });
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch { return res.status(401).json({ error: "نشست نامعتبر است؛ دوباره وارد شوید" }); }
}
function admin(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "دسترسی مدیر لازم است" });
  next();
}
function toman(n) { return Math.max(0, Math.round(Number(n) || 0)); }

async function getFxRate() {
  const configured = Number(process.env.FX_TOMAN_PER_USD || 0);
  if (configured > 0) return configured;
  const r = await fetch(process.env.FX_API_URL || "https://open.er-api.com/v6/latest/USD", { signal: AbortSignal.timeout(8000) });
  if (!r.ok) throw new Error("FX provider unavailable");
  const data = await r.json();
  const irr = Number(data?.rates?.IRR);
  if (!irr || !Number.isFinite(irr)) throw new Error("FX provider did not return IRR");
  // Public FX feeds commonly quote IRR (rial); convert rial to toman.
  return irr / 10;
}
async function provider(action, params = {}) {
  if (!process.env.SHIRAZ_API_KEY) throw new Error("SHIRAZ_API_KEY is not configured");
  const body = new URLSearchParams({ key: process.env.SHIRAZ_API_KEY, action, ...params });
  const r = await fetch(API_BASE, {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body, signal: AbortSignal.timeout(20000)
  });
  if (!r.ok) throw new Error(`Provider HTTP ${r.status}`);
  return r.json();
}
function safeService(s) {
  return {
    service_id: String(s.service), name: String(s.name || "Service"),
    category: String(s.category || "سایر خدمات"), rate_usd: Number(s.rate || 0),
    min_qty: Number(s.min || 1), max_qty: Number(s.max || 1000000),
    service_type: String(s.type || "default"), description: String(s.desc || ""),
    dripfeed: Boolean(s.dripfeed)
  };
}
async function syncServices() {
  const data = await provider("services");
  if (!Array.isArray(data)) throw new Error("Unexpected services response");
  for (const raw of data) {
    if (!raw.service) continue;
    const s = safeService(raw);
    await pool.query(`
      INSERT INTO services(service_id,name,category,rate_usd,min_qty,max_qty,service_type,description,dripfeed)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
      ON CONFLICT(service_id) DO UPDATE SET name=EXCLUDED.name, category=EXCLUDED.category,
      rate_usd=EXCLUDED.rate_usd,min_qty=EXCLUDED.min_qty,max_qty=EXCLUDED.max_qty,
      service_type=EXCLUDED.service_type,description=EXCLUDED.description,
      dripfeed=EXCLUDED.dripfeed,synced_at=NOW()
    `, [s.service_id,s.name,s.category,s.rate_usd,s.min_qty,s.max_qty,s.service_type,s.description,s.dripfeed]);
  }
  return data.length;
}
function priceFor(s, qty, fx) {
  // Provider rate is USD per 1,000 units. Markup is a fixed toman amount per order.
  return toman((Number(s.rate_usd) * Number(qty) / 1000 * fx) + Number(s.markup_toman));
}

app.get("/api/health", (_, res) => res.json({ ok: true, app: "NEX PANEL" }));

app.post("/api/register", async (req,res) => {
  try {
    const phone = String(req.body.phone || "").trim();
    const password = String(req.body.password || "");
    if (!/^09\d{9}$/.test(phone)) return res.status(400).json({ error: "شماره موبایل معتبر وارد کنید" });
    if (password.length < 8) return res.status(400).json({ error: "رمز عبور باید حداقل ۸ کاراکتر باشد" });
    const hash = await bcrypt.hash(password, 12);
    const q = await pool.query("INSERT INTO users(phone,password_hash) VALUES($1,$2) RETURNING id,phone,role,wallet_toman", [phone,hash]);
    const u = q.rows[0]; res.cookie("nex_token", sign(u), { httpOnly:true, secure:process.env.NODE_ENV==="production", sameSite:"lax", maxAge:7*864e5 });
    res.json({ user:u });
  } catch(e) { res.status(400).json({ error: e.code === "23505" ? "این شماره قبلاً ثبت شده" : "ثبت‌نام انجام نشد" }); }
});
app.post("/api/login", async (req,res) => {
  const phone = String(req.body.phone || "").trim();
  const q = await pool.query("SELECT * FROM users WHERE phone=$1", [phone]);
  const u = q.rows[0];
  if (!u || !(await bcrypt.compare(String(req.body.password||""),u.password_hash))) return res.status(401).json({ error:"شماره یا رمز عبور اشتباه است" });
  res.cookie("nex_token", sign(u), { httpOnly:true, secure:process.env.NODE_ENV==="production", sameSite:"lax", maxAge:7*864e5 });
  res.json({ user:{id:u.id,phone:u.phone,role:u.role,wallet_toman:u.wallet_toman} });
});
app.post("/api/logout", (_,res) => { res.clearCookie("nex_token"); res.json({ok:true}); });
app.get("/api/me", auth, async (req,res) => {
  const q=await pool.query("SELECT id,phone,role,wallet_toman FROM users WHERE id=$1",[req.user.id]);
  res.json({user:q.rows[0]});
});
app.get("/api/services", async (_,res) => {
  const fx = await pool.query("SELECT value FROM settings WHERE key='usd_toman'");
  const rate = Number(fx.rows[0]?.value || 0);
  const q=await pool.query("SELECT * FROM services WHERE enabled=TRUE ORDER BY category,name");
  res.json({fx_toman_per_usd:rate,services:q.rows.map(s=>({...s,price_1000_toman:priceFor(s,1000,rate)}))});
});
app.post("/api/admin/sync", auth, admin, async (_,res) => {
  try { const count=await syncServices(); res.json({ok:true,count}); }
  catch(e) { res.status(502).json({error:"همگام‌سازی ناموفق بود: "+e.message}); }
});
app.get("/api/admin/users", auth, admin, async (req,res) => {
  const q=await pool.query("SELECT id,phone,role,wallet_toman,created_at FROM users ORDER BY id DESC LIMIT 200");
  res.json({users:q.rows});
});
app.post("/api/admin/wallet", auth, admin, async (req,res) => {
  const phone=String(req.body.phone||"").trim(), amount=toman(req.body.amount), note=String(req.body.note||"شارژ توسط مدیر").slice(0,250);
  if (!phone || !amount) return res.status(400).json({error:"شماره و مبلغ معتبر لازم است"});
  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    const q=await client.query("SELECT id,wallet_toman FROM users WHERE phone=$1 FOR UPDATE",[phone]);
    if(!q.rows[0]) throw new Error("کاربر پیدا نشد");
    const balance=toman(Number(q.rows[0].wallet_toman)+amount);
    await client.query("UPDATE users SET wallet_toman=$1 WHERE id=$2",[balance,q.rows[0].id]);
    await client.query("INSERT INTO wallet_ledger(user_id,amount_toman,balance_after,note,admin_phone) VALUES($1,$2,$3,$4,$5)",[q.rows[0].id,amount,balance,note,req.user.phone]);
    await client.query("COMMIT"); res.json({ok:true,balance_toman:balance});
  } catch(e) { await client.query("ROLLBACK"); res.status(400).json({error:e.message}); }
  finally { client.release(); }
});
app.post("/api/admin/fx", auth, admin, async (req,res) => {
  const rate=Number(req.body.rate);
  if(!rate || rate<=0) return res.status(400).json({error:"نرخ معتبر نیست"});
  await pool.query("INSERT INTO settings(key,value) VALUES('usd_toman',$1) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=NOW()",[String(rate)]);
  res.json({ok:true,rate});
});
app.post("/api/admin/fx/refresh", auth, admin, async (_,res) => {
  try {
    const rate=await getFxRate();
    await pool.query("INSERT INTO settings(key,value) VALUES('usd_toman',$1) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=NOW()",[String(Math.round(rate))]);
    res.json({ok:true,rate_toman:Math.round(rate)});
  } catch(e) { res.status(502).json({error:"دریافت نرخ ارز ناموفق بود؛ نرخ قبلی حفظ شد. "+e.message}); }
});
app.get("/api/admin/ledger", auth, admin, async (_,res) => {
  const q=await pool.query("SELECT l.*,u.phone FROM wallet_ledger l JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 200");
  res.json({ledger:q.rows});
});
app.get("/api/wallet/ledger", auth, async (req,res) => {
  const q=await pool.query("SELECT amount_toman,balance_after,note,created_at FROM wallet_ledger WHERE user_id=$1 ORDER BY id DESC LIMIT 100",[req.user.id]);
  res.json({ledger:q.rows});
});
app.post("/api/order", auth, async (req,res) => {
  const serviceId=String(req.body.service_id||""), link=String(req.body.link||"").trim(), qty=Number(req.body.quantity);
  if(!link || !Number.isInteger(qty) || qty<=0) return res.status(400).json({error:"لینک و تعداد معتبر وارد کنید"});
  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    const sq=await client.query("SELECT * FROM services WHERE service_id=$1 AND enabled=TRUE",[serviceId]);
    const s=sq.rows[0]; if(!s) throw new Error("سرویس پیدا نشد");
    if(qty<Number(s.min_qty)||qty>Number(s.max_qty)) throw new Error(`تعداد باید بین ${s.min_qty} و ${s.max_qty} باشد`);
    const fxq=await client.query("SELECT value FROM settings WHERE key='usd_toman'");
    const fx=Number(fxq.rows[0]?.value||0); if(!fx) throw new Error("نرخ تبدیل ارز هنوز تنظیم نشده است");
    const price=priceFor(s,qty,fx);
    const uq=await client.query("SELECT * FROM users WHERE id=$1 FOR UPDATE",[req.user.id]);
    if(Number(uq.rows[0].wallet_toman)<price) throw new Error("موجودی کیف پول کافی نیست");
    // Call provider before charging wallet. A provider failure leaves the wallet unchanged.
    const result=await provider("add",{service:serviceId,link,quantity:String(qty)});
    if(!result || !result.order) throw new Error(result?.error || "پنل اصلی سفارش را نپذیرفت");
    const balance=Number(uq.rows[0].wallet_toman)-price;
    await client.query("UPDATE users SET wallet_toman=$1 WHERE id=$2",[balance,req.user.id]);
    await client.query("INSERT INTO orders(user_id,provider_order_id,service_id,service_name,link,quantity,price_toman,status) VALUES($1,$2,$3,$4,$5,$6,$7,'pending')",
      [req.user.id,String(result.order),serviceId,s.name,link,qty,price]);
    await client.query("INSERT INTO wallet_ledger(user_id,amount_toman,balance_after,note) VALUES($1,$2,$3,$4)",[req.user.id,-price,balance,`سفارش ${result.order} - ${s.name}`]);
    await client.query("COMMIT"); res.json({ok:true,order_id:result.order,price_toman:price,balance_toman:balance});
  } catch(e) { await client.query("ROLLBACK"); res.status(400).json({error:e.message}); }
  finally { client.release(); }
});
app.get("/api/orders", auth, async (req,res) => {
  const q=await pool.query("SELECT id,provider_order_id,service_name,quantity,price_toman,status,created_at FROM orders WHERE user_id=$1 ORDER BY id DESC LIMIT 100",[req.user.id]);
  res.json({orders:q.rows});
});
app.post("/api/orders/sync-status", auth, async (req,res) => {
  const q=await pool.query("SELECT * FROM orders WHERE user_id=$1 AND provider_order_id IS NOT NULL ORDER BY id DESC LIMIT 30",[req.user.id]);
  for(const o of q.rows) {
    try {
      const result=await provider("status",{order:o.provider_order_id});
      await pool.query("UPDATE orders SET status=$1 WHERE id=$2",[String(result.status||"pending"),o.id]);
    } catch {}
  }
  const fresh=await pool.query("SELECT id,provider_order_id,service_name,quantity,price_toman,status,created_at FROM orders WHERE user_id=$1 ORDER BY id DESC LIMIT 100",[req.user.id]);
  res.json({orders:fresh.rows});
});

app.get("*", (_,res)=>res.sendFile(require("path").join(__dirname,"public","index.html")));
initDb().then(()=>app.listen(PORT,()=>console.log(`NEX PANEL running on ${PORT}`)))
  .catch(e=>{console.error("Database initialization failed",e);process.exit(1);});
