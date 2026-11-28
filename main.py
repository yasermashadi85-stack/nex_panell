
import os
import sqlite3
import hashlib
import hmac
import secrets
import logging
from contextlib import contextmanager
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware


logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("nexpanel")

APP_NAME = "NEX PANEL"
DB_PATH = "nexpanel.db"

API_URL = os.getenv(
    "ARZAN_API_URL",
    "https://www.arzanpanel-iran.com/arzanpanel/api/v1"
)
API_KEY = os.getenv("ARZAN_API_KEY", "")
RATE_TO_TOMAN = float(os.getenv("ARZAN_RATE_TO_TOMAN", "1"))

SESSION_SECRET = os.getenv("SESSION_SECRET", "")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")

app = FastAPI(title=APP_NAME)

app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET or secrets.token_urlsafe(48),
    same_site="lax",
    https_only=True
)


@contextmanager
def database():
    con = sqlite3.connect(DB_PATH, timeout=30)
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    finally:
        con.close()


def hash_password(password):
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt.encode(), 200000
    ).hex()
    return salt + "$" + hashed


def verify_password(password, stored):
    try:
        salt, old_hash = stored.split("$", 1)
        new_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), salt.encode(), 200000
        ).hex()
        return hmac.compare_digest(new_hash, old_hash)
    except Exception:
        return False


def init_db():
    with database() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                balance INTEGER NOT NULL DEFAULT 0,
                is_admin INTEGER NOT NULL DEFAULT 0
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                name TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                service_id TEXT NOT NULL,
                service_name TEXT NOT NULL,
                link TEXT NOT NULL,
                quantity INTEGER NOT NULL,
                price INTEGER NOT NULL,
                supplier_order_id TEXT,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                amount INTEGER NOT NULL,
                description TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        con.execute("""
            INSERT OR IGNORE INTO settings (name, value)
            VALUES ('profit', '30000')
        """)

        if ADMIN_USERNAME and ADMIN_PASSWORD:
            existing = con.execute(
                "SELECT id FROM users WHERE username = ?",
                (ADMIN_USERNAME,)
            ).fetchone()

            if not existing:
                con.execute("""
                    INSERT INTO users (username, password, is_admin)
                    VALUES (?, ?, 1)
                """, (ADMIN_USERNAME, hash_password(ADMIN_PASSWORD)))


def get_user(user_id):
    if not user_id:
        return None

    with database() as con:
        return con.execute(
            "SELECT * FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()


def get_profit():
    with database() as con:
        row = con.execute(
            "SELECT value FROM settings WHERE name = 'profit'"
        ).fetchone()

    return int(row["value"]) if row else 30000


def set_profit(value):
    with database() as con:
        con.execute("""
            INSERT INTO settings (name, value)
            VALUES ('profit', ?)
            ON CONFLICT(name) DO UPDATE SET value = excluded.value
        """, (str(value),))


def supplier_request(action, **params):
    if not API_KEY:
        raise RuntimeError(
            "کلید API تنظیم نشده است. متغیر ARZAN_API_KEY را بررسی کنید."
        )

    parsed = urlparse(API_URL)
    if parsed.scheme != "https" or not parsed.netloc:
        raise RuntimeError("آدرس API معتبر نیست.")

    payload = {
        "key": API_KEY,
        "action": action,
        **params
    }

    logger.info("Starting supplier API request. Action=%s", action)

    try:
        response = httpx.post(
            API_URL,
            json=payload,
            timeout=httpx.Timeout(30.0, connect=15.0),
            follow_redirects=True
        )

        logger.info(
            "Supplier API response received. Action=%s Status=%s",
            action,
            response.status_code
        )

        if response.status_code >= 400:
            safe_body = response.text.replace(API_KEY, "[REDACTED]")
            logger.error(
                "Supplier API HTTP error. Status=%s Body=%s",
                response.status_code,
                safe_body[:1500]
            )
            raise RuntimeError(
                f"سرور ارزان پنل خطای HTTP {response.status_code} برگرداند."
            )

        try:
            data = response.json()
        except ValueError:
            safe_body = response.text.replace(API_KEY, "[REDACTED]")
            logger.error(
                "Supplier API returned non-JSON response: %s",
                safe_body[:1500]
            )
            raise RuntimeError(
                "پاسخ سرور ارزان پنل JSON معتبر نیست. جزئیات در Render Logs ثبت شد."
            )

        if isinstance(data, dict) and data.get("error"):
            safe_error = str(data["error"]).replace(API_KEY, "[REDACTED]")
            logger.error("Supplier API application error: %s", safe_error)
            raise RuntimeError("ارزان پنل خطا برگرداند: " + safe_error[:500])

        logger.info("Supplier API request completed. Action=%s", action)
        return data

    except httpx.TimeoutException as exc:
        logger.error(
            "Supplier API timeout. Action=%s Error=%s",
            action,
            type(exc).__name__
        )
        raise RuntimeError("اتصال به ارزان پنل بیش از حد طول کشید.")

    except httpx.ConnectError as exc:
        logger.error(
            "Supplier API connection error. Action=%s Error=%s Detail=%s",
            action,
            type(exc).__name__,
            str(exc)[:1000]
        )
        raise RuntimeError(
            "اتصال به سرور ارزان پنل برقرار نشد. جزئیات در Render Logs ثبت شد."
        )

    except httpx.RequestError as exc:
        logger.error(
            "Supplier API request error. Action=%s Error=%s Detail=%s",
            action,
            type(exc).__name__,
            str(exc)[:1000]
        )
        raise RuntimeError(
            "خطای درخواست به ارزان پنل. جزئیات در Render Logs ثبت شد."
        )


def get_services():
    data = supplier_request("services")

    if not isinstance(data, list):
        logger.error(
            "Unexpected services response type: %s",
            type(data).__name__
        )
        raise RuntimeError(
            "ساختار پاسخ فهرست سرویس‌ها معتبر نیست. Render Logs را بررسی کنید."
        )

    return data


def service_price(service, quantity):
    rate = float(service.get("rate", 0) or 0)
    service_type = str(service.get("type", "")).lower()

    if "package" in service_type:
        base = rate * RATE_TO_TOMAN
    else:
        base = rate * quantity / 1000 * RATE_TO_TOMAN

    return max(0, int(round(base + get_profit())))


def money(value):
    return f"{int(value):,}"


def layout(title, content, user=None):
    navigation = '<a href="/">خانه</a>'

    if user:
        navigation += """
        <a href="/dashboard">حساب کاربری</a>
        <a href="/services">سرویس‌ها</a>
        <a href="/orders">سفارش‌ها</a>
        <a href="/logout">خروج</a>
        """

    return f"""
    <!DOCTYPE html>
    <html lang="fa" dir="rtl">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{title} | NEX PANEL</title>
        <style>
        *{{box-sizing:border-box}}
        body{{margin:0;background:#080d18;color:#f3f6ff;font-family:Tahoma,Arial}}
        header{{background:#101a2d;border-bottom:1px solid #203653;padding:18px 5%;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:15px}}
        .logo{{font-size:23px;font-weight:bold;color:#40aaff}}
        nav{{display:flex;gap:15px;flex-wrap:wrap}}
        a{{color:#59b5ff;text-decoration:none}}
        .container{{width:min(1050px,92%);margin:35px auto}}
        .card{{background:#111d31;border:1px solid #243b5b;border-radius:15px;padding:22px;margin-bottom:18px}}
        h1,h2,h3{{margin-top:0}}
        .muted{{color:#a7b7ce;line-height:2}}
        input,select{{display:block;width:100%;padding:13px;margin:12px 0;border-radius:9px;border:1px solid #304767;background:#091426;color:white;font-size:15px}}
        button,.btn{{display:inline-block;padding:13px 19px;border:0;border-radius:9px;background:#1687ed;color:white;cursor:pointer;font-size:14px}}
        button:hover,.btn:hover{{background:#086dcc}}
        .secondary{{background:#293e5b}}
        .error{{color:#ff7777;margin:12px 0}}
        .success{{color:#4de0a0;margin:12px 0}}
        .balance{{font-size:27px;color:#45b5ff;font-weight:bold}}
        .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:15px}}
        .table-wrap{{overflow-x:auto}}
        table{{width:100%;border-collapse:collapse;min-width:550px}}
        th,td{{padding:13px;border-bottom:1px solid #293d59;text-align:right}}
        th{{color:#58b7ff}}
        footer{{text-align:center;padding:25px;color:#8495ad}}
        </style>
    </head>
    <body>
        <header>
            <div class="logo">NEX PANEL</div>
            <nav>{navigation}</nav>
        </header>
        <main class="container">{content}</main>
        <footer>NEX PANEL</footer>
    </body>
    </html>
    """


def error_page(message):
    return HTMLResponse(
        layout(
            "خطا",
            f'<div class="card"><p class="error">{message}</p><a href="/">بازگشت</a></div>'
        ),
        status_code=400
    )


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
def home(request: Request):
    user = get_user(request.session.get("user_id"))

    if user:
        return RedirectResponse("/dashboard", status_code=303)

    content = """
    <div class="card" style="text-align:center;padding:45px 20px">
        <h1>به NEX PANEL خوش آمدید</h1>
        <p class="muted">پنل خدمات مجازی با محیط فارسی و سریع</p>
        <a class="btn" href="/register">ثبت نام</a>
        <a class="btn secondary" href="/login">ورود</a>
    </div>
    """
    return HTMLResponse(layout("صفحه اصلی", content))


@app.get("/register")
def register_page():
    content = """
    <div class="card">
        <h2>ساخت حساب کاربری</h2>
        <form method="post">
            <input name="username" placeholder="نام کاربری" required minlength="3" maxlength="30">
            <input name="password" type="password" placeholder="رمز عبور - حداقل ۸ کاراکتر" required minlength="8">
            <button>ثبت نام</button>
        </form>
        <p class="muted">حساب دارید؟ <a href="/login">ورود</a></p>
    </div>
    """
    return HTMLResponse(layout("ثبت نام", content))


@app.post("/register")
def register(
    request: Request,
    username: str = Form(...),
    password: str = Form(...)
):
    username = username.strip()

    if not 3 <= len(username) <= 30:
        return error_page("نام کاربری باید بین ۳ تا ۳۰ کاراکتر باشد.")

    if not username.replace("_", "").isalnum():
        return error_page("نام کاربری معتبر نیست.")

    if len(password) < 8:
        return error_page("رمز عبور باید حداقل ۸ کاراکتر باشد.")

    try:
        with database() as con:
            cursor = con.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hash_password(password))
            )
            user_id = cursor.lastrowid

        request.session.clear()
        request.session["user_id"] = user_id
        return RedirectResponse("/dashboard", status_code=303)

    except sqlite3.IntegrityError:
        return error_page("این نام کاربری قبلاً ثبت شده است.")


@app.get("/login")
def login_page():
    content = """
    <div class="card">
        <h2>ورود به حساب</h2>
        <form method="post">
            <input name="username" placeholder="نام کاربری" required>
            <input name="password" type="password" placeholder="رمز عبور" required>
            <button>ورود</button>
        </form>
        <p class="muted"><a href="/register">ساخت حساب جدید</a></p>
    </div>
    """
    return HTMLResponse(layout("ورود", content))


@app.post("/login")
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...)
):
    with database() as con:
        user = con.execute(
            "SELECT * FROM users WHERE username = ?",
            (username.strip(),)
        ).fetchone()

    if not user or not verify_password(password, user["password"]):
        return error_page("نام کاربری یا رمز عبور اشتباه است.")

    request.session.clear()
    request.session["user_id"] = user["id"]
    return RedirectResponse("/dashboard", status_code=303)


@app.get("/dashboard")
def dashboard(request: Request):
    user = get_user(request.session.get("user_id"))

    if not user:
        return RedirectResponse("/login", status_code=303)

    admin_link = (
        '<a class="btn" href="/admin">مدیریت پنل</a>'
        if user["is_admin"] else ""
    )

    content = f"""
    <div class="card">
        <h1>سلام {user['username']} 👋</h1>
        <p class="muted">به پنل کاربری خوش آمدید.</p>
        <p>موجودی شما:</p>
        <div class="balance">{money(user['balance'])} تومان</div>
    </div>
    <div class="card">
        <a class="btn" href="/services">مشاهده سرویس‌ها</a>
        <a class="btn secondary" href="/orders">سفارش‌های من</a>
        {admin_link}
    </div>
    """
    return HTMLResponse(layout("داشبورد", content, user))


@app.get("/services")
def services_page(request: Request):
    user = get_user(request.session.get("user_id"))

    if not user:
        return RedirectResponse("/login", status_code=303)

    try:
        services = get_services()
    except Exception as exc:
        return HTMLResponse(
            layout("سرویس‌ها", f'<div class="card"><p class="error">{str(exc)}</p></div>', user)
        )

    rows = ""

    for service in services:
        service_id = service.get("service", "")
        name = str(service.get("name", "سرویس"))
        category = str(service.get("category", "عمومی"))
        rate = service.get("rate", 0)
        minimum = service.get("min", 0)
        maximum = service.get("max", 0)

        rows += f"""
        <tr>
            <td>{service_id}</td>
            <td>{name}</td>
            <td>{category}</td>
            <td>{rate}</td>
            <td>{minimum}</td>
            <td>{maximum}</td>
            <td><a class="btn" href="/order/{service_id}">سفارش</a></td>
        </tr>
        """

    content = f"""
    <div class="card">
        <h2>فهرست خدمات</h2>
        <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>شناسه</th><th>نام سرویس</th><th>دسته</th>
                    <th>نرخ API</th><th>حداقل</th><th>حداکثر</th><th></th>
                </tr>
            </thead>
            <tbody>{rows or '<tr><td colspan="7">سرویسی یافت نشد.</td></tr>'}</tbody>
        </table>
        </div>
    </div>
    """
    return HTMLResponse(layout("سرویس‌ها", content, user))


@app.get("/order/{service_id}")
def order_page(service_id: str, request: Request):
    user = get_user(request.session.get("user_id"))

    if not user:
        return RedirectResponse("/login", status_code=303)

    try:
        services = get_services()
        service = next(
            (item for item in services if str(item.get("service")) == service_id),
            None
        )
    except Exception as exc:
        return HTMLResponse(
            layout("ثبت سفارش", f'<div class="card"><p class="error">{str(exc)}</p></div>', user)
        )

    if not service:
        return error_page("سرویس پیدا نشد.")

    name = str(service.get("name", "سرویس"))
    minimum = int(service.get("min", 1) or 1)
    maximum = int(service.get("max", 1000000) or 1000000)

    content = f"""
    <div class="card">
        <h2>ثبت سفارش</h2>
        <p>{name}</p>
        <p class="muted">حداقل: {minimum} | حداکثر: {maximum}</p>
        <form method="post">
            <input name="link" type="url" placeholder="لینک مورد نظر" required>
            <input name="quantity" type="number" min="{minimum}" max="{maximum}" placeholder="تعداد" required>
            <button>ثبت سفارش</button>
        </form>
    </div>
    """
    return HTMLResponse(layout("ثبت سفارش", content, user))


@app.post("/order/{service_id}")
def create_order(
    service_id: str,
    request: Request,
    link: str = Form(...),
    quantity: int = Form(...)
):
    user = get_user(request.session.get("user_id"))

    if not user:
        return RedirectResponse("/login", status_code=303)

    if not link.startswith(("https://", "http://")):
        return error_page("لینک واردشده معتبر نیست.")

    try:
        services = get_services()
        service = next(
            (item for item in services if str(item.get("service")) == service_id),
            None
        )

        if not service:
            return error_page("سرویس پیدا نشد.")

        minimum = int(service.get("min", 1) or 1)
        maximum = int(service.get("max", 1000000) or 1000000)

        if quantity < minimum or quantity > maximum:
            return error_page("تعداد واردشده خارج از محدوده مجاز است.")

        price = service_price(service, quantity)

        if price <= 0:
            return error_page("قیمت سرویس معتبر نیست.")

        with database() as con:
            current_user = con.execute(
                "SELECT balance FROM users WHERE id = ?",
                (user["id"],)
            ).fetchone()

            if not current_user or current_user["balance"] < price:
                return error_page("موجودی حساب شما کافی نیست.")

        result = supplier_request(
            "add",
            service=service_id,
            link=link,
            quantity=quantity
        )

        if not isinstance(result, dict) or not result.get("order"):
            logger.error("Unexpected add-order response structure.")
            return error_page("پاسخ ثبت سفارش معتبر نیست. Render Logs را بررسی کنید.")

        supplier_id = str(result["order"])

        with database() as con:
            current_user = con.execute(
                "SELECT balance FROM users WHERE id = ?",
                (user["id"],)
            ).fetchone()

            if not current_user or current_user["balance"] < price:
                logger.error(
                    "Supplier accepted order but user balance changed. Supplier order=%s",
                    supplier_id
                )
                return error_page(
                    "سفارش به تامین‌کننده ارسال شده اما موجودی حساب تغییر کرده است. با پشتیبانی تماس بگیرید."
                )

            con.execute(
                "UPDATE users SET balance = balance - ? WHERE id = ?",
                (price, user["id"])
            )

            con.execute("""
                INSERT INTO orders
                (user_id, service_id, service_name, link, quantity,
                 price, supplier_order_id, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                user["id"],
                service_id,
                str(service.get("name", "سرویس")),
                link,
                quantity,
                price,
                supplier_id,
                "ارسال شده به تامین‌کننده"
            ))

            con.execute("""
                INSERT INTO transactions (user_id, amount, description)
                VALUES (?, ?, ?)
            """, (
                user["id"],
                -price,
                "ثبت سفارش شماره " + supplier_id
            ))

        return RedirectResponse("/orders", status_code=303)

    except Exception as exc:
        logger.exception("Order creation failed.")
        return error_page(str(exc))


@app.get("/orders")
def orders_page(request: Request):
    user = get_user(request.session.get("user_id"))

    if not user:
        return RedirectResponse("/login", status_code=303)

    with database() as con:
        orders = con.execute("""
            SELECT * FROM orders
            WHERE user_id = ?
            ORDER BY id DESC
        """, (user["id"],)).fetchall()

    rows = ""

    for order in orders:
        rows += f"""
        <tr>
            <td>{order['id']}</td>
            <td>{order['service_name']}</td>
            <td>{order['quantity']}</td>
            <td>{money(order['price'])} تومان</td>
            <td>{order['supplier_order_id'] or '-'}</td>
            <td>{order['status']}</td>
        </tr>
        """

    content = f"""
    <div class="card">
        <h2>سفارش‌های من</h2>
        <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>شماره</th><th>سرویس</th><th>تعداد</th>
                    <th>قیمت</th><th>شناسه تامین‌کننده</th><th>وضعیت</th>
                </tr>
            </thead>
            <tbody>{rows or '<tr><td colspan="6">هنوز سفارشی ندارید.</td></tr>'}</tbody>
        </table>
        </div>
    </div>
    """
    return HTMLResponse(layout("سفارش‌ها", content, user))


@app.get("/admin")
def admin_page(request: Request):
    user = get_user(request.session.get("user_id"))

    if not user or not user["is_admin"]:
        return RedirectResponse("/dashboard", status_code=303)

    with database() as con:
        users = con.execute(
            "SELECT id, username, balance FROM users ORDER BY id DESC"
        ).fetchall()

    rows = ""

    for item in users:
        rows += f"""
        <tr>
            <td>{item['id']}</td>
            <td>{item['username']}</td>
            <td>{money(item['balance'])}</td>
        </tr>
        """

    profit = get_profit()

    content = f"""
    <div class="card">
        <h2>مدیریت سود</h2>
        <p>سود فعلی: {money(profit)} تومان</p>
        <form method="post" action="/admin/profit">
            <input name="profit" type="number" min="10000" max="100000" value="{profit}" required>
            <button>ذخیره سود</button>
        </form>
    </div>

    <div class="card">
        <h2>افزایش موجودی کاربر</h2>
        <form method="post" action="/admin/credit">
            <input name="username" placeholder="نام کاربری" required>
            <input name="amount" type="number" min="1" placeholder="مبلغ به تومان" required>
            <button>افزایش موجودی</button>
        </form>
    </div>

    <div class="card">
        <h2>کاربران</h2>
        <div class="table-wrap">
        <table>
            <thead><tr><th>شناسه</th><th>نام کاربری</th><th>موجودی</th></tr></thead>
            <tbody>{rows}</tbody>
        </table>
        </div>
    </div>
    """
    return HTMLResponse(layout("مدیریت", content, user))


@app.post("/admin/profit")
def admin_profit(
    request: Request,
    profit: int = Form(...)
):
    user = get_user(request.session.get("user_id"))

    if not user or not user["is_admin"]:
        return RedirectResponse("/login", status_code=303)

    if profit < 10000 or profit > 100000:
        return error_page("سود باید بین ۱۰٬۰۰۰ تا ۱۰۰٬۰۰۰ تومان باشد.")

    set_profit(profit)
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/credit")
def admin_credit(
    request: Request,
    username: str = Form(...),
    amount: int = Form(...)
):
    user = get_user(request.session.get("user_id"))

    if not user or not user["is_admin"]:
        return RedirectResponse("/login", status_code=303)

    if amount <= 0:
        return error_page("مبلغ معتبر نیست.")

    with database() as con:
        target = con.execute(
            "SELECT id FROM users WHERE username = ?",
            (username.strip(),)
        ).fetchone()

        if not target:
            return error_page("کاربر پیدا نشد.")

        con.execute(
            "UPDATE users SET balance = balance + ? WHERE id = ?",
            (amount, target["id"])
        )

        con.execute("""
            INSERT INTO transactions (user_id, amount, description)
            VALUES (?, ?, ?)
        """, (
            target["id"],
            amount,
            "افزایش موجودی توسط مدیر"
        ))

    return RedirectResponse("/admin", status_code=303)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=303)


init_db()
