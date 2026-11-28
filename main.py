
import os
import sqlite3
import hashlib
import hmac
import secrets
from contextlib import contextmanager
from html import escape

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware


APP_NAME = "NEX PANEL"
DATABASE = "nexpanel.db"
SECRET_KEY = os.getenv("SESSION_SECRET", "change-this-secret-before-production")

app = FastAPI(title=APP_NAME)

app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    same_site="lax",
    https_only=True
)


@contextmanager
def db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


def init_db():
    with db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                balance INTEGER NOT NULL DEFAULT 0,
                is_admin INTEGER NOT NULL DEFAULT 0
            )
        """)


def hash_password(password):
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        200000
    ).hex()
    return salt + "$" + hashed


def verify_password(password, stored):
    try:
        salt, old_hash = stored.split("$", 1)
        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            salt.encode(),
            200000
        ).hex()
        return hmac.compare_digest(new_hash, old_hash)
    except Exception:
        return False


def get_user(user_id):
    if not user_id:
        return None

    with db() as con:
        return con.execute(
            "SELECT id, username, balance, is_admin FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()


def page(title, content):
    return f"""
    <!DOCTYPE html>
    <html lang="fa" dir="rtl">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{escape(title)} | {APP_NAME}</title>
        <style>
            * {{
                box-sizing: border-box;
            }}
            body {{
                margin: 0;
                background: #080d18;
                color: #f4f7ff;
                font-family: Tahoma, Arial, sans-serif;
                min-height: 100vh;
            }}
            header {{
                padding: 20px;
                background: #101a2d;
                border-bottom: 1px solid #1d3152;
                display: flex;
                justify-content: space-between;
                align-items: center;
                flex-wrap: wrap;
                gap: 12px;
            }}
            .logo {{
                font-size: 23px;
                font-weight: bold;
                color: #42a5ff;
            }}
            a {{
                color: #60b7ff;
                text-decoration: none;
            }}
            .container {{
                width: min(950px, 92%);
                margin: 45px auto;
            }}
            .card {{
                background: #111d31;
                border: 1px solid #203653;
                border-radius: 17px;
                padding: 25px;
                margin-bottom: 18px;
                box-shadow: 0 10px 35px #0005;
            }}
            h1, h2 {{
                margin-top: 0;
            }}
            .muted {{
                color: #a7b6cc;
                line-height: 2;
            }}
            input {{
                display: block;
                width: 100%;
                padding: 14px;
                margin: 12px 0;
                border-radius: 10px;
                border: 1px solid #304767;
                background: #091426;
                color: white;
                font-size: 15px;
                outline: none;
            }}
            input:focus {{
                border-color: #42a5ff;
            }}
            button, .btn {{
                display: inline-block;
                border: 0;
                border-radius: 10px;
                background: #1687ed;
                color: white;
                padding: 13px 20px;
                font-size: 15px;
                cursor: pointer;
                text-align: center;
            }}
            button:hover, .btn:hover {{
                background: #086dcc;
            }}
            .secondary {{
                background: #263b58;
            }}
            .error {{
                color: #ff7777;
                margin: 12px 0;
            }}
            .balance {{
                font-size: 28px;
                font-weight: bold;
                color: #45b5ff;
            }}
            .grid {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
                gap: 15px;
            }}
            footer {{
                text-align: center;
                padding: 25px;
                color: #8193ad;
            }}
        </style>
    </head>
    <body>
        <header>
            <div class="logo">NEX PANEL</div>
            <div><a href="/">صفحه اصلی</a></div>
        </header>
        <main class="container">
            {content}
        </main>
        <footer>NEX PANEL - پنل خدمات مجازی</footer>
    </body>
    </html>
    """


@app.on_event("startup")
def startup():
    init_db()


@app.get("/health")
def health():
    return {"status": "ok", "app": APP_NAME}


@app.get("/favicon.ico")
def favicon():
    return HTMLResponse("", status_code=204)


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    user = get_user(request.session.get("user_id"))

    if user:
        return RedirectResponse("/dashboard", status_code=303)

    content = """
    <div class="card" style="text-align:center;padding:45px 25px">
        <h1>به NEX PANEL خوش آمدید</h1>
        <p class="muted">
            پنل خدمات مجازی با محیطی ساده، سریع و کاربردی
        </p>
        <a class="btn" href="/register">ساخت حساب کاربری</a>
        <a class="btn secondary" href="/login">ورود به حساب</a>
    </div>

    <div class="grid">
        <div class="card">
            <h2>محیط ساده</h2>
            <p class="muted">مدیریت حساب کاربری در یک محیط ساده و فارسی</p>
        </div>
        <div class="card">
            <h2>حساب کاربری</h2>
            <p class="muted">مشاهده اطلاعات و موجودی حساب</p>
        </div>
        <div class="card">
            <h2>پشتیبانی</h2>
            <p class="muted">امکان اضافه کردن بخش پشتیبانی در نسخه بعدی</p>
        </div>
    </div>
    """
    return page("صفحه اصلی", content)


@app.get("/register", response_class=HTMLResponse)
def register_page():
    content = """
    <div class="card">
        <h2>ساخت حساب کاربری</h2>
        <p class="muted">اطلاعات خود را وارد کنید.</p>
        <form method="post" action="/register">
            <input name="username" placeholder="نام کاربری" required minlength="3" maxlength="30">
            <input name="password" type="password" placeholder="رمز عبور" required minlength="8">
            <button type="submit">ثبت نام</button>
        </form>
        <p class="muted">قبلاً حساب ساخته‌اید؟ <a href="/login">ورود</a></p>
    </div>
    """
    return page("ثبت نام", content)


@app.post("/register")
def register(
    request: Request,
    username: str = Form(...),
    password: str = Form(...)
):
    username = username.strip()

    if not 3 <= len(username) <= 30 or not username.replace("_", "").isalnum():
        return HTMLResponse(
            page("خطا", '<div class="card"><p class="error">نام کاربری معتبر نیست.</p><a href="/register">بازگشت</a></div>'),
            status_code=400
        )

    if len(password) < 8:
        return HTMLResponse(
            page("خطا", '<div class="card"><p class="error">رمز عبور باید حداقل ۸ کاراکتر باشد.</p><a href="/register">بازگشت</a></div>'),
            status_code=400
        )

    try:
        with db() as con:
            cursor = con.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hash_password(password))
            )
            user_id = cursor.lastrowid

        request.session["user_id"] = user_id
        return RedirectResponse("/dashboard", status_code=303)

    except sqlite3.IntegrityError:
        return HTMLResponse(
            page("خطا", '<div class="card"><p class="error">این نام کاربری قبلاً ثبت شده است.</p><a href="/register">بازگشت</a></div>'),
            status_code=400
        )


@app.get("/login", response_class=HTMLResponse)
def login_page():
    content = """
    <div class="card">
        <h2>ورود به حساب</h2>
        <form method="post" action="/login">
            <input name="username" placeholder="نام کاربری" required>
            <input name="password" type="password" placeholder="رمز عبور" required>
            <button type="submit">ورود</button>
        </form>
        <p class="muted">حساب ندارید؟ <a href="/register">ثبت نام کنید</a></p>
    </div>
    """
    return page("ورود", content)


@app.post("/login")
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...)
):
    with db() as con:
        user = con.execute(
            "SELECT id, password FROM users WHERE username = ?",
            (username.strip(),)
        ).fetchone()

    if not user or not verify_password(password, user["password"]):
        content = """
        <div class="card">
            <p class="error">نام کاربری یا رمز عبور اشتباه است.</p>
            <a href="/login">تلاش دوباره</a>
        </div>
        """
        return HTMLResponse(page("خطا", content), status_code=401)

    request.session.clear()
    request.session["user_id"] = user["id"]
    return RedirectResponse("/dashboard", status_code=303)


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    user = get_user(request.session.get("user_id"))

    if not user:
        return RedirectResponse("/login", status_code=303)

    username = escape(user["username"])
    balance = f"{user['balance']:,}"

    content = f"""
    <div class="card">
        <h1>سلام، {username} 👋</h1>
        <p class="muted">به پنل کاربری NEX PANEL خوش آمدید.</p>
    </div>

    <div class="grid">
        <div class="card">
            <p class="muted">موجودی حساب شما</p>
            <div class="balance">{balance} تومان</div>
        </div>
        <div class="card">
            <p class="muted">وضعیت حساب</p>
            <h2>فعال</h2>
        </div>
    </div>

    <div class="card">
        <h2>خدمات پنل</h2>
        <p class="muted">
            بخش سفارش خدمات در نسخه بعدی فعال می‌شود.
        </p>
        <button class="secondary" disabled>ثبت سفارش - به زودی</button>
    </div>

    <div class="card">
        <a class="btn secondary" href="/logout">خروج از حساب</a>
    </div>
    """

    return page("داشبورد", content)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=303)


init_db()
