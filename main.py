
import os
import sqlite3
import hashlib
import secrets
import html

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

app = FastAPI(title="NEX PANEL")

SECRET_KEY = os.getenv("SESSION_SECRET")
if not SECRET_KEY:
    SECRET_KEY = secrets.token_hex(32)

app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    same_site="lax",
    https_only=True
)

DATABASE = os.getenv("DATABASE_PATH", "nexpanel.db")


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            balance INTEGER NOT NULL DEFAULT 0,
            is_admin INTEGER NOT NULL DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()


def hash_password(password):
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        200000
    ).hex()
    return salt + "$" + hashed


def verify_password(password, stored):
    try:
        salt, old_hash = stored.split("$", 1)
        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            200000
        ).hex()
        return secrets.compare_digest(new_hash, old_hash)
    except (ValueError, TypeError):
        return False


init_db()


STYLE = """
* { box-sizing: border-box; }
body {
    margin: 0;
    background: #080d18;
    color: #fff;
    font-family: Tahoma, Arial, sans-serif;
    min-height: 100vh;
}
header {
    background: #101a2d;
    border-bottom: 1px solid #17405b;
    padding: 20px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 15px;
}
.logo { color: #00d9ff; font-size: 24px; font-weight: bold; }
.container {
    max-width: 1000px;
    margin: 45px auto;
    padding: 20px;
}
.panel {
    max-width: 440px;
    margin: 55px auto;
    padding: 30px;
    background: #111c30;
    border: 1px solid #203b55;
    border-radius: 16px;
}
h1 { margin-top: 0; }
h1, .number { color: #00d9ff; }
p { color: #aab8ca; line-height: 2; }
label { display: block; margin: 18px 0 8px; }
input {
    width: 100%;
    padding: 14px;
    border-radius: 9px;
    border: 1px solid #30445e;
    background: #080f1d;
    color: white;
    font-size: 16px;
}
button, .btn {
    display: inline-block;
    border: 0;
    border-radius: 9px;
    padding: 14px 20px;
    margin-top: 20px;
    background: #00c8f0;
    color: #00121b;
    font-weight: bold;
    font-size: 15px;
    text-decoration: none;
    cursor: pointer;
}
button { width: 100%; }
.btn-secondary { background: #19344d; color: white; }
.cards, .actions {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 16px;
    margin-top: 24px;
}
.card, .action {
    background: #111c30;
    border: 1px solid #203b55;
    border-radius: 13px;
    padding: 22px;
}
.card h3 { color: #aab8ca; font-size: 15px; }
.number { font-size: 24px; font-weight: bold; }
.action { text-align: center; color: white; text-decoration: none; }
a { color: #00d9ff; }
.error {
    background: #572333;
    color: #ffd5dc;
    padding: 12px;
    border-radius: 8px;
    line-height: 1.8;
}
footer { text-align: center; color: #718098; padding: 30px; }
.center { text-align: center; }
"""


def page(content):
    return HTMLResponse(
        "<!DOCTYPE html><html lang='fa' dir='rtl'>"
        "<head><meta charset='UTF-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>NEX PANEL</title>"
        "<style>" + STYLE + "</style></head>"
        "<body>" + content +
        "<footer>NEX PANEL © تمامی حقوق محفوظ است</footer>"
        "</body></html>"
    )


def auth_page(mode, error=""):
    is_register = mode == "register"
    title = "ساخت حساب کاربری" if is_register else "ورود به حساب"
    action = "/register" if is_register else "/login"
    button = "ثبت‌نام" if is_register else "ورود"
    error_html = (
        "<div class='error'>" + html.escape(error) + "</div>"
        if error else ""
    )

    content = """
    <header><div class="logo">NEX PANEL</div><a href="/">صفحه اصلی</a></header>
    <main class="panel">
        <h1 class="center">""" + title + """</h1>
        <p class="center">به پنل نکس خوش آمدی</p>
        """ + error_html + """
        <form action="""" + action + """" method="post">
            <label for="username">نام کاربری</label>
            <input id="username" name="username" type="text"
                   minlength="3" maxlength="40" required
                   autocomplete="username">
            <label for="password">رمز عبور</label>
            <input id="password" name="password" type="password"
                   minlength="6" required autocomplete="current-password">
            <button type="submit">""" + button + """</button>
        </form>
        <p class="center">
    """

    if is_register:
        content += 'قبلاً حساب داری؟ <a href="/login">وارد شو</a>'
    else:
        content += 'حساب نداری؟ <a href="/register">ثبت‌نام کن</a>'

    content += "</p></main>"
    return page(content)


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    username = request.session.get("username")

    if username:
        safe_name = html.escape(username)
        greeting = "<p>خوش آمدی " + safe_name + " عزیز</p>"
        button = '<a class="btn" href="/dashboard">ورود به داشبورد</a>'
    else:
        greeting = "<p>پنل خدمات مجازی با طراحی ساده و سریع</p>"
        button = (
            '<a class="btn" href="/register">شروع کنید</a> '
            '<a class="btn btn-secondary" href="/login">ورود</a>'
        )

    content = """
    <header><div class="logo">NEX PANEL</div></header>
    <main class="container center">
        <h1>به NEX PANEL خوش آمدی</h1>
        """ + greeting + button + """
    </main>
    """
    return page(content)


@app.get("/register", response_class=HTMLResponse)
async def register_page():
    return auth_page("register")


@app.post("/register")
async def register(
    request: Request,
    username: str = Form(...),
    password: str = Form(...)
):
    username = username.strip()

    if len(username) < 3 or len(username) > 40:
        return auth_page("register", "نام کاربری باید بین ۳ تا ۴۰ کاراکتر باشد.")

    if len(password) < 6:
        return auth_page("register", "رمز عبور باید حداقل ۶ کاراکتر باشد.")

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (username, hash_password(password))
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return auth_page("register", "این نام کاربری قبلاً ثبت شده است.")

    conn.close()
    request.session.clear()
    request.session["username"] = username
    return RedirectResponse("/dashboard", status_code=303)


@app.get("/login", response_class=HTMLResponse)
async def login_page():
    return auth_page("login")


@app.post("/login")
async def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...)
):
    conn = get_db()
    user = conn.execute(
        "SELECT username, password FROM users WHERE username = ?",
        (username.strip(),)
    ).fetchone()
    conn.close()

    if not user or not verify_password(password, user["password"]):
        return auth_page("login", "نام کاربری یا رمز عبور اشتباه است.")

    request.session.clear()
    request.session["username"] = user["username"]
    return RedirectResponse("/dashboard", status_code=303)


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    username = request.session.get("username")

    if not username:
        return RedirectResponse("/login", status_code=303)

    conn = get_db()
    user = conn.execute(
        "SELECT username, balance FROM users WHERE username = ?",
        (username,)
    ).fetchone()
    conn.close()

    if not user:
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    safe_name = html.escape(user["username"])
    balance = format(user["balance"], ",")

    content = """
    <header>
        <div class="logo">NEX PANEL</div>
        <a href="/logout">خروج از حساب</a>
    </header>
    <main class="container">
        <h1>داشبورد کاربری</h1>
        <p>خوش آمدی """ + safe_name + """ عزیز</p>
        <div class="cards">
            <div class="card">
                <h3>موجودی کیف پول</h3>
                <div class="number">""" + balance + """ تومان</div>
            </div>
            <div class="card">
                <h3>وضعیت حساب</h3>
                <div class="number">فعال</div>
            </div>
        </div>
        <div class="actions">
            <a class="action" href="/">صفحه اصلی</a>
            <a class="action" href="/health">وضعیت سرویس</a>
            <a class="action" href="/logout">خروج از حساب</a>
        </div>
    </main>
    """
    return page(content)


@app.get("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=303)


@app.get("/health")
async def health():
    return {"status": "ok", "project": "NEX PANEL"}
