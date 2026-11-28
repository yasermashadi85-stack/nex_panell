
import os
import sqlite3
import hashlib
import secrets
import html
from contextlib import closing

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.middleware.sessions import SessionMiddleware

app = FastAPI(title="NEX PANEL")

DATABASE = os.getenv("DATABASE_PATH", "nexpanel.db")
SECRET_KEY = os.getenv("SESSION_SECRET") or secrets.token_hex(32)

app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    same_site="lax",
    https_only=True,
)


def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with closing(get_db()) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                balance INTEGER NOT NULL DEFAULT 0,
                is_admin INTEGER NOT NULL DEFAULT 0
            )
        """)
        connection.commit()


def hash_password(password):
    salt = secrets.token_hex(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        200000
    ).hex()
    return f"{salt}${password_hash}"


def verify_password(password, stored_hash):
    try:
        salt, expected_hash = stored_hash.split("$", 1)
        actual_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            200000
        ).hex()
        return secrets.compare_digest(actual_hash, expected_hash)
    except (ValueError, TypeError, AttributeError):
        return False


STYLE = """
* { box-sizing: border-box; }
body {
    margin: 0;
    min-height: 100vh;
    background: #080d18;
    color: #f5f8ff;
    font-family: Tahoma, Arial, sans-serif;
}
header {
    min-height: 72px;
    padding: 18px 6%;
    background: #101a2d;
    border-bottom: 1px solid #17405b;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
}
.logo { color: #00d9ff; font-size: 24px; font-weight: bold; }
a { color: #00d9ff; text-decoration: none; }
.container {
    width: min(100% - 32px, 1000px);
    margin: 52px auto;
}
.panel {
    width: min(100% - 32px, 440px);
    margin: 55px auto;
    padding: 30px;
    background: #111c30;
    border: 1px solid #203b55;
    border-radius: 16px;
}
h1 { margin-top: 0; color: #00d9ff; }
p { color: #aab8ca; line-height: 2; }
.center { text-align: center; }
label { display: block; margin: 18px 0 8px; }
input {
    width: 100%;
    padding: 14px;
    border: 1px solid #30445e;
    border-radius: 9px;
    background: #080f1d;
    color: #fff;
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
.btn-secondary { background: #19344d; color: #fff; }
.cards, .actions {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 16px;
    margin-top: 24px;
}
.card, .action {
    padding: 22px;
    background: #111c30;
    border: 1px solid #203b55;
    border-radius: 13px;
}
.card h3 { color: #aab8ca; font-size: 15px; }
.number { color: #00d9ff; font-size: 24px; font-weight: bold; }
.action { text-align: center; color: #fff; }
.error {
    margin: 16px 0;
    padding: 12px;
    border-radius: 8px;
    background: #572333;
    color: #ffd5dc;
    line-height: 1.8;
}
footer { padding: 30px; text-align: center; color: #718098; }
"""


def render_page(content):
    document = (
        "<!DOCTYPE html><html lang='fa' dir='rtl'><head>"
        "<meta charset='UTF-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<meta name='theme-color' content='#080d18'>"
        "<title>NEX PANEL</title><style>"
        + STYLE
        + "</style></head><body>"
        + content
        + "<footer>NEX PANEL © تمامی حقوق محفوظ است</footer>"
        "</body></html>"
    )
    return HTMLResponse(document)


def auth_page(mode, error_message=""):
    is_register = mode == "register"
    title = "ساخت حساب کاربری" if is_register else "ورود به حساب"
    action = "/register" if is_register else "/login"
    submit_label = "ثبت‌نام" if is_register else "ورود"

    error_block = (
        "<div class='error'>" + html.escape(error_message) + "</div>"
        if error_message else ""
    )

    switch_link = (
        'قبلاً حساب داری؟ <a href="/login">وارد شو</a>'
        if is_register
        else 'حساب نداری؟ <a href="/register">ثبت‌نام کن</a>'
    )

    content = (
        '<header><div class="logo">NEX PANEL</div>'
        '<a href="/">صفحه اصلی</a></header>'
        '<main class="panel">'
        '<h1 class="center">' + title + '</h1>'
        '<p class="center">به پنل نکس خوش آمدی</p>'
        + error_block
        + '<form action="' + action + '" method="post">'
        '<label for="username">نام کاربری</label>'
        '<input id="username" name="username" type="text" '
        'minlength="3" maxlength="40" required autocomplete="username">'
        '<label for="password">رمز عبور</label>'
        '<input id="password" name="password" type="password" '
        'minlength="6" required autocomplete="current-password">'
        '<button type="submit">' + submit_label + '</button>'
        '</form>'
        '<p class="center">' + switch_link + '</p>'
        '</main>'
    )
    return render_page(content)


init_db()


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    username = request.session.get("username")

    if username:
        safe_username = html.escape(username)
        intro = "<p>خوش آمدی " + safe_username + " عزیز</p>"
        actions = '<a class="btn" href="/dashboard">رفتن به داشبورد</a>'
    else:
        intro = "<p>خدمات مجازی سریع، آسان و ساده</p>"
        actions = (
            '<a class="btn" href="/register">شروع کنید</a> '
            '<a class="btn btn-secondary" href="/login">ورود</a>'
        )

    content = (
        '<header><div class="logo">NEX PANEL</div></header>'
        '<main class="container center">'
        '<h1>به NEX PANEL خوش آمدی</h1>'
        + intro + actions +
        '</main>'
    )
    return render_page(content)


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
        return auth_page(
            "register",
            "نام کاربری باید بین ۳ تا ۴۰ کاراکتر باشد."
        )

    if len(password) < 6:
        return auth_page(
            "register",
            "رمز عبور باید حداقل ۶ کاراکتر باشد."
        )

    try:
        with closing(get_db()) as connection:
            connection.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hash_password(password))
            )
            connection.commit()
    except sqlite3.IntegrityError:
        return auth_page(
            "register",
            "این نام کاربری قبلاً ثبت شده است."
        )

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
    with closing(get_db()) as connection:
        user = connection.execute(
            "SELECT username, password FROM users WHERE username = ?",
            (username.strip(),)
        ).fetchone()

    if not user or not verify_password(password, user["password"]):
        return auth_page(
            "login",
            "نام کاربری یا رمز عبور اشتباه است."
        )

    request.session.clear()
    request.session["username"] = user["username"]

    return RedirectResponse("/dashboard", status_code=303)


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    username = request.session.get("username")

    if not username:
        return RedirectResponse("/login", status_code=303)

    with closing(get_db()) as connection:
        user = connection.execute(
            "SELECT username, balance FROM users WHERE username = ?",
            (username,)
        ).fetchone()

    if not user:
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    safe_username = html.escape(user["username"])
    balance = f"{user['balance']:,}"

    content = (
        '<header><div class="logo">NEX PANEL</div>'
        '<a href="/logout">خروج از حساب</a></header>'
        '<main class="container">'
        '<h1>داشبورد کاربری</h1>'
        '<p>خوش آمدی ' + safe_username + ' عزیز</p>'
        '<div class="cards">'
        '<section class="card"><h3>موجودی کیف پول</h3>'
        '<div class="number">' + balance + ' تومان</div></section>'
        '<section class="card"><h3>وضعیت حساب</h3>'
        '<div class="number">فعال</div></section>'
        '</div>'
        '<div class="actions">'
        '<a class="action" href="/">صفحه اصلی</a>'
        '<a class="action" href="/health">وضعیت سرویس</a>'
        '<a class="action" href="/logout">خروج از حساب</a>'
        '</div></main>'
    )

    return render_page(content)


@app.get("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=303)


@app.get("/health")
async def health():
    return {"status": "ok", "project": "NEX PANEL"}


@app.get("/favicon.ico")
async def favicon():
    return Response(status_code=204)
