
import os
import sqlite3
import hashlib
import secrets

from fastapi import FastAPI, Request, Form
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware


app = FastAPI()

app.add_middleware(
    SessionMiddleware,
    secret_key=os.getenv("SESSION_SECRET", secrets.token_hex(32)),
    https_only=True,
    same_site="lax"
)

templates = Jinja2Templates(directory="templates")

DATABASE = "nexpanel.db"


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
            balance INTEGER DEFAULT 0,
            is_admin INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()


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
        salt, hashed = stored.split("$")
        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            salt.encode(),
            200000
        ).hex()
        return secrets.compare_digest(new_hash, hashed)
    except Exception:
        return False


init_db()


@app.get("/")
async def home(request: Request):
    username = request.session.get("username")

    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "username": username
        }
    )


@app.get("/register")
async def register_page(request: Request):
    return templates.TemplateResponse(
        "auth.html",
        {"request": request, "mode": "register"}
    )


@app.post("/register")
async def register(
    request: Request,
    username: str = Form(...),
    password: str = Form(...)
):
    username = username.strip()

    if len(username) < 3 or len(password) < 6:
        return templates.TemplateResponse(
            "auth.html",
            {
                "request": request,
                "mode": "register",
                "error": "نام کاربری حداقل ۳ و رمز عبور حداقل ۶ کاراکتر باشد."
            },
            status_code=400
        )

    conn = get_db()

    try:
        conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (username, hash_password(password))
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return templates.TemplateResponse(
            "auth.html",
            {
                "request": request,
                "mode": "register",
                "error": "این نام کاربری قبلاً ثبت شده است."
            },
            status_code=400
        )

    conn.close()
    request.session["username"] = username

    return RedirectResponse("/dashboard", status_code=303)


@app.get("/login")
async def login_page(request: Request):
    return templates.TemplateResponse(
        "auth.html",
        {"request": request, "mode": "login"}
    )


@app.post("/login")
async def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...)
):
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ?",
        (username.strip(),)
    ).fetchone()
    conn.close()

    if not user or not verify_password(password, user["password"]):
        return templates.TemplateResponse(
            "auth.html",
            {
                "request": request,
                "mode": "login",
                "error": "نام کاربری یا رمز عبور اشتباه است."
            },
            status_code=400
        )

    request.session["username"] = user["username"]

    return RedirectResponse("/dashboard", status_code=303)


@app.get("/dashboard")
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

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "username": user["username"],
            "balance": user["balance"]
        }
    )


@app.get("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=303)


@app.get("/health")
async def health():
    return {"status": "ok", "project": "NEX PANEL"}
