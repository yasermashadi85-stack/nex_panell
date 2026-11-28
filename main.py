import os
import sqlite3
from datetime import datetime
from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from passlib.context import CryptContext

app = FastAPI(title="NEX PANEL")

app.add_middleware(
    SessionMiddleware,
    secret_key=os.getenv("SESSION_SECRET", "change-this-secret-before-production"),
    https_only=True
)

os.makedirs("templates", exist_ok=True)
os.makedirs("static", exist_ok=True)

app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")
pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")

DB = "nexpanel.db"

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    con = db()
    con.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        balance INTEGER DEFAULT 0,
        is_admin INTEGER DEFAULT 0
    )""")
    con.commit()
    con.close()

init_db()

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    username = request.session.get("username")
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "username": username}
    )

@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    return templates.TemplateResponse(
        "auth.html", {"request": request, "mode": "register", "error": ""}
    )

@app.post("/register")
async def register(username: str = Form(...), password: str = Form(...)):
    username = username.strip()
    if len(username) < 3 or len(password) < 8:
        return RedirectResponse("/register?error=invalid", status_code=303)

    con = db()
    try:
        con.execute(
            "INSERT INTO users(username,password) VALUES(?,?)",
            (username, pwd.hash(password))
        )
        con.commit()
    except sqlite3.IntegrityError:
        con.close()
        return RedirectResponse("/register?error=exists", status_code=303)
    con.close()
    return RedirectResponse("/login", status_code=303)

@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse(
        "auth.html", {"request": request, "mode": "login", "error": ""}
    )

@app.post("/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    con = db()
    user = con.execute(
        "SELECT * FROM users WHERE username=?", (username.strip(),)
    ).fetchone()
    con.close()

    if not user or not pwd.verify(password, user["password"]):
        return RedirectResponse("/login?error=invalid", status_code=303)

    request.session.clear()
    request.session["username"] = user["username"]
    return RedirectResponse("/", status_code=303)

@app.get("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=303)

@app.get("/health")
async def health():
    return {"status": "ok", "app": "NEX PANEL"}
