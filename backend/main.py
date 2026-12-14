import io, secrets, sqlite3, time
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from openpyxl import load_workbook
from pydantic import BaseModel, Field

from security import KEYS, decrypt, email_hash, encrypt, ph, verify

DOMAIN = "ditfirma.dk"  # ret til firmaets domæne
HERE = Path(__file__).parent

@contextmanager
def db():
    con = sqlite3.connect(HERE / "survey.db")
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    finally:
        con.close()

class Login(BaseModel):
    email: str
    password: str

class UserIn(BaseModel):
    email: str
    name: str
    role: str = "USER"
    is_active: bool = True

class PasswordChange(BaseModel):
    old: str
    new: str = Field(min_length=12)

def clean(u: UserIn):
    email, role = u.email.strip().lower(), u.role.strip().upper()
    if email.count("@") != 1 or not email.endswith("@" + DOMAIN):
        raise HTTPException(400, f"Email skal slutte på @{DOMAIN}")
    if role not in ("USER", "ADMIN") or not u.name.strip():
        raise HTTPException(400, "Ugyldigt navn eller rolle")
    return email, u.name.strip(), role

def create_user(con, u: UserIn):
    email, name, role = clean(u)
    password = secrets.token_urlsafe(12)
    try:
        con.execute(
            "INSERT INTO users (email_hash, email, name, password_hash, role) VALUES (?,?,?,?,?)",
            (email_hash(email), encrypt(email), encrypt(name), ph.hash(password), role))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Brugeren findes allerede")
    return {"email": email, "password": password}

with db() as con:
    con.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY, email_hash TEXT UNIQUE NOT NULL, email TEXT NOT NULL,
        name TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1, token_version INTEGER NOT NULL DEFAULT 0)""")
    if not con.execute("SELECT 1 FROM users").fetchone():
        admin = create_user(con, UserIn(email=f"admin@{DOMAIN}", name="Admin", role="ADMIN"))
        print("FØRSTE ADMIN:", admin)

app = FastAPI()
attempts = defaultdict(list)
DUMMY = ph.hash("findes-ikke")

def current_user(cred: HTTPAuthorizationCredentials = Depends(HTTPBearer())):
    try:
        claims = jwt.decode(cred.credentials, KEYS["jwt"], algorithms=["HS256"])
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Log ind igen")
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE id=?", (claims["sub"],)).fetchone()
    if not user or not user["is_active"] or user["token_version"] != claims["v"]:
        raise HTTPException(401, "Log ind igen")
    return user

def admin_user(user=Depends(current_user)):
    if user["role"] != "ADMIN":
        raise HTTPException(403, "Kun for admin")
    return user

@app.get("/")
def page():
    return FileResponse(HERE / "admin.html")

@app.post("/api/login")
def login(body: Login, request: Request):
    key = (request.client.host, email_hash(body.email))
    attempts[key] = [t for t in attempts[key] if time.time() - t < 60]
    if len(attempts[key]) >= 5:
        raise HTTPException(429, "Vent et minut")
    attempts[key].append(time.time())
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE email_hash=?", (key[1],)).fetchone()
    ok = verify(body.password, user["password_hash"] if user else DUMMY)
    if not user or not ok or not user["is_active"]:
        raise HTTPException(401, "Forkert email eller kodeord")
    token = jwt.encode({"sub": str(user["id"]), "v": user["token_version"],
                        "exp": datetime.now(timezone.utc) + timedelta(minutes=30)},
                       KEYS["jwt"], algorithm="HS256")
    return {"token": token, "role": user["role"]}

@app.post("/api/me/password")
def change_password(body: PasswordChange, user=Depends(current_user)):
    if not verify(body.old, user["password_hash"]):
        raise HTTPException(400, "Forkert nuværende kodeord")
    with db() as con:
        con.execute("UPDATE users SET password_hash=?, token_version=token_version+1 WHERE id=?",
                    (ph.hash(body.new), user["id"]))
    return {"ok": True}

@app.get("/api/admin/users")
def list_users(_=Depends(admin_user)):
    with db() as con:
        rows = con.execute("SELECT * FROM users ORDER BY id").fetchall()
    return [{"id": r["id"], "email": decrypt(r["email"]), "name": decrypt(r["name"]),
             "role": r["role"], "is_active": bool(r["is_active"])} for r in rows]

@app.post("/api/admin/users")
def add_user(body: UserIn, _=Depends(admin_user)):
    with db() as con:
        return create_user(con, body)

@app.put("/api/admin/users/{user_id}")
def edit_user(user_id: int, body: UserIn, admin=Depends(admin_user)):
    email, name, role = clean(body)
    if user_id == admin["id"] and (role != "ADMIN" or not body.is_active):
        raise HTTPException(400, "Du kan ikke fjerne din egen adgang")
    try:
        with db() as con:
            con.execute("UPDATE users SET email_hash=?, email=?, name=?, role=?, is_active=? WHERE id=?",
                        (email_hash(email), encrypt(email), encrypt(name), role, body.is_active, user_id))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Emailen er i brug")
    return {"ok": True}

@app.post("/api/admin/users/{user_id}/reset-password")
def reset_password(user_id: int, _=Depends(admin_user)):
    password = secrets.token_urlsafe(12)
    with db() as con:
        con.execute("UPDATE users SET password_hash=?, token_version=token_version+1 WHERE id=?",
                    (ph.hash(password), user_id))
    return {"password": password}

@app.post("/api/admin/upload")
def upload(file: UploadFile, _=Depends(admin_user)):
    data = file.file.read(2_000_001)
    if len(data) > 2_000_000:
        raise HTTPException(413, "Filen er for stor")
    try:
        sheet = load_workbook(io.BytesIO(data), read_only=True, data_only=True).active
    except Exception:
        raise HTTPException(400, "Ikke en gyldig .xlsx-fil")
    created, errors = [], []
    with db() as con:
        for number, row in enumerate(sheet.iter_rows(min_row=2, values_only=True), start=2):
            email, name, role = (list(row) + [None] * 3)[:3]
            if not email:
                continue
            try:
                created.append(create_user(con, UserIn(
                    email=str(email), name=str(name or ""), role=str(role or "USER"))))
            except HTTPException as e:
                errors.append(f"Række {number}: {e.detail}")
    return {"created": created, "errors": errors}