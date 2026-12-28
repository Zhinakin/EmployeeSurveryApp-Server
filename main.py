import csv, io, os, re, secrets, smtplib, sqlite3, threading, time
from collections import Counter
from collections import defaultdict
from contextlib import asynccontextmanager, contextmanager
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import jwt
from fastapi import BackgroundTasks, Depends, FastAPI, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from openpyxl import Workbook, load_workbook
from pydantic import BaseModel, Field

from security import KEYS, decrypt, email_hash, encrypt, ph, verify

DOMAIN = "ditfirma.dk"
PHM_COMPANY_NAME = "PHM"
RECALL_MAX_COMPLETED_PERCENT = 30

# Mail og notifikationer. Standard er Mailpit på din egen PC (SMTP 1025, web 8025).
SMTP_HOST = os.environ.get("SMTP_HOST", "127.0.0.1")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "1025"))
SMTP_USER = os.environ.get("SMTP_USER")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD")
MAIL_FROM = os.environ.get("MAIL_FROM", f"noreply@{DOMAIN}")
REMINDER_DAYS = 7
SCHEDULER_INTERVAL_SECONDS = 60
HERE = Path(__file__).parent
TZ = ZoneInfo("Europe/Copenhagen")


@contextmanager
def db():
    con = sqlite3.connect(HERE / "survey.db")
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    finally:
        con.close()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_dt(value: str | None):
    if not value:
        return None
    try:
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        return datetime.fromisoformat(value)
    except Exception:
        return None


class Login(BaseModel):
    email: str
    password: str
    client: str = "app"  # "web" = administrationssiden, "app" = mobilappen


class UserIn(BaseModel):
    email: str
    first_name: str
    last_name: str = ""
    role: str = "USER"
    is_active: bool = True
    company_id: int | None = None
    job_title_id: int | None = None
    phone: str | None = None
    password: str | None = None


class PasswordChange(BaseModel):
    old: str
    new: str = Field(min_length=8)

class ProfileIn(BaseModel):
    phone: str | None = None

class FeedbackIn(BaseModel):
    to_user_ids: list[int] = Field(min_length=1, max_length=500)
    survey_id: int | None = None
    message: str = Field(min_length=1, max_length=2000)

class ResetPasswordIn(BaseModel):
    password: str | None = Field(default=None, min_length=8)

class CompanyIn(BaseModel):
    name: str
    is_active: bool = True

class JobTitleIn(BaseModel):
    name: str

class SurveyIn(BaseModel):
    name: str
    start_date: str | None = None
    end_date: str | None = None
    is_active: bool = True
    company_id: int | None = None
    start_local: str | None = None  # 'ÅÅÅÅ-MM-DD tt:mm' i dansk tid (bruges af appen)
    end_local: str | None = None

class QuestionIn(BaseModel):
    question_type_id: int
    question_text: str
    display_order: int = 1
    is_required: bool = True
    options: list[str] = []

class MembersIn(BaseModel):
    user_ids: list[int]

class AssignmentIn(BaseModel):
    survey_id: int
    user_ids: list[int] | None = None
    company_id: int | None = None
    job_title_id: int | None = None
    group_id: int | None = None

class AnswerIn(BaseModel):
    question_id: int
    answer_value: str | None = None

class SubmitAnswersIn(BaseModel):
    assignment_id: int
    answers: list[AnswerIn]

class GroupIn(BaseModel):
    name: str
    company_id: int | None = None
    user_ids: list[int] = []


ALLOWED_ROLES = {"USER", "SUPER", "ADMIN"}


def clean_role(role: str | None) -> str:
    r = (role or "USER").strip().upper()
    if r not in ALLOWED_ROLES:
        raise HTTPException(400, f"Ugyldig rolle: {role}")
    return r


def clean_email(email: str) -> str:
    email = email.strip().lower()
    if email.count("@") != 1 or not email.endswith("@" + DOMAIN):
        raise HTTPException(400, f"Email skal slutte på @{DOMAIN}")
    return email


def clean_phone(value: str | None) -> str | None:
    phone = (value or "").strip()
    if not phone:
        return None
    if not re.fullmatch(r"[0-9+()\- ]{3,30}", phone):
        raise HTTPException(400, "Ugyldigt telefonnummer")
    return phone


def make_token(user) -> str:
    return jwt.encode(
        {"sub": str(user["id"]), "v": user["token_version"],
         "exp": datetime.now(timezone.utc) + timedelta(hours=8)},
        KEYS["jwt"], algorithm="HS256",
    )


def create_user(con, u: UserIn, password: str | None = None, must_change: bool = True):
    email = clean_email(u.email)
    role = clean_role(u.role)
    first_name = (u.first_name or "").strip()
    last_name = (u.last_name or "").strip()
    if not first_name:
        raise HTTPException(400, "Fornavn er påkrævet")
    pwd = password or u.password or secrets.token_urlsafe(12)
    phone = clean_phone(u.phone)
    try:
        cur = con.execute(
            """INSERT INTO users
               (email_hash, email, first_name, last_name, password_hash, role,
                is_active, company_id, job_title_id, phone, created_at, must_change_password)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                email_hash(email), encrypt(email), encrypt(first_name), encrypt(last_name),
                ph.hash(pwd), role, int(u.is_active), u.company_id, u.job_title_id,
                encrypt(phone) if phone else None, now_iso(), int(must_change),
            ),
        )
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Brugeren findes allerede")
    return {
        "id": cur.lastrowid, "email": email, "first_name": first_name,
        "last_name": last_name, "password": pwd, "role": role,
    }
    

def user_to_dict(r, company_name=None, job_title=None):
    return {
        "id": r["id"],
        "email": decrypt(r["email"]),
        "first_name": decrypt(r["first_name"]),
        "last_name": decrypt(r["last_name"]),
        "role": r["role"],
        "is_active": bool(r["is_active"]),
        "company_id": r["company_id"],
        "job_title_id": r["job_title_id"],
        "company_name": company_name,
        "job_title": job_title,
        "phone": read_answer(r["phone"]) or None,
    }


def get_user_company_name(con, user_row):
    if not user_row["company_id"]:
        return None
    row = con.execute("SELECT name FROM company WHERE id=?", (user_row["company_id"],)).fetchone()
    return row["name"] if row else None


def is_phm_user(con, user_row) -> bool:
    name = get_user_company_name(con, user_row)
    return (name or "").strip().upper() == PHM_COMPANY_NAME.upper()


def can_manage_user(actor, target_company_id, con) -> bool:
    if actor["role"] == "ADMIN":
        return True
    if actor["role"] != "SUPER":
        return False
    if is_phm_user(con, actor):
        return True
    return actor["company_id"] is not None and actor["company_id"] == target_company_id


with db() as con:
    con.execute("""CREATE TABLE IF NOT EXISTS company (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE,
        is_active INTEGER NOT NULL DEFAULT 1)""")
    con.execute("""CREATE TABLE IF NOT EXISTS job_title (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE)""")
    con.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY, email_hash TEXT UNIQUE NOT NULL, email TEXT NOT NULL,
        first_name TEXT NOT NULL, last_name TEXT NOT NULL, password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'USER', is_active INTEGER NOT NULL DEFAULT 1,
        token_version INTEGER NOT NULL DEFAULT 0, company_id INTEGER, job_title_id INTEGER,
        phone TEXT, created_at TEXT,
        FOREIGN KEY (company_id) REFERENCES company(id),
        FOREIGN KEY (job_title_id) REFERENCES job_title(id))""")
    if "must_change_password" not in [c["name"] for c in con.execute("PRAGMA table_info(users)")]:
        con.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0")
    con.execute("""CREATE TABLE IF NOT EXISTS user_group (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL, company_id INTEGER,
        created_by INTEGER, created_at TEXT,
        FOREIGN KEY (company_id) REFERENCES company(id),
        FOREIGN KEY (created_by) REFERENCES users(id))""")
    con.execute("""CREATE TABLE IF NOT EXISTS user_group_member (
        group_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
        PRIMARY KEY (group_id, user_id),
        FOREIGN KEY (group_id) REFERENCES user_group(id),
        FOREIGN KEY (user_id) REFERENCES users(id))""")
    con.execute("""CREATE TABLE IF NOT EXISTS survey (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL, start_date TEXT NOT NULL,
        end_date TEXT, is_active INTEGER NOT NULL DEFAULT 1,
        created_by INTEGER, company_id INTEGER,
        FOREIGN KEY (created_by) REFERENCES users(id),
        FOREIGN KEY (company_id) REFERENCES company(id))""")
    con.execute("""CREATE TABLE IF NOT EXISTS question_type (
        id INTEGER PRIMARY KEY, type_name TEXT NOT NULL UNIQUE)""")
    con.execute("""CREATE TABLE IF NOT EXISTS question (
        id INTEGER PRIMARY KEY, survey_id INTEGER NOT NULL, question_type_id INTEGER NOT NULL,
        question_text TEXT NOT NULL, display_order INTEGER NOT NULL,
        is_required INTEGER NOT NULL DEFAULT 1,
        FOREIGN KEY (survey_id) REFERENCES survey(id),
        FOREIGN KEY (question_type_id) REFERENCES question_type(id))""")
    con.execute("""CREATE TABLE IF NOT EXISTS question_option (
        id INTEGER PRIMARY KEY, question_id INTEGER NOT NULL,
        option_text TEXT NOT NULL, display_order INTEGER NOT NULL,
        FOREIGN KEY (question_id) REFERENCES question(id))""")
    con.execute("""CREATE TABLE IF NOT EXISTS survey_assignment (
        id INTEGER PRIMARY KEY, survey_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
        assigned_date TEXT NOT NULL, completed_date TEXT,
        status TEXT NOT NULL DEFAULT 'PENDING',
        FOREIGN KEY (survey_id) REFERENCES survey(id),
        FOREIGN KEY (user_id) REFERENCES users(id))""")
    con.execute("""CREATE TABLE IF NOT EXISTS answer (
        id INTEGER PRIMARY KEY, assignment_id INTEGER NOT NULL, question_id INTEGER NOT NULL,
        answer_value TEXT, answer_date TEXT NOT NULL,
        FOREIGN KEY (assignment_id) REFERENCES survey_assignment(id),
        FOREIGN KEY (question_id) REFERENCES question(id))""")
    con.execute("""CREATE TABLE IF NOT EXISTS notification (
        id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, title TEXT NOT NULL,
        message TEXT NOT NULL, type TEXT NOT NULL, is_read INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL, sent_at TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id))""")
    con.execute("""CREATE TABLE IF NOT EXISTS feedback_message (
        id INTEGER PRIMARY KEY, from_user_id INTEGER NOT NULL, to_user_id INTEGER NOT NULL,
        survey_id INTEGER, message TEXT NOT NULL, created_at TEXT NOT NULL,
        is_read INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (from_user_id) REFERENCES users(id),
        FOREIGN KEY (to_user_id) REFERENCES users(id),
        FOREIGN KEY (survey_id) REFERENCES survey(id))""")
    con.execute("""CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT NOT NULL,
        details TEXT, created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id))""")

    notification_columns = [c["name"] for c in con.execute("PRAGMA table_info(notification)")]
    if "survey_id" not in notification_columns:
        con.execute("ALTER TABLE notification ADD COLUMN survey_id INTEGER")
    if "email_status" not in notification_columns:
        con.execute("ALTER TABLE notification ADD COLUMN email_status TEXT")
    con.execute("""CREATE UNIQUE INDEX IF NOT EXISTS ux_notification_once
                   ON notification(user_id, survey_id, type) WHERE survey_id IS NOT NULL""")
    for t in ("RATING", "YES_NO", "TEXT", "MULTIPLE_CHOICE"):
        con.execute("INSERT OR IGNORE INTO question_type (type_name) VALUES (?)", (t,))
    con.execute("INSERT OR IGNORE INTO company (name) VALUES (?)", (PHM_COMPANY_NAME,))
    con.execute("INSERT OR IGNORE INTO company (name) VALUES (?)", ("Acme A/S",))

    if not con.execute("SELECT 1 FROM users").fetchone():
        phm = con.execute("SELECT id FROM company WHERE name=?", (PHM_COMPANY_NAME,)).fetchone()
        admin = create_user(con, UserIn(
            email=f"admin@{DOMAIN}", first_name="Admin", last_name="Bruger",
            role="ADMIN", company_id=phm["id"] if phm else None,
        ), must_change=False)
        print("FØRSTE ADMIN:", admin)


@asynccontextmanager
async def lifespan(_app):
    stop = threading.Event()
    threading.Thread(target=scheduler_loop, args=(stop,), daemon=True).start()
    yield
    stop.set()


app = FastAPI(lifespan=lifespan)
attempts = defaultdict(list)
DUMMY = ph.hash("findes-ikke")


def authenticated_user(cred: HTTPAuthorizationCredentials = Depends(HTTPBearer())):
    try:
        claims = jwt.decode(cred.credentials, KEYS["jwt"], algorithms=["HS256"])
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Log ind igen")
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE id=?", (claims["sub"],)).fetchone()
    if not user or not user["is_active"] or user["token_version"] != claims["v"]:
        raise HTTPException(401, "Log ind igen")
    return user


def current_user(user=Depends(authenticated_user)):
    if user["must_change_password"]:
        raise HTTPException(403, "Du skal skifte kodeord først")
    return user


def admin_user(user=Depends(current_user)):
    if user["role"] != "ADMIN":
        raise HTTPException(403, "Kun for admin")
    return user


def admin_or_super(user=Depends(current_user)):
    if user["role"] not in ("ADMIN", "SUPER"):
        raise HTTPException(403, "Kun for admin eller superbruger")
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
    if body.client == "web" and user["role"] not in ("ADMIN", "SUPER"):
        raise HTTPException(403, "Denne side er kun for administratorer. Brug appen.")
    return {
        "token": make_token(user), "role": user["role"],
        "must_change_password": bool(user["must_change_password"]),
        "first_name": decrypt(user["first_name"]),
        "last_name": decrypt(user["last_name"]),
        "user_id": user["id"],
    }


@app.post("/api/me/password")
def change_password(body: PasswordChange, user=Depends(authenticated_user)):
    if not verify(body.old, user["password_hash"]):
        raise HTTPException(400, "Forkert nuværende kodeord")
    if body.old == body.new:
        raise HTTPException(400, "Det nye kodeord skal være forskelligt fra det gamle")
    with db() as con:
        con.execute(
            """UPDATE users SET password_hash=?, token_version=token_version+1,
               must_change_password=0 WHERE id=?""",
            (ph.hash(body.new), user["id"]),
        )
        updated = con.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
    return {"ok": True, "token": make_token(updated)}


def profile_dict(con, user):
    job = None
    if user["job_title_id"]:
        job = con.execute("SELECT name FROM job_title WHERE id=?", (user["job_title_id"],)).fetchone()
    return {
        "id": user["id"],
        "email": decrypt(user["email"]),
        "first_name": decrypt(user["first_name"]),
        "last_name": decrypt(user["last_name"]),
        "phone": read_answer(user["phone"]) or None,
        "role": user["role"],
        "company_name": get_user_company_name(con, user),
        "job_title": job["name"] if job else None,
        "must_change_password": bool(user["must_change_password"]),
    }


@app.get("/api/me")
def get_me(user=Depends(authenticated_user)):
    with db() as con:
        return profile_dict(con, user)


@app.put("/api/me")
def update_me(body: ProfileIn, user=Depends(current_user)):
    phone = clean_phone(body.phone)
    with db() as con:
        con.execute("UPDATE users SET phone=? WHERE id=?", (encrypt(phone) if phone else None, user["id"]))
        fresh = con.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
        return profile_dict(con, fresh)


@app.get("/api/contacts")
def contacts(user=Depends(current_user)):
    with db() as con:
        rows = con.execute(
            "SELECT * FROM users WHERE role IN ('ADMIN','SUPER') AND is_active=1 ORDER BY role, id"
        ).fetchall()
        result = []
        for r in rows:
            if r["id"] == user["id"]:
                continue
            if r["role"] == "SUPER" and (user["company_id"] is None or r["company_id"] != user["company_id"]):
                continue
            result.append({
                "name": f"{decrypt(r['first_name'])} {decrypt(r['last_name'])}".strip(),
                "email": decrypt(r["email"]),
                "phone": read_answer(r["phone"]) or None,
                "role": r["role"],
                "company_name": get_user_company_name(con, r),
            })
    return result


@app.get("/api/companies")
def list_companies(user=Depends(current_user)):
    with db() as con:
        rows = con.execute("SELECT id, name, is_active FROM company ORDER BY name").fetchall()
    return [dict(r) for r in rows]


@app.post("/api/admin/companies")
def create_company(body: CompanyIn, _=Depends(admin_user)):
    with db() as con:
        try:
            cur = con.execute(
                "INSERT INTO company (name, is_active) VALUES (?, ?)",
                (body.name.strip(), int(body.is_active)),
            )
            return {"id": cur.lastrowid, "name": body.name.strip()}
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Firma findes allerede")


@app.get("/api/job-titles")
def list_job_titles(user=Depends(current_user)):
    with db() as con:
        rows = con.execute("SELECT id, name FROM job_title ORDER BY name").fetchall()
    return [dict(r) for r in rows]


@app.post("/api/admin/job-titles")
def create_job_title(body: JobTitleIn, _=Depends(admin_user)):
    with db() as con:
        try:
            cur = con.execute("INSERT INTO job_title (name) VALUES (?)", (body.name.strip(),))
            return {"id": cur.lastrowid, "name": body.name.strip()}
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Stilling findes allerede")


@app.get("/api/admin/users")
def list_users(q: str | None = None, user=Depends(admin_or_super)):
    with db() as con:
        rows = con.execute("""
            SELECT u.*, c.name AS company_name, j.name AS job_title_name
            FROM users u
            LEFT JOIN company c ON c.id = u.company_id
            LEFT JOIN job_title j ON j.id = u.job_title_id
            ORDER BY u.id
        """).fetchall()
        result = []
        for r in rows:
            if user["role"] == "SUPER" and not is_phm_user(con, user):
                if r["company_id"] != user["company_id"]:
                    continue
            if user["role"] == "SUPER" and r["role"] == "ADMIN":
                continue  # admin-konti er adskilt fra medarbejderne
            item = user_to_dict(r, r["company_name"], r["job_title_name"])
            if q:
                needle = q.lower()
                blob = f"{item['email']} {item['first_name']} {item['last_name']} {item.get('company_name') or ''} {item.get('job_title') or ''}".lower()
                if needle not in blob:
                    continue
            result.append(item)
    return result


@app.post("/api/admin/users")
def add_user(body: UserIn, actor=Depends(admin_user)):
    with db() as con:
        if actor["role"] == "SUPER":
            if body.role.upper() == "ADMIN":
                raise HTTPException(403, "Superbruger kan ikke oprette admin")
            if not is_phm_user(con, actor):
                body.company_id = actor["company_id"]
        return create_user(con, body)


@app.put("/api/admin/users/{user_id}")
def edit_user(user_id: int, body: UserIn, actor=Depends(admin_user)):
    email = clean_email(body.email)
    role = clean_role(body.role)
    first_name = body.first_name.strip()
    last_name = (body.last_name or "").strip()
    if not first_name:
        raise HTTPException(400, "Fornavn er påkrævet")
    phone = clean_phone(body.phone)
    with db() as con:
        target = con.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "Bruger findes ikke")
        if not can_manage_user(actor, target["company_id"], con):
            raise HTTPException(403, "Ingen adgang til denne bruger")
        if actor["role"] == "SUPER" and role == "ADMIN":
            raise HTTPException(403, "Superbruger kan ikke gøre nogen til admin")
        company_id = body.company_id
        if actor["role"] == "SUPER" and not is_phm_user(con, actor):
            company_id = actor["company_id"]
        try:
            con.execute("""UPDATE users SET
                email_hash=?, email=?, first_name=?, last_name=?, role=?,
                is_active=?, company_id=?, job_title_id=?, phone=? WHERE id=?""",
                (email_hash(email), encrypt(email), encrypt(first_name), encrypt(last_name),
                 role, int(body.is_active), company_id, body.job_title_id,
                 encrypt(phone) if phone else None, user_id))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Emailen er i brug")
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/reset-password")
def reset_password(user_id: int, body: ResetPasswordIn | None = None, actor=Depends(admin_user)):
    password = body.password if body and body.password else secrets.token_urlsafe(12)
    with db() as con:
        target = con.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "Bruger findes ikke")
        if not can_manage_user(actor, target["company_id"], con):
            raise HTTPException(403, "Ingen adgang")
        con.execute(
            "UPDATE users SET password_hash=?, token_version=token_version+1, must_change_password=1 WHERE id=?",
            (ph.hash(password), user_id),
        )
    return {"password": password}


@app.post("/api/admin/upload")
def upload(file: UploadFile, actor=Depends(admin_user)):
    data = file.file.read(2_000_001)
    if len(data) > 2_000_000:
        raise HTTPException(413, "Filen er for stor")
    try:
        sheet = load_workbook(io.BytesIO(data), read_only=True, data_only=True).active
    except Exception:
        raise HTTPException(400, "Ikke en gyldig .xlsx-fil")

    created, errors = [], []
    with db() as con:
        companies = {r["name"].strip().lower(): r["id"] for r in con.execute("SELECT id, name FROM company")}
        titles = {r["name"].strip().lower(): r["id"] for r in con.execute("SELECT id, name FROM job_title")}
        for number, row in enumerate(sheet.iter_rows(min_row=2, values_only=True), start=2):
            cells = list(row) + [None] * 7
            email, first_name, last_name, password, role, company_name, job_title = cells[:7]
            if email is None or str(email).strip() == "":
                errors.append(f"Række {number}: mangler email – sprunget over")
                continue
            email_s = str(email).strip()
            first_s = str(first_name or "").strip() or "Ukendt"
            last_s = str(last_name or "").strip()
            role_s = str(role or "USER").strip().upper() or "USER"
            if role_s not in ALLOWED_ROLES:
                role_s = "USER"
            company_id = None
            if company_name and str(company_name).strip():
                key = str(company_name).strip().lower()
                if key not in companies:
                    cur = con.execute("INSERT INTO company (name) VALUES (?)", (str(company_name).strip(),))
                    companies[key] = cur.lastrowid
                company_id = companies[key]
            job_title_id = None
            if job_title and str(job_title).strip():
                key = str(job_title).strip().lower()
                if key not in titles:
                    cur = con.execute("INSERT INTO job_title (name) VALUES (?)", (str(job_title).strip(),))
                    titles[key] = cur.lastrowid
                job_title_id = titles[key]
            if actor["role"] == "SUPER":
                if role_s == "ADMIN":
                    errors.append(f"Række {number}: super kan ikke oprette ADMIN")
                    continue
                if not is_phm_user(con, actor):
                    company_id = actor["company_id"]
            try:
                created.append(create_user(con, UserIn(
                    email=email_s, first_name=first_s, last_name=last_s, role=role_s,
                    company_id=company_id, job_title_id=job_title_id,
                    password=str(password).strip() if password else None,
                )))
            except HTTPException as e:
                errors.append(f"Række {number}: {e.detail}")
            except Exception as e:
                errors.append(f"Række {number}: {e}")
    return {"created": created, "errors": errors}


@app.get("/api/admin/groups")
def list_groups(user=Depends(admin_or_super)):
    with db() as con:
        rows = con.execute("""
            SELECT g.*, c.name AS company_name,
                   (SELECT COUNT(*) FROM user_group_member m WHERE m.group_id = g.id) AS member_count
            FROM user_group g LEFT JOIN company c ON c.id = g.company_id ORDER BY g.name
        """).fetchall()
        result = []
        for r in rows:
            if user["role"] == "SUPER" and not is_phm_user(con, user):
                if r["company_id"] != user["company_id"]:
                    continue
            result.append(dict(r))
    return result


@app.post("/api/admin/groups")
def create_group(body: GroupIn, actor=Depends(admin_or_super)):
    name = body.name.strip()
    if not name:
        raise HTTPException(400, "Gruppen skal have et navn")
    with db() as con:
        company_id = body.company_id
        if actor["role"] == "SUPER" and not is_phm_user(con, actor):
            company_id = actor["company_id"]
        for uid in set(body.user_ids):
            target = con.execute("SELECT company_id, role FROM users WHERE id=?", (uid,)).fetchone()
            if not target or not can_see_company(actor, target["company_id"], con):
                raise HTTPException(403, f"Ingen adgang til bruger {uid}")
            if target["role"] == "ADMIN":
                raise HTTPException(400, "Admin-konti er ikke medarbejdere og kan ikke være i grupper")
        cur = con.execute(
            "INSERT INTO user_group (name, company_id, created_by, created_at) VALUES (?,?,?,?)",
            (name, company_id, actor["id"], now_iso()),
        )
        group_id = cur.lastrowid
        for uid in set(body.user_ids):
            con.execute("INSERT OR IGNORE INTO user_group_member (group_id, user_id) VALUES (?,?)", (group_id, uid))
        return {"id": group_id, "name": name}


@app.post("/api/admin/surveys")
def create_survey(body: SurveyIn, actor=Depends(admin_or_super)):
    name = body.name.strip()
    if not name or len(name) > 200:
        raise HTTPException(400, "Spørgeskemaet skal have et navn (højst 200 tegn)")
    start = local_to_utc(body.start_local) or body.start_date or now_iso()
    end = local_to_utc(body.end_local) or body.end_date
    start_dt, end_dt = parse_dt(start), parse_dt(end)
    if start_dt and end_dt and end_dt <= start_dt:
        raise HTTPException(400, "Deadline skal være efter start")
    with db() as con:
        cur = con.execute(
            """INSERT INTO survey (name, start_date, end_date, is_active, created_by, company_id)
               VALUES (?,?,?,?,?,?)""",
            (name, start, end, int(body.is_active), actor["id"],
             body.company_id if actor["role"] == "ADMIN" else actor["company_id"]),
        )
        return {"id": cur.lastrowid, "name": name, "start_date": start, "end_date": end}


@app.get("/api/surveys")
def list_surveys(mine: bool = False, user=Depends(current_user)):
    now = datetime.now(timezone.utc)

    def describe(r):
        start, end = parse_dt(r["start_date"]), parse_dt(r["end_date"])
        return {
            "state": survey_state(start, end, now),
            "start_label": label(r["start_date"]),
            "end_label": label(r["end_date"]),
        }

    with db() as con:
        if not mine and user["role"] in ("ADMIN", "SUPER"):
            rows = con.execute("""SELECT id, name, start_date, end_date, is_active, created_by, company_id
                                  FROM survey ORDER BY id DESC""").fetchall()
            return [
                {k: r[k] for k in ("id", "name", "start_date", "end_date", "is_active")}
                | describe(r) | survey_counts(con, user, r["id"]) | recall_info(con, user, r)
                for r in rows if can_view_survey(user, r, con)
            ]
        rows = con.execute("""
            SELECT s.id, s.name, s.start_date, s.end_date, s.is_active,
                   sa.status, sa.id AS assignment_id
            FROM survey s JOIN survey_assignment sa ON sa.survey_id = s.id
            WHERE sa.user_id = ? AND s.is_active = 1 ORDER BY s.id DESC
        """, (user["id"],)).fetchall()
        return [dict(r) | describe(r) for r in rows]


@app.get("/api/surveys/{survey_id}")
def get_survey(survey_id: int, user=Depends(current_user)):
    with db() as con:
        survey = con.execute("SELECT * FROM survey WHERE id=?", (survey_id,)).fetchone()
        if not survey:
            raise HTTPException(404, "Survey findes ikke")
        if user["role"] in ("ADMIN", "SUPER"):
            if not can_view_survey(user, survey, con):
                raise HTTPException(403, "Ingen adgang til dette survey")
        else:
            assigned = con.execute(
                "SELECT id FROM survey_assignment WHERE survey_id=? AND user_id=?",
                (survey_id, user["id"]),
            ).fetchone()
            if not assigned:
                raise HTTPException(403, "Du er ikke tildelt dette survey")
            now = datetime.now(timezone.utc)
            start, end = parse_dt(survey["start_date"]), parse_dt(survey["end_date"])
            if start and start > now:
                raise HTTPException(403, f"Spørgeskemaet åbner først {label(survey['start_date'])}")
            if end and end < now:
                raise HTTPException(403, "Deadline er overskredet")
        questions = []
        for q in con.execute("""
            SELECT q.id, q.question_text, q.display_order, q.is_required, qt.type_name AS question_type
            FROM question q JOIN question_type qt ON qt.id = q.question_type_id
            WHERE q.survey_id = ? ORDER BY q.display_order
        """, (survey_id,)).fetchall():
            item = dict(q)
            item["options"] = [
                o["option_text"] for o in con.execute(
                    "SELECT option_text FROM question_option WHERE question_id=? ORDER BY display_order",
                    (q["id"],),
                )
            ]
            questions.append(item)
        recall = recall_info(con, user, survey) if user["role"] in ("ADMIN", "SUPER") else {}
    return {
        "id": survey["id"], "name": survey["name"],
        "start_date": survey["start_date"], "end_date": survey["end_date"],
        "is_active": survey["is_active"], "questions": questions,
    } | recall


@app.get("/api/question-types")
def list_question_types(user=Depends(current_user)):
    with db() as con:
        rows = con.execute("SELECT id, type_name FROM question_type ORDER BY id").fetchall()
    return [dict(r) for r in rows]


@app.post("/api/admin/surveys/{survey_id}/questions")
def add_question(survey_id: int, body: QuestionIn, actor=Depends(admin_or_super)):
    text = body.question_text.strip()
    if not text:
        raise HTTPException(400, "Spørgsmålet må ikke være tomt")
    with db() as con:
        load_survey_for_staff(con, survey_id, actor)
        assigned = con.execute(
            "SELECT COUNT(*) AS c FROM survey_assignment WHERE survey_id=?", (survey_id,)
        ).fetchone()["c"]
        if assigned > 0:
            raise HTTPException(400, "Survey er allerede tildelt. Tilbagekald det først (kun admin).")
        qtype = con.execute(
            "SELECT type_name FROM question_type WHERE id=?", (body.question_type_id,)
        ).fetchone()
        if not qtype:
            raise HTTPException(400, "Ugyldig question_type_id")
        options = [o.strip() for o in body.options if o.strip()]
        options = list(dict.fromkeys(options))
        if qtype["type_name"] == "MULTIPLE_CHOICE":
            if len(options) < 2:
                raise HTTPException(400, "Multiple choice skal have mindst 2 svarmuligheder")
        else:
            options = []
        existing = con.execute(
            "SELECT id FROM question WHERE survey_id=? AND display_order=?",
            (survey_id, body.display_order),
        ).fetchone()
        if existing:
            qid, updated = existing["id"], True
            con.execute(
                "UPDATE question SET question_type_id=?, question_text=?, is_required=? WHERE id=?",
                (body.question_type_id, text, int(body.is_required), qid),
            )
            con.execute("DELETE FROM question_option WHERE question_id=?", (qid,))
        else:
            cur = con.execute(
                """INSERT INTO question (survey_id, question_type_id, question_text, display_order, is_required)
                   VALUES (?,?,?,?,?)""",
                (survey_id, body.question_type_id, text, body.display_order, int(body.is_required)),
            )
            qid, updated = cur.lastrowid, False
        for number, option in enumerate(options, start=1):
            con.execute(
                "INSERT INTO question_option (question_id, option_text, display_order) VALUES (?,?,?)",
                (qid, option, number),
            )
        return {"id": qid, "updated": updated}


@app.delete("/api/admin/questions/{question_id}")
def delete_question(question_id: int, actor=Depends(admin_or_super)):
    with db() as con:
        row = con.execute("SELECT id, survey_id FROM question WHERE id=?", (question_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Spørgsmål findes ikke")
        load_survey_for_staff(con, row["survey_id"], actor)
        assigned = con.execute(
            "SELECT COUNT(*) AS c FROM survey_assignment WHERE survey_id=?", (row["survey_id"],)
        ).fetchone()["c"]
        if assigned > 0:
            raise HTTPException(400, "Survey er allerede tildelt. Tilbagekald det først (kun admin).")
        con.execute("DELETE FROM answer WHERE question_id=?", (question_id,))
        con.execute("DELETE FROM question_option WHERE question_id=?", (question_id,))
        con.execute("DELETE FROM question WHERE id=?", (question_id,))
    return {"ok": True}


@app.post("/api/admin/assignments")
def create_assignments(body: AssignmentIn, background_tasks: BackgroundTasks, actor=Depends(admin_or_super)):
    queued = []
    with db() as con:
        survey = load_survey_for_staff(con, body.survey_id, actor)
        user_ids = set(body.user_ids or [])
        if body.group_id:
            for r in con.execute("SELECT user_id FROM user_group_member WHERE group_id=?", (body.group_id,)):
                user_ids.add(r["user_id"])
        if body.company_id or body.job_title_id:
            sql, params = "SELECT id FROM users WHERE is_active=1", []
            if body.company_id:
                sql += " AND company_id=?"; params.append(body.company_id)
            if body.job_title_id:
                sql += " AND job_title_id=?"; params.append(body.job_title_id)
            for r in con.execute(sql, params):
                user_ids.add(r["id"])
        if actor["role"] == "SUPER" and not is_phm_user(con, actor):
            allowed = {r["id"] for r in con.execute("SELECT id FROM users WHERE company_id=?", (actor["company_id"],))}
            user_ids &= allowed

        # Kun aktive medarbejdere kan få et spørgeskema. Admin-konti er adskilt fra medarbejderne.
        eligible = set()
        if user_ids:
            marks = ",".join("?" * len(user_ids))
            eligible = {r["id"] for r in con.execute(
                f"SELECT id FROM users WHERE is_active=1 AND role != 'ADMIN' AND id IN ({marks})", list(user_ids)
            )}
        skipped = len(user_ids) - len(eligible)
        user_ids = eligible

        created = []
        for user_id in sorted(user_ids):
            if con.execute(
                "SELECT id FROM survey_assignment WHERE survey_id=? AND user_id=?",
                (body.survey_id, user_id),
            ).fetchone():
                continue
            cur = con.execute(
                """INSERT INTO survey_assignment (survey_id, user_id, assigned_date, status)
                   VALUES (?,?,?,'PENDING')""",
                (body.survey_id, user_id, now_iso()),
            )
            created.append({"assignment_id": cur.lastrowid, "user_id": user_id})

        now = datetime.now(timezone.utc)
        start, end = parse_dt(survey["start_date"]), parse_dt(survey["end_date"])
        if survey["is_active"] and not (end and end <= now):
            kind = "ASSIGNED_UPCOMING" if start and start > now else "ASSIGNED_OPEN"
            title, message = texts_for(kind, survey, now)
            for item in created:
                # Gamle notifikationer om samme survey (fx efter tilbagekaldelse) er forældede
                con.execute("DELETE FROM notification WHERE user_id=? AND survey_id=?",
                            (item["user_id"], survey["id"]))
                nid = queue_notification(con, item["user_id"], kind, title, message, survey["id"])
                if nid:
                    queued.append(nid)
    background_tasks.add_task(deliver_emails, queued)
    return {"created": created, "count": len(created), "skipped": skipped}


@app.get("/api/admin/surveys/{survey_id}/results")
def survey_results(survey_id: int, actor=Depends(admin_or_super)):
    with db() as con:
        survey = load_survey_for_staff(con, survey_id, actor)
        questions, rows = collect_results(con, survey_id, actor)
        result_questions = []
        for q in questions:
            item = dict(q)
            item["options"] = [
                o["option_text"] for o in con.execute(
                    "SELECT option_text FROM question_option WHERE question_id=? ORDER BY display_order",
                    (q["id"],),
                )
            ]
            result_questions.append(item)
    return {"survey": survey["name"], "questions": result_questions, "rows": rows}


def recall_status(con, actor, survey):
    """None hvis skemaet må tilbagekaldes, ellers (statuskode, årsag)."""
    if actor["role"] == "SUPER" and survey["created_by"] != actor["id"]:
        return 403, "Du kan kun tilbagekalde spørgeskemaer, du selv har oprettet"
    end = parse_dt(survey["end_date"])
    if end and end < datetime.now(timezone.utc):
        return 400, "Kan ikke tilbagekalde efter deadline"
    total = con.execute(
        "SELECT COUNT(*) AS c FROM survey_assignment WHERE survey_id=?", (survey["id"],)
    ).fetchone()["c"]
    completed = con.execute(
        "SELECT COUNT(*) AS c FROM survey_assignment WHERE survey_id=? AND status='COMPLETED'",
        (survey["id"],),
    ).fetchone()["c"]
    if total > 0 and (completed / total) * 100 >= RECALL_MAX_COMPLETED_PERCENT:
        return 400, f"Kan ikke tilbagekalde: for mange har svaret (grænse {RECALL_MAX_COMPLETED_PERCENT}%)"
    return None


def recall_info(con, actor, survey) -> dict:
    """Bruges af websiden og appen til at vise eller skjule knappen 'Tilbagekald'."""
    blocked = recall_status(con, actor, survey)
    if blocked:
        return {"can_recall": False, "recall_reason": blocked[1]}
    total = con.execute(
        "SELECT COUNT(*) AS c FROM survey_assignment WHERE survey_id=?", (survey["id"],)
    ).fetchone()["c"]
    if total == 0:
        return {"can_recall": False, "recall_reason": "Skemaet er ikke tildelt endnu"}
    return {"can_recall": True, "recall_reason": None}


@app.post("/api/admin/surveys/{survey_id}/recall")
def recall_survey(survey_id: int, actor=Depends(admin_or_super)):
    with db() as con:
        survey = load_survey_for_staff(con, survey_id, actor)
        blocked = recall_status(con, actor, survey)
        if blocked:
            raise HTTPException(blocked[0], blocked[1])
        con.execute("""DELETE FROM answer WHERE assignment_id IN (
            SELECT id FROM survey_assignment WHERE survey_id=?)""", (survey_id,))
        cur = con.execute("DELETE FROM survey_assignment WHERE survey_id=?", (survey_id,))
        con.execute("DELETE FROM notification WHERE survey_id=?", (survey_id,))
        return {"ok": True, "deleted_assignments": cur.rowcount}


@app.post("/api/assignments/{assignment_id}/submit")
def submit_answers(assignment_id: int, body: SubmitAnswersIn, user=Depends(current_user)):
    with db() as con:
        assignment = con.execute("SELECT * FROM survey_assignment WHERE id=?", (assignment_id,)).fetchone()
        if not assignment:
            raise HTTPException(404, "Assignment findes ikke")
        if assignment["user_id"] != user["id"]:
            raise HTTPException(403, "Du må ikke besvare denne assignment")
        if assignment["status"] == "COMPLETED":
            raise HTTPException(400, "Allerede besvaret")
        survey = con.execute("SELECT * FROM survey WHERE id=?", (assignment["survey_id"],)).fetchone()
        now = datetime.now(timezone.utc)
        start, end = parse_dt(survey["start_date"]), parse_dt(survey["end_date"])
        if not survey["is_active"]:
            raise HTTPException(400, "Spørgeskemaet er ikke aktivt")
        if start and start > now:
            raise HTTPException(400, "Spørgeskemaet er ikke åbnet endnu")
        if end and end < now:
            raise HTTPException(400, "Deadline er overskredet")

        questions = {
            q["id"]: q for q in con.execute("""
                SELECT q.id, q.is_required, qt.type_name
                FROM question q JOIN question_type qt ON qt.id = q.question_type_id
                WHERE q.survey_id = ?""", (survey["id"],))
        }
        given = {}
        for a in body.answers:
            question = questions.get(a.question_id)
            if not question:
                raise HTTPException(400, "Ugyldigt spørgsmål")
            value = (a.answer_value or "").strip()
            if value:
                check_answer(con, question, value)
            given[a.question_id] = value
        for qid, question in questions.items():
            if question["is_required"] and not given.get(qid):
                raise HTTPException(400, "Besvar alle påkrævede spørgsmål")

        for qid, value in given.items():
            con.execute("DELETE FROM answer WHERE assignment_id=? AND question_id=?", (assignment_id, qid))
            if value:
                con.execute(
                    "INSERT INTO answer (assignment_id, question_id, answer_value, answer_date) VALUES (?,?,?,?)",
                    (assignment_id, qid, encrypt(value), now_iso()),
                )
        con.execute(
            "UPDATE survey_assignment SET status='COMPLETED', completed_date=? WHERE id=?",
            (now_iso(), assignment_id),
        )
    return {"ok": True, "status": "COMPLETED"}


def survey_state(start, end, now) -> str:
    if start and start > now:
        return "UPCOMING"
    if end and end < now:
        return "CLOSED"
    return "OPEN"


def label(value: str | None) -> str | None:
    dt = parse_dt(value)
    return dt.astimezone(TZ).strftime("%d.%m.%Y %H:%M") if dt else None


def read_answer(value: str | None) -> str:
    if not value:
        return ""
    try:
        return decrypt(value)
    except Exception:
        return value  # ældre svar gemt uden kryptering


def safe_cell(value):
    # Forhindrer, at et svar som "=1+1" bliver kørt som formel i Excel
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def can_see_company(actor, company_id, con) -> bool:
    if actor["role"] == "ADMIN":
        return True
    if actor["role"] != "SUPER":
        return False
    if is_phm_user(con, actor):
        return True
    return actor["company_id"] is not None and actor["company_id"] == company_id


def can_view_survey(actor, survey, con) -> bool:
    if actor["role"] == "ADMIN" or survey["created_by"] == actor["id"]:
        return True
    return can_see_company(actor, survey["company_id"], con)


def load_survey_for_staff(con, survey_id, actor):
    survey = con.execute("SELECT * FROM survey WHERE id=?", (survey_id,)).fetchone()
    if not survey:
        raise HTTPException(404, "Survey findes ikke")
    if not can_view_survey(actor, survey, con):
        raise HTTPException(403, "Ingen adgang til dette survey")
    return survey


def load_group(con, group_id, actor):
    group = con.execute("SELECT * FROM user_group WHERE id=?", (group_id,)).fetchone()
    if not group:
        raise HTTPException(404, "Gruppe findes ikke")
    if group["created_by"] != actor["id"] and not can_see_company(actor, group["company_id"], con):
        raise HTTPException(403, "Ingen adgang til denne gruppe")
    return group


def check_answer(con, question, value: str):
    kind = question["type_name"]
    ok = True
    if kind == "RATING":
        ok = value in ("1", "2", "3", "4", "5")
    elif kind == "YES_NO":
        ok = value in ("Ja", "Nej")
    elif kind == "MULTIPLE_CHOICE":
        ok = con.execute(
            "SELECT 1 FROM question_option WHERE question_id=? AND option_text=?",
            (question["id"], value),
        ).fetchone() is not None
    elif kind == "TEXT":
        ok = len(value) <= 4000
    if not ok:
        raise HTTPException(400, "Ugyldigt svar")


def collect_results(con, survey_id, actor):
    questions = con.execute("""
        SELECT q.id, q.question_text, q.display_order, qt.type_name AS question_type
        FROM question q JOIN question_type qt ON qt.id = q.question_type_id
        WHERE q.survey_id = ? ORDER BY q.display_order
    """, (survey_id,)).fetchall()
    assignments = con.execute("""
        SELECT sa.id, sa.status, sa.completed_date, u.first_name, u.last_name,
               u.email, u.company_id, c.name AS company_name
        FROM survey_assignment sa
        JOIN users u ON u.id = sa.user_id
        LEFT JOIN company c ON c.id = u.company_id
        WHERE sa.survey_id = ? ORDER BY u.id
    """, (survey_id,)).fetchall()
    rows = []
    for a in assignments:
        if not can_see_company(actor, a["company_id"], con):
            continue
        answers = {
            r["question_id"]: read_answer(r["answer_value"])
            for r in con.execute(
                "SELECT question_id, answer_value FROM answer WHERE assignment_id=?", (a["id"],)
            )
        }
        rows.append({
            "name": f"{decrypt(a['first_name'])} {decrypt(a['last_name'])}".strip(),
            "email": decrypt(a["email"]),
            "company": a["company_name"] or "",
            "status": a["status"],
            "completed": label(a["completed_date"]) or "",
            "answers": answers,
        })
    return questions, rows


@app.get("/api/admin/groups/{group_id}/members")
def group_members(group_id: int, actor=Depends(admin_or_super)):
    with db() as con:
        load_group(con, group_id, actor)
        rows = con.execute("""
            SELECT u.* FROM user_group_member m JOIN users u ON u.id = m.user_id
            WHERE m.group_id = ? ORDER BY u.id
        """, (group_id,)).fetchall()
        return [user_to_dict(r) for r in rows if can_see_company(actor, r["company_id"], con)]


@app.post("/api/admin/groups/{group_id}/members")
def add_group_members(group_id: int, body: MembersIn, actor=Depends(admin_or_super)):
    with db() as con:
        load_group(con, group_id, actor)
        added = 0
        for uid in set(body.user_ids):
            target = con.execute("SELECT company_id, role FROM users WHERE id=?", (uid,)).fetchone()
            if not target or not can_see_company(actor, target["company_id"], con):
                raise HTTPException(403, f"Ingen adgang til bruger {uid}")
            if target["role"] == "ADMIN":
                raise HTTPException(400, "Admin-konti er ikke medarbejdere og kan ikke være i grupper")
            cur = con.execute(
                "INSERT OR IGNORE INTO user_group_member (group_id, user_id) VALUES (?,?)", (group_id, uid)
            )
            added += cur.rowcount
    return {"added": added}


@app.delete("/api/admin/groups/{group_id}/members/{user_id}")
def remove_group_member(group_id: int, user_id: int, actor=Depends(admin_or_super)):
    with db() as con:
        load_group(con, group_id, actor)
        con.execute("DELETE FROM user_group_member WHERE group_id=? AND user_id=?", (group_id, user_id))
    return {"ok": True}


@app.delete("/api/admin/groups/{group_id}")
def delete_group(group_id: int, actor=Depends(admin_or_super)):
    with db() as con:
        load_group(con, group_id, actor)
        con.execute("DELETE FROM user_group_member WHERE group_id=?", (group_id,))
        con.execute("DELETE FROM user_group WHERE id=?", (group_id,))
    return {"ok": True}


@app.get("/api/admin/surveys/{survey_id}/results")
def survey_results(survey_id: int, actor=Depends(admin_or_super)):
    with db() as con:
        survey = load_survey_for_staff(con, survey_id, actor)
        questions, rows = collect_results(con, survey_id, actor)
    return {"survey": survey["name"], "questions": [dict(q) for q in questions], "rows": rows}


def local_to_utc(value: str | None) -> str | None:
    """Tolker 'ÅÅÅÅ-MM-DD tt:mm' som dansk tid og returnerer UTC (bruges af appen)."""
    if not value or not value.strip():
        return None
    text = value.strip().replace("T", " ")
    try:
        naive = datetime.strptime(text, "%Y-%m-%d %H:%M")
    except ValueError:
        raise HTTPException(400, "Ugyldigt tidspunkt. Brug ÅÅÅÅ-MM-DD tt:mm")
    return naive.replace(tzinfo=TZ).astimezone(timezone.utc).isoformat()


def company_checker(actor, con):
    """Svarer på 'må denne bruger se folk fra firma X?' uden en databaseopslag pr. person."""
    if actor["role"] == "ADMIN":
        return lambda company_id: True
    if actor["role"] != "SUPER":
        return lambda company_id: False
    if is_phm_user(con, actor):
        return lambda company_id: True
    own = actor["company_id"]
    return lambda company_id: own is not None and own == company_id


def survey_counts(con, actor, survey_id: int) -> dict:
    can_see = company_checker(actor, con)
    total = done = 0
    for r in con.execute("""
        SELECT sa.status, u.company_id FROM survey_assignment sa
        JOIN users u ON u.id = sa.user_id WHERE sa.survey_id = ?
    """, (survey_id,)):
        if can_see(r["company_id"]):
            total += 1
            done += r["status"] == "COMPLETED"
    return {"assigned": total, "completed": done}


class EmailExportIn(BaseModel):
    format: str = "xlsx"


def mail_to_self(actor, subject: str, body: str, filename: str, data: bytes, media: str) -> dict:
    """Sender en fil til brugerens EGEN mail (aldrig til andre adresser)."""
    to = decrypt(actor["email"])
    try:
        send_email(to, subject, body, [(filename, data, media)])
        status = "SENT"
    except Exception as error:
        status = f"FAILED: {type(error).__name__}"
    return {"to": to, "status": status, "filename": filename, "smtp": f"{SMTP_HOST}:{SMTP_PORT}"}


def build_export(survey_id: int, fmt: str, actor):
    if fmt not in ("xlsx", "csv"):
        raise HTTPException(400, "Ugyldigt format")
    with db() as con:
        survey = load_survey_for_staff(con, survey_id, actor)
        questions, rows = collect_results(con, survey_id, actor)

    header = ["Navn", "Email", "Firma", "Status", "Besvaret"] + [q["question_text"] for q in questions]
    lines = [
        [r["name"], r["email"], r["company"], r["status"], r["completed"]]
        + [r["answers"].get(q["id"], "") for q in questions]
        for r in rows
    ]

    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer, delimiter=";")
        writer.writerow([safe_cell(c) for c in header])
        for line in lines:
            writer.writerow([safe_cell(c) for c in line])
        return buffer.getvalue().encode("utf-8-sig"), "text/csv", survey["name"]

    wb = Workbook()
    ws = wb.active
    ws.title = "Svar"
    ws.append([safe_cell(c) for c in header])
    for line in lines:
        ws.append([safe_cell(c) for c in line])

    summary = wb.create_sheet("Opsummering")
    summary.append(["Spørgsmål", "Svar", "Antal"])
    for q in questions:
        values = [r["answers"][q["id"]] for r in rows if r["answers"].get(q["id"])]
        title = safe_cell(q["question_text"])
        if q["question_type"] == "TEXT":
            summary.append([title, "Antal tekstsvar", len(values)])
            continue
        for answer, count in sorted(Counter(values).items()):
            summary.append([title, safe_cell(answer), count])
        numbers = [int(v) for v in values if v.isdigit()]
        if q["question_type"] == "RATING" and numbers:
            summary.append([title, "Gennemsnit", round(sum(numbers) / len(numbers), 2)])

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", survey["name"]


@app.get("/api/admin/surveys/{survey_id}/export")
def export_results(survey_id: int, fmt: str = Query("xlsx", alias="format"), actor=Depends(admin_or_super)):
    data, media, _name = build_export(survey_id, fmt, actor)
    return Response(
        content=data, media_type=media,
        headers={"Content-Disposition": f'attachment; filename="survey_{survey_id}.{fmt}"'},
    )


@app.post("/api/admin/surveys/{survey_id}/email")
def email_results(survey_id: int, body: EmailExportIn, actor=Depends(admin_or_super)):
    data, media, name = build_export(survey_id, body.format, actor)
    return mail_to_self(
        actor, f"Svar: {name}",
        f"Vedhæftet er svarene fra spørgeskemaet »{name}«.\n\n– Employee Survey",
        f"survey_{survey_id}.{body.format}", data, media,
    )


@app.post("/api/admin/feedback/email")
def email_feedback(actor=Depends(admin_or_super)):
    rows = list_sent_feedback(actor)
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";")
    writer.writerow(["Til", "Survey", "Besked", "Sendt", "Læst"])
    for r in rows:
        writer.writerow([
            safe_cell(r["to_name"]), safe_cell(r["survey_name"] or ""), safe_cell(r["message"]),
            r["created_label"] or "", "Ja" if r["is_read"] else "Nej",
        ])
    return mail_to_self(
        actor, "Feedback-oversigt", "Vedhæftet er oversigten over sendt feedback.\n\n– Employee Survey",
        "feedback.csv", buffer.getvalue().encode("utf-8-sig"), "text/csv",
    )


@app.post("/api/admin/groups/import")
def import_group_from_excel(
    file: UploadFile,
    name: str = Form(""),
    group_id: int | None = Form(None),
    company_id: int | None = Form(None),
    actor=Depends(admin_or_super),
):
    data = file.file.read(2_000_001)
    if len(data) > 2_000_000:
        raise HTTPException(413, "Filen er for stor")
    try:
        sheet = load_workbook(io.BytesIO(data), read_only=True, data_only=True).active
    except Exception:
        raise HTTPException(400, "Ikke en gyldig .xlsx-fil")

    emails = []
    for row in sheet.iter_rows(values_only=True, max_row=5001):
        for cell in row:
            text = str(cell).strip().lower() if cell is not None else ""
            if "@" in text and " " not in text:
                emails.append(text)
    emails = list(dict.fromkeys(emails))
    if not emails:
        raise HTTPException(400, "Ingen mailadresser fundet i filen")

    with db() as con:
        can_see = company_checker(actor, con)
        matched, not_found, skipped = [], [], []
        for email in emails:
            user = con.execute("SELECT * FROM users WHERE email_hash=?", (email_hash(email),)).fetchone()
            if not user:
                not_found.append(email)
            elif user["role"] == "ADMIN":
                skipped.append({"email": email, "reason": "Admin-konto"})
            elif not user["is_active"]:
                skipped.append({"email": email, "reason": "Spærret"})
            elif not can_see(user["company_id"]):
                skipped.append({"email": email, "reason": "Ingen adgang (andet firma)"})
            else:
                matched.append(user["id"])
        if not matched:
            raise HTTPException(400, f"Ingen af de {len(emails)} mailadresser kunne tilføjes "
                                     f"({len(not_found)} ikke fundet, {len(skipped)} sprunget over)")

        created = group_id is None
        if created:
            group_name = name.strip()
            if not group_name:
                raise HTTPException(400, "Gruppen skal have et navn")
            if actor["role"] == "SUPER" and not is_phm_user(con, actor):
                company_id = actor["company_id"]
            cur = con.execute(
                "INSERT INTO user_group (name, company_id, created_by, created_at) VALUES (?,?,?,?)",
                (group_name, company_id, actor["id"], now_iso()),
            )
            group_id = cur.lastrowid
        else:
            group_name = load_group(con, group_id, actor)["name"]

        added = 0
        for uid in matched:
            cur = con.execute(
                "INSERT OR IGNORE INTO user_group_member (group_id, user_id) VALUES (?,?)", (group_id, uid)
            )
            added += cur.rowcount
    return {
        "group_id": group_id, "group_name": group_name, "created": created,
        "emails_in_file": len(emails), "added": added, "already_members": len(matched) - added,
        "not_found": not_found[:100], "skipped": skipped[:100],
    }


@app.post("/api/admin/feedback")
def send_feedback(body: FeedbackIn, actor=Depends(admin_or_super)):
    message = body.message.strip()
    if not message:
        raise HTTPException(400, "Beskeden må ikke være tom")
    recipients = set(body.to_user_ids)
    with db() as con:
        if body.survey_id is not None:
            load_survey_for_staff(con, body.survey_id, actor)
        for uid in recipients:
            target = con.execute("SELECT company_id FROM users WHERE id=?", (uid,)).fetchone()
            if not target or not can_see_company(actor, target["company_id"], con):
                raise HTTPException(403, f"Ingen adgang til bruger {uid}")
        for uid in recipients:
            con.execute(
                """INSERT INTO feedback_message (from_user_id, to_user_id, survey_id, message, created_at)
                   VALUES (?,?,?,?,?)""",
                (actor["id"], uid, body.survey_id, encrypt(message), now_iso()),
            )
    return {"sent": len(recipients)}


@app.get("/api/admin/feedback")
def list_sent_feedback(actor=Depends(admin_or_super)):
    sql = """SELECT f.id, f.message, f.created_at, f.is_read, s.name AS survey_name,
                    u.first_name, u.last_name
             FROM feedback_message f
             JOIN users u ON u.id = f.to_user_id
             LEFT JOIN survey s ON s.id = f.survey_id """
    params: tuple = ()
    if actor["role"] != "ADMIN":
        sql += "WHERE f.from_user_id = ? "
        params = (actor["id"],)
    sql += "ORDER BY f.id DESC LIMIT 200"
    with db() as con:
        rows = con.execute(sql, params).fetchall()
    return [{
        "id": r["id"],
        "to_name": f"{decrypt(r['first_name'])} {decrypt(r['last_name'])}".strip(),
        "survey_name": r["survey_name"],
        "message": decrypt(r["message"]),
        "created_label": label(r["created_at"]),
        "is_read": bool(r["is_read"]),
    } for r in rows]


@app.get("/api/feedback")
def my_feedback(user=Depends(current_user)):
    with db() as con:
        rows = con.execute("""
            SELECT f.id, f.message, f.created_at, f.is_read, s.name AS survey_name,
                   u.first_name, u.last_name
            FROM feedback_message f
            JOIN users u ON u.id = f.from_user_id
            LEFT JOIN survey s ON s.id = f.survey_id
            WHERE f.to_user_id = ? ORDER BY f.id DESC LIMIT 200
        """, (user["id"],)).fetchall()
    return [{
        "id": r["id"],
        "from_name": f"{decrypt(r['first_name'])} {decrypt(r['last_name'])}".strip(),
        "survey_name": r["survey_name"],
        "message": decrypt(r["message"]),
        "created_label": label(r["created_at"]),
        "is_read": bool(r["is_read"]),
    } for r in rows]


@app.post("/api/feedback/{feedback_id}/read")
def mark_feedback_read(feedback_id: int, user=Depends(current_user)):
    with db() as con:
        cur = con.execute(
            "UPDATE feedback_message SET is_read=1 WHERE id=? AND to_user_id=?", (feedback_id, user["id"])
        )
        if cur.rowcount == 0:
            raise HTTPException(404, "Besked findes ikke")
    return {"ok": True}


def until_label(target, now) -> str:
    minutes = int((target - now).total_seconds()) // 60
    if minutes < 1:
        return "under et minut"
    days, rest = divmod(minutes, 1440)
    hours, mins = divmod(rest, 60)
    parts = []
    if days:
        parts.append(f"{days} {'dag' if days == 1 else 'dage'}")
    if hours:
        parts.append(f"{hours} {'time' if hours == 1 else 'timer'}")
    if mins and not days:
        parts.append(f"{mins} {'minut' if mins == 1 else 'minutter'}")
    return " og ".join(parts[:2])


def texts_for(kind: str, survey, now) -> tuple[str, str]:
    """Teksterne til notifikationerne. Ret dem her, hvis ordlyden skal være anderledes."""
    name = survey["name"]
    start, end = parse_dt(survey["start_date"]), parse_dt(survey["end_date"])
    end_label = label(survey["end_date"])
    deadline = f" Deadline: {end_label}." if end_label else ""
    if kind == "ASSIGNED_UPCOMING":
        return ("Nyt spørgeskema",
                f"Spørgeskemaet »{name}« er tildelt dig, det åbner om {until_label(start, now)} "
                f"({label(survey['start_date'])}).")
    if kind == "ASSIGNED_OPEN":
        return "Nyt spørgeskema", f"Spørgeskemaet »{name}« er tildelt dig, det er åbnet.{deadline}"
    if kind == "OPENED":
        return "Spørgeskema åbnet", f"Spørgeskemaet »{name}« er nu åbnet. Du kan besvare det.{deadline}"
    if kind == "REMINDER_WEEK":
        return ("Spørgeskema lukker snart",
                f"Spørgeskemaet »{name}« lukker om {until_label(end, now)}. "
                f"Du har ikke besvaret det endnu.{deadline}")
    raise ValueError(kind)


def queue_notification(con, user_id, kind, title, message, survey_id=None):
    """Gemmer notifikationen (krypteret). Returnerer id, eller None hvis den allerede findes."""
    try:
        cur = con.execute(
            """INSERT INTO notification (user_id, title, message, type, is_read, created_at, survey_id)
               VALUES (?,?,?,?,0,?,?)""",
            (user_id, encrypt(title), encrypt(message), kind, now_iso(), survey_id),
        )
    except sqlite3.IntegrityError:
        return None
    return cur.lastrowid


def send_email(to: str, subject: str, body: str, attachments=None) -> None:
    msg = EmailMessage()
    msg["From"] = MAIL_FROM
    msg["To"] = to
    msg["Subject"] = " ".join(subject.split())
    msg.set_content(body)
    for filename, data, media in attachments or []:
        maintype, _, subtype = media.partition("/")
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=5) as smtp:
        if SMTP_USER:
            smtp.starttls()
            smtp.login(SMTP_USER, SMTP_PASSWORD or "")
        smtp.send_message(msg)


def deliver_emails(notification_ids: list[int]) -> dict[int, str]:
    results = {}
    for nid in notification_ids:
        with db() as con:
            row = con.execute(
                """SELECT n.title, n.message, u.email FROM notification n
                   JOIN users u ON u.id = n.user_id WHERE n.id=?""", (nid,),
            ).fetchone()
        if not row:
            continue
        try:
            send_email(decrypt(row["email"]), decrypt(row["title"]),
                       decrypt(row["message"]) + "\n\n– Employee Survey")
            status = "SENT"
        except Exception as error:
            status = f"FAILED: {type(error).__name__}"
        with db() as con:
            con.execute("UPDATE notification SET email_status=?, sent_at=? WHERE id=?",
                        (status, now_iso() if status == "SENT" else None, nid))
        results[nid] = status
    return results


def retry_failed_emails(limit: int = 20) -> None:
    since = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    with db() as con:
        ids = [r["id"] for r in con.execute(
            """SELECT id FROM notification WHERE email_status LIKE 'FAILED%' AND created_at > ?
               ORDER BY id LIMIT ?""", (since, limit))]
    if ids:
        deliver_emails(ids)


def process_due_notifications(now=None) -> int:
    """Opretter 'åbnet'- og 'lukker snart'-notifikationer, der er forfaldne. Kaldes hvert minut."""
    now = now or datetime.now(timezone.utc)
    queued = []
    with db() as con:
        rows = con.execute("""
            SELECT sa.user_id, sa.assigned_date, s.id AS survey_id, s.name, s.start_date, s.end_date
            FROM survey_assignment sa
            JOIN survey s ON s.id = sa.survey_id
            JOIN users u ON u.id = sa.user_id
            WHERE s.is_active = 1 AND sa.status != 'COMPLETED' AND u.is_active = 1 AND u.role != 'ADMIN'
        """).fetchall()
        for r in rows:
            start, end = parse_dt(r["start_date"]), parse_dt(r["end_date"])
            if (start and start > now) or (end and end <= now):
                continue  # ikke åbnet endnu, eller allerede lukket
            told = con.execute(
                """SELECT 1 FROM notification WHERE user_id=? AND survey_id=?
                   AND type IN ('ASSIGNED_OPEN','OPENED')""", (r["user_id"], r["survey_id"]),
            ).fetchone()
            if not told:
                title, message = texts_for("OPENED", r, now)
                nid = queue_notification(con, r["user_id"], "OPENED", title, message, r["survey_id"])
                if nid:
                    queued.append(nid)
            if end:
                reminder_at = end - timedelta(days=REMINDER_DAYS)
                floor = max([d for d in (start, parse_dt(r["assigned_date"])) if d], default=None)
                if reminder_at <= now and (floor is None or reminder_at >= floor):
                    title, message = texts_for("REMINDER_WEEK", r, now)
                    nid = queue_notification(con, r["user_id"], "REMINDER_WEEK", title, message, r["survey_id"])
                    if nid:
                        queued.append(nid)
    deliver_emails(queued)
    retry_failed_emails()
    return len(queued)


def scheduler_loop(stop: threading.Event) -> None:
    while True:
        try:
            process_due_notifications()
        except Exception as error:
            print("Fejl i notifikationsplanlæggeren:", error)
        if stop.wait(SCHEDULER_INTERVAL_SECONDS):
            break


class TestNotificationIn(BaseModel):
    user_id: int | None = None


@app.get("/api/notifications")
def my_notifications(user=Depends(current_user)):
    with db() as con:
        rows = con.execute(
            """SELECT id, type, title, message, created_at, is_read FROM notification
               WHERE user_id=? ORDER BY id DESC LIMIT 100""", (user["id"],),
        ).fetchall()
    return [{
        "id": r["id"], "type": r["type"],
        "title": read_answer(r["title"]), "message": read_answer(r["message"]),
        "created_label": label(r["created_at"]), "is_read": bool(r["is_read"]),
    } for r in rows]


@app.post("/api/notifications/read-all")
def mark_all_notifications_read(user=Depends(current_user)):
    with db() as con:
        cur = con.execute("UPDATE notification SET is_read=1 WHERE user_id=? AND is_read=0", (user["id"],))
    return {"updated": cur.rowcount}


@app.post("/api/notifications/{notification_id}/read")
def mark_notification_read(notification_id: int, user=Depends(current_user)):
    with db() as con:
        cur = con.execute(
            "UPDATE notification SET is_read=1 WHERE id=? AND user_id=?", (notification_id, user["id"])
        )
        if cur.rowcount == 0:
            raise HTTPException(404, "Notifikation findes ikke")
    return {"ok": True}


@app.post("/api/admin/notifications/test")
def send_test_notification(body: TestNotificationIn, actor=Depends(admin_user)):
    target_id = body.user_id or actor["id"]
    with db() as con:
        target = con.execute("SELECT * FROM users WHERE id=?", (target_id,)).fetchone()
        if not target or (target_id != actor["id"] and not can_see_company(actor, target["company_id"], con)):
            raise HTTPException(403, "Ingen adgang til bruger")
        nid = queue_notification(
            con, target_id, "TEST", "Testnotifikation",
            f"Dette er en test sendt {label(now_iso())}. Hvis du kan se den, virker notifikationer.",
        )
    result = deliver_emails([nid])
    return {
        "notification_id": nid, "to": decrypt(target["email"]),
        "email": result.get(nid, "UKENDT"), "smtp": f"{SMTP_HOST}:{SMTP_PORT}",
    }


@app.post("/api/admin/notifications/run")
def run_notifications_now(_=Depends(admin_user)):
    return {"created": process_due_notifications()}


@app.get("/api/admin/notifications")
def list_notifications(actor=Depends(admin_user)):
    with db() as con:
        rows = con.execute("""
            SELECT n.id, n.type, n.title, n.message, n.created_at, n.is_read, n.email_status,
                   u.first_name, u.last_name, u.company_id, s.name AS survey_name
            FROM notification n
            JOIN users u ON u.id = n.user_id
            LEFT JOIN survey s ON s.id = n.survey_id
            ORDER BY n.id DESC LIMIT 300
        """).fetchall()
        visible = [r for r in rows if can_see_company(actor, r["company_id"], con)][:100]
    return [{
        "id": r["id"], "type": r["type"],
        "to_name": f"{decrypt(r['first_name'])} {decrypt(r['last_name'])}".strip(),
        "survey_name": r["survey_name"],
        "message": read_answer(r["message"]),
        "created_label": label(r["created_at"]),
        "is_read": bool(r["is_read"]),
        "email_status": r["email_status"],
    } for r in visible]