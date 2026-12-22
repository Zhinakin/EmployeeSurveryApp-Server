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

DOMAIN = "ditfirma.dk"
PHM_COMPANY_NAME = "PHM"
RECALL_MAX_COMPLETED_PERCENT = 30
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


class QuestionIn(BaseModel):
    question_type_id: int
    question_text: str
    display_order: int = 1
    is_required: bool = True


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


def create_user(con, u: UserIn, password: str | None = None):
    email = clean_email(u.email)
    role = clean_role(u.role)
    first_name = (u.first_name or "").strip()
    last_name = (u.last_name or "").strip()
    if not first_name:
        raise HTTPException(400, "Fornavn er påkrævet")
    pwd = password or u.password or secrets.token_urlsafe(12)
    try:
        cur = con.execute(
            """INSERT INTO users
               (email_hash, email, first_name, last_name, password_hash, role,
                is_active, company_id, job_title_id, phone, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                email_hash(email), encrypt(email), encrypt(first_name), encrypt(last_name),
                ph.hash(pwd), role, int(u.is_active), u.company_id, u.job_title_id,
                u.phone, now_iso(),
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
        "phone": r["phone"],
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

    for t in ("RATING", "YES_NO", "TEXT", "MULTIPLE_CHOICE"):
        con.execute("INSERT OR IGNORE INTO question_type (type_name) VALUES (?)", (t,))
    con.execute("INSERT OR IGNORE INTO company (name) VALUES (?)", (PHM_COMPANY_NAME,))
    con.execute("INSERT OR IGNORE INTO company (name) VALUES (?)", ("Acme A/S",))

    if not con.execute("SELECT 1 FROM users").fetchone():
        phm = con.execute("SELECT id FROM company WHERE name=?", (PHM_COMPANY_NAME,)).fetchone()
        admin = create_user(con, UserIn(
            email=f"admin@{DOMAIN}", first_name="Admin", last_name="Bruger",
            role="ADMIN", company_id=phm["id"] if phm else None,
        ))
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
    token = jwt.encode(
        {"sub": str(user["id"]), "v": user["token_version"],
         "exp": datetime.now(timezone.utc) + timedelta(hours=8)},
        KEYS["jwt"], algorithm="HS256",
    )
    return {
        "token": token, "role": user["role"],
        "first_name": decrypt(user["first_name"]),
        "last_name": decrypt(user["last_name"]),
        "user_id": user["id"],
    }


@app.post("/api/me/password")
def change_password(body: PasswordChange, user=Depends(current_user)):
    if not verify(body.old, user["password_hash"]):
        raise HTTPException(400, "Forkert nuværende kodeord")
    with db() as con:
        con.execute(
            "UPDATE users SET password_hash=?, token_version=token_version+1 WHERE id=?",
            (ph.hash(body.new), user["id"]),
        )
    return {"ok": True}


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
            item = user_to_dict(r, r["company_name"], r["job_title_name"])
            if q:
                needle = q.lower()
                blob = f"{item['email']} {item['first_name']} {item['last_name']} {item.get('company_name') or ''} {item.get('job_title') or ''}".lower()
                if needle not in blob:
                    continue
            result.append(item)
    return result


@app.post("/api/admin/users")
def add_user(body: UserIn, actor=Depends(admin_or_super)):
    with db() as con:
        if actor["role"] == "SUPER":
            if body.role.upper() == "ADMIN":
                raise HTTPException(403, "Superbruger kan ikke oprette admin")
            if not is_phm_user(con, actor):
                body.company_id = actor["company_id"]
        return create_user(con, body)


@app.put("/api/admin/users/{user_id}")
def edit_user(user_id: int, body: UserIn, actor=Depends(admin_or_super)):
    email = clean_email(body.email)
    role = clean_role(body.role)
    first_name = body.first_name.strip()
    last_name = (body.last_name or "").strip()
    if not first_name:
        raise HTTPException(400, "Fornavn er påkrævet")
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
                 role, int(body.is_active), company_id, body.job_title_id, body.phone, user_id))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Emailen er i brug")
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/reset-password")
def reset_password(user_id: int, body: ResetPasswordIn | None = None, actor=Depends(admin_or_super)):
    password = body.password if body and body.password else secrets.token_urlsafe(12)
    with db() as con:
        target = con.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "Bruger findes ikke")
        if not can_manage_user(actor, target["company_id"], con):
            raise HTTPException(403, "Ingen adgang")
        con.execute(
            "UPDATE users SET password_hash=?, token_version=token_version+1 WHERE id=?",
            (ph.hash(password), user_id),
        )
    return {"password": password}


@app.post("/api/admin/upload")
def upload(file: UploadFile, actor=Depends(admin_or_super)):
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
    with db() as con:
        company_id = body.company_id
        if actor["role"] == "SUPER" and not is_phm_user(con, actor):
            company_id = actor["company_id"]
        cur = con.execute(
            "INSERT INTO user_group (name, company_id, created_by, created_at) VALUES (?,?,?,?)",
            (body.name.strip(), company_id, actor["id"], now_iso()),
        )
        group_id = cur.lastrowid
        for uid in body.user_ids:
            con.execute("INSERT OR IGNORE INTO user_group_member (group_id, user_id) VALUES (?,?)", (group_id, uid))
        return {"id": group_id, "name": body.name.strip()}


@app.post("/api/admin/surveys")
def create_survey(body: SurveyIn, actor=Depends(admin_or_super)):
    start = body.start_date or now_iso()
    with db() as con:
        cur = con.execute(
            """INSERT INTO survey (name, start_date, end_date, is_active, created_by, company_id)
               VALUES (?,?,?,?,?,?)""",
            (body.name.strip(), start, body.end_date, int(body.is_active), actor["id"],
             body.company_id if actor["role"] == "ADMIN" else actor["company_id"]),
        )
        return {"id": cur.lastrowid, "name": body.name.strip(), "start_date": start, "end_date": body.end_date}


@app.get("/api/surveys")
def list_surveys(user=Depends(current_user)):
    now = datetime.now(timezone.utc)
    with db() as con:
        if user["role"] in ("ADMIN", "SUPER"):
            rows = con.execute(
                "SELECT id, name, start_date, end_date, is_active FROM survey ORDER BY id DESC"
            ).fetchall()
            return [dict(r) for r in rows]
        rows = con.execute("""
            SELECT s.id, s.name, s.start_date, s.end_date, s.is_active,
                   sa.status, sa.id AS assignment_id
            FROM survey s JOIN survey_assignment sa ON sa.survey_id = s.id
            WHERE sa.user_id = ? AND s.is_active = 1 ORDER BY s.id DESC
        """, (user["id"],)).fetchall()
        result = []
        for r in rows:
            start, end = parse_dt(r["start_date"]), parse_dt(r["end_date"])
            if start and start > now:
                continue
            if end and end < now:
                continue
            result.append(dict(r))
        return result


@app.get("/api/surveys/{survey_id}")
def get_survey(survey_id: int, user=Depends(current_user)):
    with db() as con:
        survey = con.execute(
            "SELECT id, name, start_date, end_date, is_active FROM survey WHERE id=?",
            (survey_id,),
        ).fetchone()
        if not survey:
            raise HTTPException(404, "Survey findes ikke")
        if user["role"] not in ("ADMIN", "SUPER"):
            assigned = con.execute(
                "SELECT id FROM survey_assignment WHERE survey_id=? AND user_id=?",
                (survey_id, user["id"]),
            ).fetchone()
            if not assigned:
                raise HTTPException(403, "Du er ikke tildelt dette survey")
            now = datetime.now(timezone.utc)
            end, start = parse_dt(survey["end_date"]), parse_dt(survey["start_date"])
            if start and start > now:
                raise HTTPException(403, "Survey er ikke startet endnu")
            if end and end < now:
                raise HTTPException(403, "Deadline er overskredet")
        questions = con.execute("""
            SELECT q.id, q.question_text, q.display_order, q.is_required, qt.type_name AS question_type
            FROM question q JOIN question_type qt ON qt.id = q.question_type_id
            WHERE q.survey_id = ? ORDER BY q.display_order
        """, (survey_id,)).fetchall()
    return {**dict(survey), "questions": [dict(q) for q in questions]}


@app.get("/api/question-types")
def list_question_types(user=Depends(current_user)):
    with db() as con:
        rows = con.execute("SELECT id, type_name FROM question_type ORDER BY id").fetchall()
    return [dict(r) for r in rows]


@app.post("/api/admin/surveys/{survey_id}/questions")
def add_question(survey_id: int, body: QuestionIn, _=Depends(admin_or_super)):
    with db() as con:
        if not con.execute("SELECT id FROM survey WHERE id=?", (survey_id,)).fetchone():
            raise HTTPException(404, "Survey findes ikke")
        assigned = con.execute(
            "SELECT COUNT(*) AS c FROM survey_assignment WHERE survey_id=?", (survey_id,)
        ).fetchone()["c"]
        if assigned > 0:
            raise HTTPException(400, "Survey er allerede tildelt. Tilbagekald det først (kun admin).")
        if not con.execute("SELECT id FROM question_type WHERE id=?", (body.question_type_id,)).fetchone():
            raise HTTPException(400, "Ugyldig question_type_id")
        existing = con.execute(
            "SELECT id FROM question WHERE survey_id=? AND display_order=?",
            (survey_id, body.display_order),
        ).fetchone()
        if existing:
            con.execute(
                "UPDATE question SET question_type_id=?, question_text=?, is_required=? WHERE id=?",
                (body.question_type_id, body.question_text.strip(), int(body.is_required), existing["id"]),
            )
            return {"id": existing["id"], "updated": True}
        cur = con.execute(
            """INSERT INTO question (survey_id, question_type_id, question_text, display_order, is_required)
               VALUES (?,?,?,?,?)""",
            (survey_id, body.question_type_id, body.question_text.strip(),
             body.display_order, int(body.is_required)),
        )
        return {"id": cur.lastrowid, "updated": False}


@app.delete("/api/admin/questions/{question_id}")
def delete_question(question_id: int, _=Depends(admin_or_super)):
    with db() as con:
        row = con.execute("SELECT id, survey_id FROM question WHERE id=?", (question_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Spørgsmål findes ikke")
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
def create_assignments(body: AssignmentIn, actor=Depends(admin_or_super)):
    with db() as con:
        if not con.execute("SELECT id FROM survey WHERE id=?", (body.survey_id,)).fetchone():
            raise HTTPException(404, "Survey findes ikke")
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
        created = []
        for user_id in user_ids:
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
    return {"created": created, "count": len(created)}


@app.get("/api/admin/surveys/{survey_id}/status")
def survey_status(survey_id: int, actor=Depends(admin_or_super)):
    with db() as con:
        rows = con.execute("""
            SELECT sa.id AS assignment_id, sa.status, sa.assigned_date, sa.completed_date,
                   u.id AS user_id, u.first_name, u.last_name, u.email
            FROM survey_assignment sa JOIN users u ON u.id = sa.user_id
            WHERE sa.survey_id = ? ORDER BY sa.status, u.id
        """, (survey_id,)).fetchall()
    return [{
        "assignment_id": r["assignment_id"], "user_id": r["user_id"],
        "name": f"{decrypt(r['first_name'])} {decrypt(r['last_name'])}".strip(),
        "email": decrypt(r["email"]), "status": r["status"],
        "assigned_date": r["assigned_date"], "completed_date": r["completed_date"],
    } for r in rows]


@app.post("/api/admin/surveys/{survey_id}/recall")
def recall_survey(survey_id: int, _=Depends(admin_user)):
    with db() as con:
        survey = con.execute("SELECT * FROM survey WHERE id=?", (survey_id,)).fetchone()
        if not survey:
            raise HTTPException(404, "Survey findes ikke")
        end = parse_dt(survey["end_date"])
        if end and end < datetime.now(timezone.utc):
            raise HTTPException(400, "Kan ikke tilbagekalde efter deadline")
        total = con.execute(
            "SELECT COUNT(*) AS c FROM survey_assignment WHERE survey_id=?", (survey_id,)
        ).fetchone()["c"]
        completed = con.execute(
            "SELECT COUNT(*) AS c FROM survey_assignment WHERE survey_id=? AND status='COMPLETED'",
            (survey_id,),
        ).fetchone()["c"]
        if total > 0 and (completed / total) * 100 >= RECALL_MAX_COMPLETED_PERCENT:
            raise HTTPException(400, f"Kan ikke tilbagekalde: for mange har svaret (grænse {RECALL_MAX_COMPLETED_PERCENT}%)")
        con.execute("""DELETE FROM answer WHERE assignment_id IN (
            SELECT id FROM survey_assignment WHERE survey_id=?)""", (survey_id,))
        cur = con.execute("DELETE FROM survey_assignment WHERE survey_id=?", (survey_id,))
        return {"ok": True, "deleted_assignments": cur.rowcount}


@app.post("/api/assignments/{assignment_id}/submit")
def submit_answers(assignment_id: int, body: SubmitAnswersIn, user=Depends(current_user)):
    with db() as con:
        assignment = con.execute("SELECT * FROM survey_assignment WHERE id=?", (assignment_id,)).fetchone()
        if not assignment:
            raise HTTPException(404, "Assignment findes ikke")
        if assignment["user_id"] != user["id"] and user["role"] != "ADMIN":
            raise HTTPException(403, "Du må ikke besvare denne assignment")
        if assignment["status"] == "COMPLETED":
            raise HTTPException(400, "Allerede besvaret")
        survey = con.execute("SELECT end_date FROM survey WHERE id=?", (assignment["survey_id"],)).fetchone()
        end = parse_dt(survey["end_date"]) if survey else None
        if end and end < datetime.now(timezone.utc):
            raise HTTPException(400, "Deadline er overskredet")
        for a in body.answers:
            con.execute("DELETE FROM answer WHERE assignment_id=? AND question_id=?", (assignment_id, a.question_id))
            con.execute(
                "INSERT INTO answer (assignment_id, question_id, answer_value, answer_date) VALUES (?,?,?,?)",
                (assignment_id, a.question_id, a.answer_value, now_iso()),
            )
        con.execute(
            "UPDATE survey_assignment SET status='COMPLETED', completed_date=? WHERE id=?",
            (now_iso(), assignment_id),
        )
    return {"ok": True, "status": "COMPLETED"}