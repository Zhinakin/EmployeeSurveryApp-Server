<<<<<<< HEAD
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
    # ========== USERS (beholdt + udvidet) ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            email_hash TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            token_version INTEGER NOT NULL DEFAULT 0,
            company_id INTEGER,
            job_title TEXT,
            phone TEXT,
            created_at TEXT
        )
    """)

    # ========== COMPANY ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS company (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            cvr TEXT,
            is_active INTEGER NOT NULL DEFAULT 1
        )
    """)

    # ========== SURVEY YEAR ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS survey_year (
            id INTEGER PRIMARY KEY,
            year_number INTEGER NOT NULL UNIQUE
        )
    """)

    # ========== SURVEY ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS survey (
            id INTEGER PRIMARY KEY,
            survey_year_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            start_date TEXT,
            end_date TEXT,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_by INTEGER,
            FOREIGN KEY (survey_year_id) REFERENCES survey_year(id),
            FOREIGN KEY (created_by) REFERENCES users(id)
        )
    """)

    # ========== QUESTION TYPE ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS question_type (
            id INTEGER PRIMARY KEY,
            type_name TEXT NOT NULL UNIQUE
        )
    """)

    # ========== QUESTION ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS question (
            id INTEGER PRIMARY KEY,
            survey_id INTEGER NOT NULL,
            question_type_id INTEGER NOT NULL,
            question_text TEXT NOT NULL,
            display_order INTEGER NOT NULL,
            is_required INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY (survey_id) REFERENCES survey(id),
            FOREIGN KEY (question_type_id) REFERENCES question_type(id)
        )
    """)

    # ========== QUESTION OPTION ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS question_option (
            id INTEGER PRIMARY KEY,
            question_id INTEGER NOT NULL,
            option_text TEXT NOT NULL,
            display_order INTEGER NOT NULL,
            FOREIGN KEY (question_id) REFERENCES question(id)
        )
    """)

    # ========== SURVEY ASSIGNMENT ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS survey_assignment (
            id INTEGER PRIMARY KEY,
            survey_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            assigned_date TEXT NOT NULL,
            completed_date TEXT,
            status TEXT NOT NULL DEFAULT 'PENDING',
            FOREIGN KEY (survey_id) REFERENCES survey(id),
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # ========== ANSWER ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS answer (
            id INTEGER PRIMARY KEY,
            assignment_id INTEGER NOT NULL,
            question_id INTEGER NOT NULL,
            answer_value TEXT,
            answer_date TEXT NOT NULL,
            FOREIGN KEY (assignment_id) REFERENCES survey_assignment(id),
            FOREIGN KEY (question_id) REFERENCES question(id)
        )
    """)

    # ========== NOTIFICATION ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS notification (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            type TEXT NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            sent_at TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # ========== FEEDBACK MESSAGE ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS feedback_message (
            id INTEGER PRIMARY KEY,
            from_user_id INTEGER NOT NULL,
            to_user_id INTEGER NOT NULL,
            survey_id INTEGER,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (from_user_id) REFERENCES users(id),
            FOREIGN KEY (to_user_id) REFERENCES users(id),
            FOREIGN KEY (survey_id) REFERENCES survey(id)
        )
    """)

    # ========== AUDIT LOG ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            action TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # ========== PASSWORD RESET TOKEN ==========
    con.execute("""
        CREATE TABLE IF NOT EXISTS password_reset_token (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            token TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # ========== STARTER DATA ==========
    # Opret standard question types hvis de ikke findes
    for t in ("RATING", "YES_NO", "TEXT", "MULTIPLE_CHOICE"):
        con.execute("INSERT OR IGNORE INTO question_type (type_name) VALUES (?)", (t,))

    # Opret første admin hvis ingen brugere findes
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

# ============================================
# SURVEY ENDPOINTS
# ============================================

class SurveyYearIn(BaseModel):
    year_number: int

class SurveyIn(BaseModel):
    survey_year_id: int
    name: str
    start_date: str | None = None
    end_date: str | None = None
    is_active: bool = True

class QuestionIn(BaseModel):
    question_type_id: int
    question_text: str
    display_order: int = 1
    is_required: bool = True

class AssignmentIn(BaseModel):
    survey_id: int
    user_ids: list[int]

class AnswerIn(BaseModel):
    question_id: int
    answer_value: str | None = None

class SubmitAnswersIn(BaseModel):
    assignment_id: int
    answers: list[AnswerIn]


# --- Survey Year ---

@app.post("/api/admin/survey-years")
def create_survey_year(body: SurveyYearIn, _=Depends(admin_user)):
    with db() as con:
        try:
            cur = con.execute(
                "INSERT INTO survey_year (year_number) VALUES (?)",
                (body.year_number,)
            )
            return {"id": cur.lastrowid, "year_number": body.year_number}
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Året findes allerede")


@app.get("/api/survey-years")
def list_survey_years(user=Depends(current_user)):
    with db() as con:
        rows = con.execute(
            "SELECT id, year_number FROM survey_year ORDER BY year_number DESC"
        ).fetchall()
    return [dict(r) for r in rows]


# --- Survey ---

@app.post("/api/admin/surveys")
def create_survey(body: SurveyIn, admin=Depends(admin_user)):
    with db() as con:
        year = con.execute(
            "SELECT id FROM survey_year WHERE id=?", (body.survey_year_id,)
        ).fetchone()
        if not year:
            raise HTTPException(404, "Survey-år findes ikke")

        cur = con.execute(
            """INSERT INTO survey
               (survey_year_id, name, start_date, end_date, is_active, created_by)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (body.survey_year_id, body.name.strip(), body.start_date,
             body.end_date, int(body.is_active), admin["id"])
        )
        return {"id": cur.lastrowid, "name": body.name}


@app.get("/api/surveys")
def list_surveys(user=Depends(current_user)):
    with db() as con:
        if user["role"] == "ADMIN":
            rows = con.execute("""
                SELECT s.id, s.name, s.start_date, s.end_date, s.is_active,
                       sy.year_number
                FROM survey s
                JOIN survey_year sy ON sy.id = s.survey_year_id
                ORDER BY sy.year_number DESC, s.id DESC
            """).fetchall()
        else:
            rows = con.execute("""
                SELECT s.id, s.name, s.start_date, s.end_date, s.is_active,
                       sy.year_number, sa.status, sa.id as assignment_id
                FROM survey s
                JOIN survey_year sy ON sy.id = s.survey_year_id
                JOIN survey_assignment sa ON sa.survey_id = s.id
                WHERE sa.user_id = ?
                ORDER BY sy.year_number DESC, s.id DESC
            """, (user["id"],)).fetchall()
    return [dict(r) for r in rows]


@app.get("/api/surveys/{survey_id}")
def get_survey(survey_id: int, user=Depends(current_user)):
    with db() as con:
        survey = con.execute("""
            SELECT s.id, s.name, s.start_date, s.end_date, s.is_active,
                   sy.year_number
            FROM survey s
            JOIN survey_year sy ON sy.id = s.survey_year_id
            WHERE s.id = ?
        """, (survey_id,)).fetchone()

        if not survey:
            raise HTTPException(404, "Survey findes ikke")

        # Medarbejdere må kun se surveys de er tildelt
        if user["role"] != "ADMIN":
            assigned = con.execute(
                "SELECT id FROM survey_assignment WHERE survey_id=? AND user_id=?",
                (survey_id, user["id"])
            ).fetchone()
            if not assigned:
                raise HTTPException(403, "Du er ikke tildelt dette survey")

        questions = con.execute("""
            SELECT q.id, q.question_text, q.display_order, q.is_required,
                   qt.type_name as question_type
            FROM question q
            JOIN question_type qt ON qt.id = q.question_type_id
            WHERE q.survey_id = ?
            ORDER BY q.display_order
        """, (survey_id,)).fetchall()

    return {
        **dict(survey),
        "questions": [dict(q) for q in questions]
    }


# --- Questions (admin) ---

@app.post("/api/admin/surveys/{survey_id}/questions")
def add_question(survey_id: int, body: QuestionIn, _=Depends(admin_user)):
    with db() as con:
        survey = con.execute("SELECT id FROM survey WHERE id=?", (survey_id,)).fetchone()
        if not survey:
            raise HTTPException(404, "Survey findes ikke")

        qtype = con.execute(
            "SELECT id FROM question_type WHERE id=?", (body.question_type_id,)
        ).fetchone()
        if not qtype:
            raise HTTPException(400, "Ugyldig question_type_id")

        cur = con.execute(
            """INSERT INTO question
               (survey_id, question_type_id, question_text, display_order, is_required)
               VALUES (?, ?, ?, ?, ?)""",
            (survey_id, body.question_type_id, body.question_text.strip(),
             body.display_order, int(body.is_required))
        )
        return {"id": cur.lastrowid}


@app.get("/api/question-types")
def list_question_types(user=Depends(current_user)):
    with db() as con:
        rows = con.execute(
            "SELECT id, type_name FROM question_type ORDER BY id"
        ).fetchall()
    return [dict(r) for r in rows]


# --- Assignments ---

@app.post("/api/admin/assignments")
def create_assignments(body: AssignmentIn, _=Depends(admin_user)):
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).isoformat()

    with db() as con:
        survey = con.execute("SELECT id FROM survey WHERE id=?", (body.survey_id,)).fetchone()
        if not survey:
            raise HTTPException(404, "Survey findes ikke")

        created = []
        for user_id in body.user_ids:
            user = con.execute(
                "SELECT id FROM users WHERE id=? AND is_active=1", (user_id,)
            ).fetchone()
            if not user:
                continue

            # Undgå dubletter
            existing = con.execute(
                "SELECT id FROM survey_assignment WHERE survey_id=? AND user_id=?",
                (body.survey_id, user_id)
            ).fetchone()
            if existing:
                continue

            cur = con.execute(
                """INSERT INTO survey_assignment
                   (survey_id, user_id, assigned_date, status)
                   VALUES (?, ?, ?, 'PENDING')""",
                (body.survey_id, user_id, now)
            )
            created.append({"assignment_id": cur.lastrowid, "user_id": user_id})

    return {"created": created}


@app.get("/api/admin/surveys/{survey_id}/status")
def survey_status(survey_id: int, _=Depends(admin_user)):
    with db() as con:
        rows = con.execute("""
            SELECT sa.id as assignment_id, sa.status, sa.assigned_date, sa.completed_date,
                   u.id as user_id, u.name, u.email
            FROM survey_assignment sa
            JOIN users u ON u.id = sa.user_id
            WHERE sa.survey_id = ?
            ORDER BY sa.status, u.id
        """, (survey_id,)).fetchall()

    result = []
    for r in rows:
        result.append({
            "assignment_id": r["assignment_id"],
            "user_id": r["user_id"],
            "name": decrypt(r["name"]),
            "email": decrypt(r["email"]),
            "status": r["status"],
            "assigned_date": r["assigned_date"],
            "completed_date": r["completed_date"]
        })
    return result


# --- Submit answers (medarbejder) ---

@app.post("/api/assignments/{assignment_id}/submit")
def submit_answers(assignment_id: int, body: SubmitAnswersIn, user=Depends(current_user)):
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).isoformat()

    with db() as con:
        assignment = con.execute(
            "SELECT * FROM survey_assignment WHERE id=?", (assignment_id,)
        ).fetchone()

        if not assignment:
            raise HTTPException(404, "Assignment findes ikke")
        if assignment["user_id"] != user["id"] and user["role"] != "ADMIN":
            raise HTTPException(403, "Du må ikke besvare denne assignment")
        if assignment["status"] == "COMPLETED":
            raise HTTPException(400, "Allerede besvaret")

        for a in body.answers:
            # Slet evt. gammelt svar på samme spørgsmål
            con.execute(
                "DELETE FROM answer WHERE assignment_id=? AND question_id=?",
                (assignment_id, a.question_id)
            )
            con.execute(
                """INSERT INTO answer (assignment_id, question_id, answer_value, answer_date)
                   VALUES (?, ?, ?, ?)""",
                (assignment_id, a.question_id, a.answer_value, now)
            )

        con.execute(
            """UPDATE survey_assignment
               SET status='COMPLETED', completed_date=?
               WHERE id=?""",
            (now, assignment_id)
        )

    return {"ok": True, "status": "COMPLETED"}
=======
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
>>>>>>> origin/main
