from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import wraps
import os
import secrets
import sqlite3
from pathlib import Path

from flask import Flask, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-change-me")

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "duties.db"


@dataclass
class DutyRecord:
    id: int
    number_of_prompts_processed: int
    days_of_duties: int
    feedback: str
    reporting: str
    user_id: int | None
    owner_username: str | None


@dataclass
class User:
    id: int
    username: str
    role: str


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin', 'user'))
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS duty_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                number_of_prompts_processed INTEGER NOT NULL,
                days_of_duties INTEGER NOT NULL,
                feedback TEXT NOT NULL DEFAULT '',
                reporting TEXT NOT NULL DEFAULT '',
                user_id INTEGER,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
            """
        )

        existing_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(duty_records)").fetchall()
        }
        if "feedback" not in existing_columns:
            conn.execute(
                "ALTER TABLE duty_records ADD COLUMN feedback TEXT NOT NULL DEFAULT ''"
            )
        if "reporting" not in existing_columns:
            conn.execute(
                "ALTER TABLE duty_records ADD COLUMN reporting TEXT NOT NULL DEFAULT ''"
            )
        if "user_id" not in existing_columns:
            conn.execute("ALTER TABLE duty_records ADD COLUMN user_id INTEGER")

        # Seed fixed RBAC users.
        admin_exists = conn.execute(
            "SELECT 1 FROM users WHERE username = 'admin' LIMIT 1"
        ).fetchone()
        if not admin_exists:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role)
                VALUES (?, ?, 'admin')
                """,
                ("admin", generate_password_hash("admin123")),
            )

        viewer_exists = conn.execute(
            "SELECT 1 FROM users WHERE username = 'viewer' LIMIT 1"
        ).fetchone()
        if not viewer_exists:
            # Stored as `user` role due to existing table constraint;
            # app-level RBAC treats this as viewer/read-only.
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role)
                VALUES (?, ?, 'user')
                """,
                ("viewer", generate_password_hash("viewer123")),
            )


def create_db_session(user_id: int, ttl_hours: int = 24) -> str:
    session_id = secrets.token_urlsafe(32)
    created_at = datetime.now(timezone.utc)
    expires_at = created_at + timedelta(hours=ttl_hours)

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO user_sessions (session_id, user_id, created_at, expires_at, is_active)
            VALUES (?, ?, ?, ?, 1)
            """,
            (session_id, user_id, created_at.isoformat(), expires_at.isoformat()),
        )

    return session_id


def deactivate_db_session(session_id: str) -> None:
    with get_connection() as conn:
        conn.execute(
            """
            UPDATE user_sessions
            SET is_active = 0
            WHERE session_id = ?
            """,
            (session_id,),
        )


def find_user_by_session_id(session_id: str):
    now_iso = utc_now_iso()
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT u.id, u.username, u.role
            FROM user_sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.session_id = ?
              AND s.is_active = 1
              AND s.expires_at > ?
            LIMIT 1
            """,
            (session_id, now_iso),
        ).fetchone()

    if row is None:
        return None

    user_dict = dict(row)
    user_dict["role"] = normalize_role(user_dict["role"])
    return user_dict


def find_session_by_session_id(session_id: str):
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT id, session_id, user_id, created_at, expires_at, is_active
            FROM user_sessions
            WHERE session_id = ?
            LIMIT 1
            """,
            (session_id,),
        ).fetchone()

    if row is None:
        return None

    return dict(row)


def normalize_role(role: str) -> str:
    # Existing DB may store non-admin accounts as `user`.
    return "viewer" if role != "admin" else "admin"


def find_user_by_username(username: str):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    if row is None:
        return None

    user_dict = dict(row)
    user_dict["role"] = normalize_role(user_dict["role"])
    return user_dict


def find_user_by_id(user_id: int):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, username, role FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()

    if row is None:
        return None

    user_dict = dict(row)
    user_dict["role"] = normalize_role(user_dict["role"])
    return user_dict


def insert_record(
    number_of_prompts_processed: int,
    days_of_duties: int,
    feedback: str,
    reporting: str,
    user_id: int,
) -> None:
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO duty_records (
                number_of_prompts_processed,
                days_of_duties,
                feedback,
                reporting,
                user_id
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (number_of_prompts_processed, days_of_duties, feedback, reporting, user_id),
        )


def update_record(
    record_id: int,
    number_of_prompts_processed: int,
    days_of_duties: int,
    feedback: str,
    reporting: str,
) -> None:
    with get_connection() as conn:
        conn.execute(
            """
            UPDATE duty_records
            SET number_of_prompts_processed = ?,
                days_of_duties = ?,
                feedback = ?,
                reporting = ?
            WHERE id = ?
            """,
            (
                number_of_prompts_processed,
                days_of_duties,
                feedback,
                reporting,
                record_id,
            ),
        )


def fetch_record_by_id(record_id: int):
    with get_connection() as conn:
        return conn.execute(
            """
            SELECT r.id, r.number_of_prompts_processed, r.days_of_duties,
                   r.feedback, r.reporting, r.user_id, u.username AS owner_username
            FROM duty_records r
            LEFT JOIN users u ON u.id = r.user_id
            WHERE r.id = ?
            """,
            (record_id,),
        ).fetchone()


def fetch_records_for_user(user: User) -> list[DutyRecord]:
    # Viewer is read-only but can still read data.
    query = """
        SELECT r.id, r.number_of_prompts_processed, r.days_of_duties,
               r.feedback, r.reporting, r.user_id, u.username AS owner_username
        FROM duty_records r
        LEFT JOIN users u ON u.id = r.user_id
        ORDER BY r.id DESC
    """

    with get_connection() as conn:
        rows = conn.execute(query).fetchall()

    return [
        DutyRecord(
            id=row["id"],
            number_of_prompts_processed=row["number_of_prompts_processed"],
            days_of_duties=row["days_of_duties"],
            feedback=row["feedback"],
            reporting=row["reporting"],
            user_id=row["user_id"],
            owner_username=row["owner_username"],
        )
        for row in rows
    ]


def fetch_all_users() -> list[User]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id, username, role FROM users ORDER BY username"
        ).fetchall()

    return [
        User(id=row["id"], username=row["username"], role=normalize_role(row["role"]))
        for row in rows
    ]


def login_required(view_func):
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapped


def role_required(*allowed_roles):
    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            if g.user.role not in allowed_roles:
                return render_template("forbidden.html"), 403
            return view_func(*args, **kwargs)

        return wrapped

    return decorator


@app.before_request
def load_logged_in_user() -> None:
    session_id = session.get("session_id")
    g.user = None
    if session_id is not None:
        row = find_user_by_session_id(session_id)
        if row:
            g.user = User(id=row["id"], username=row["username"], role=row["role"])
        else:
            session.clear()


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("index"))

    error_message = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user_row = find_user_by_username(username)
        if not user_row or not check_password_hash(user_row["password_hash"], password):
            error_message = "Invalid username or password."
        else:
            session.clear()
            session["session_id"] = create_db_session(user_row["id"])
            return redirect(url_for("index"))

    return render_template("login.html", error_message=error_message)


@app.route("/logout")
@login_required
def logout():
    session_id = session.get("session_id")
    if session_id:
        deactivate_db_session(session_id)
    session.clear()
    return redirect(url_for("login"))


@app.route("/", methods=["GET", "POST"])
@login_required
def index():
    error_message = None
    session_info = None
    current_session_id = session.get("session_id")
    if current_session_id:
        session_info = find_session_by_session_id(current_session_id)

    if request.method == "POST":
        if g.user.role != "admin":
            return render_template("forbidden.html"), 403

        try:
            prompts = int(request.form.get("number_of_prompts_processed", "").strip())
            days = int(request.form.get("days_of_duties", "").strip())
            feedback = request.form.get("feedback", "").strip()
            reporting = request.form.get("reporting", "").strip()

            if prompts < 0 or days < 0:
                raise ValueError
            if not feedback or not reporting:
                error_message = "Feedback and reporting are required."
            else:
                insert_record(prompts, days, feedback, reporting, g.user.id)
                return redirect(url_for("index"))
        except ValueError:
            error_message = "Please enter valid non-negative whole numbers."

    records = fetch_records_for_user(g.user)
    return render_template(
        "index.html",
        records=records,
        error_message=error_message,
        user=g.user,
        session_info=session_info,
    )


@app.route("/records/<int:record_id>/edit", methods=["GET", "POST"])
@role_required("admin")
def edit_record(record_id: int):
    row = fetch_record_by_id(record_id)
    if row is None:
        return "Record not found", 404

    error_message = None
    if request.method == "POST":
        try:
            prompts = int(request.form.get("number_of_prompts_processed", "").strip())
            days = int(request.form.get("days_of_duties", "").strip())
            feedback = request.form.get("feedback", "").strip()
            reporting = request.form.get("reporting", "").strip()

            if prompts < 0 or days < 0:
                raise ValueError
            if not feedback or not reporting:
                error_message = "Feedback and reporting are required."
            else:
                update_record(record_id, prompts, days, feedback, reporting)
                return redirect(url_for("index"))
        except ValueError:
            error_message = "Please enter valid non-negative whole numbers."

    record = DutyRecord(
        id=row["id"],
        number_of_prompts_processed=row["number_of_prompts_processed"],
        days_of_duties=row["days_of_duties"],
        feedback=row["feedback"],
        reporting=row["reporting"],
        user_id=row["user_id"],
        owner_username=row["owner_username"],
    )
    session_info = None
    current_session_id = session.get("session_id")
    if current_session_id:
        session_info = find_session_by_session_id(current_session_id)

    return render_template(
        "edit_record.html",
        record=record,
        error_message=error_message,
        user=g.user,
        session_info=session_info,
    )


@app.route("/admin/users")
@role_required("admin")
def admin_users():
    users = fetch_all_users()
    session_info = None
    current_session_id = session.get("session_id")
    if current_session_id:
        session_info = find_session_by_session_id(current_session_id)

    return render_template(
        "admin_users.html",
        users=users,
        user=g.user,
        session_info=session_info,
    )


# Initialize schema at import time so it works with both:
# 1) `python msteams.py`
# 2) `flask run`
init_db()


if __name__ == "__main__":
    app.run(debug=True)
