"""Login with hashed passwords, CSRF token and temporary lockout."""
import secrets, sqlite3, time
from datetime import timedelta
from flask import Blueprint, redirect, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

bp = Blueprint("auth", __name__)
DB = "ids.db"
MAX_TRIES, LOCK_SECONDS = 5, 60
failures = {}  # ip -> (count, time of last failure)
DUMMY = generate_password_hash(secrets.token_hex(16))

def query(sql, args=()):
    con = sqlite3.connect(DB)
    with con:
        con.execute("CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, password TEXT)")
        rows = con.execute(sql, args).fetchall()
    con.close()
    return rows

def add_user(name, password):
    if not 3 <= len(name) <= 30 or len(password) < 8:
        raise ValueError("Use a username of 3-30 characters and a password of 8+ characters.")
    try:
        query("INSERT INTO users VALUES(?,?)", (name, generate_password_hash(password)))
    except sqlite3.IntegrityError:
        raise ValueError("That username is already taken.")

def start_session(name):
    session.clear()
    session.update(user=name, csrf=secrets.token_hex(16))
    session.permanent = True
    return redirect("/")

@bp.before_app_request
def require_login():
    if request.endpoint in ("auth.login", "auth.signup", "static") or "user" in session:
        return
    if request.path.startswith("/api/"):
        return {"error": "Please log in"}, 401
    return redirect("/login")

@bp.route("/login", methods=["GET", "POST"])
def login():
    error, code, name = "", 200, ""
    if request.method == "POST":
        name, ip, now = request.form.get("username", "").strip(), request.remote_addr, time.time()
        count, last = failures.get(ip, (0, 0))
        if now - last >= LOCK_SECONDS:
            count = 0
        if not secrets.compare_digest(request.form.get("csrf", "").encode(), session.get("csrf", "-").encode()):
            error, code = "Session expired. Please try again.", 400
        elif count >= MAX_TRIES:
            error, code = "Too many attempts. Wait a minute and try again.", 429
        else:
            row = query("SELECT password FROM users WHERE name=?", (name,))
            ok = check_password_hash(row[0][0] if row else DUMMY, request.form.get("password", ""))
            if row and ok:
                failures.pop(ip, None)
                return start_session(name)
            failures[ip] = (count + 1, now)
            error, code = "Invalid username or password.", 401
    return page(False, error, name), code

def page(signup, error="", name=""):
    session.setdefault("csrf", secrets.token_hex(16))
    return render_template("login.html", signup=signup, error=error, name=name, csrf=session["csrf"])

@bp.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "GET":
        return page(True)
    f = request.form
    name = f.get("username", "").strip()
    if not secrets.compare_digest(f.get("csrf", "").encode(), session.get("csrf", "-").encode()):
        return page(True, "Session expired. Please try again.", name), 400
    if f.get("password", "") != f.get("confirm", ""):
        return page(True, "Passwords do not match.", name), 400
    try:
        add_user(name, f.get("password", ""))
    except ValueError as e:
        return page(True, str(e), name), 400
    return start_session(name)

@bp.post("/logout")
def logout():
    if request.form.get("csrf") == session.get("csrf"):
        session.clear()
    return redirect("/login")

def init(app):
    app.secret_key = secrets.token_hex(32)
    app.config.update(SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_HTTPONLY=True,
                      PERMANENT_SESSION_LIFETIME=timedelta(minutes=30))
    app.register_blueprint(bp)
