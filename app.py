"""Network Security Log Analyzer - Flask + MS Access (pyodbc). Windows only."""
import os, re, csv, io, random, secrets, hmac, time  # secrets/hmac/time added for login
from datetime import datetime, timedelta
import pyodbc
from flask import Flask, render_template, request, redirect, url_for, flash, Response, session, get_flashed_messages  # session/get_flashed_messages added for login
from werkzeug.security import generate_password_hash, check_password_hash  # added for login (ships with Flask)

app = Flask(__name__)
app.secret_key = "netsec-class-project"

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "security_logs.accdb")
CONN_STR = r"DRIVER={Microsoft Access Driver (*.mdb, *.accdb)};DBQ=" + DB_PATH + ";"

# ---------- Detection rules ----------
SQLI = re.compile(r"('|--|union\s+select|or\s+1=1|drop\s+table)", re.I)
XSS = re.compile(r"<script|onerror=|javascript:", re.I)
TRAVERSAL = re.compile(r"\.\./|etc/passwd", re.I)
FAIL_LIMIT = 5      # failed logins from one IP before we raise an alert
SCAN_LIMIT = 3      # PORT_SCAN events from one IP before we raise an alert
SEVERITY_POINTS = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}


# ---------- Database helpers ----------
def create_database():
    """Create the empty .accdb file the first time the app runs."""
    if not os.path.exists(DB_PATH):
        import win32com.client
        catalog = win32com.client.Dispatch("ADOX.Catalog")
        catalog.Create("Provider=Microsoft.ACE.OLEDB.12.0;Data Source=" + DB_PATH)


def db(sql, params=(), fetch=True):
    """Run one SQL statement and return rows (or None)."""
    conn = pyodbc.connect(CONN_STR)
    cur = conn.cursor()
    cur.execute(sql, params)
    rows = cur.fetchall() if fetch else None
    conn.commit()
    conn.close()
    return rows


def one(sql, params=()):
    return db(sql, params)[0][0]


def init_db():
    create_database()
    tables = {
        "logs": "CREATE TABLE logs (id AUTOINCREMENT PRIMARY KEY, log_time TEXT(30), "
                "ip TEXT(45), event TEXT(40), username TEXT(50), detail TEXT(255), status TEXT(10))",
        "alerts": "CREATE TABLE alerts (id AUTOINCREMENT PRIMARY KEY, ip TEXT(45), "
                  "alert_type TEXT(60), severity TEXT(10), message TEXT(255), created TEXT(30))",
        "blocked": "CREATE TABLE blocked (id AUTOINCREMENT PRIMARY KEY, ip TEXT(45), "
                   "reason TEXT(120), added TEXT(30))",
        # ---- added for login: separate table, never touches logs/alerts/blocked ----
        "app_users": "CREATE TABLE app_users (id AUTOINCREMENT PRIMARY KEY, username TEXT(50), "
                     "password_hash TEXT(255), created TEXT(30), last_login TEXT(30))",
    }
    for name, ddl in tables.items():
        try:
            db("SELECT TOP 1 id FROM " + name)
        except pyodbc.Error:
            db(ddl, fetch=False)
    ensure_admin_user()


# ---------- Log parsing ----------
def parse_line(line):
    """Format: 2026-12-07 10:15:32 | 192.168.1.10 | LOGIN_FAILED | admin | /login | 401"""
    parts = [p.strip() for p in line.split("|")]
    if len(parts) != 6 or not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", parts[1]):
        return None
    return tuple(parts)


def save_logs(text):
    good, bad = 0, 0
    conn = pyodbc.connect(CONN_STR)
    cur = conn.cursor()
    for line in text.splitlines():
        if not line.strip():
            continue
        row = parse_line(line)
        if row:
            cur.execute("INSERT INTO logs (log_time, ip, event, username, detail, status) "
                        "VALUES (?,?,?,?,?,?)", row)
            good += 1
        else:
            bad += 1
    conn.commit()
    conn.close()
    return good, bad


def generate_sample():
    """Build about 100 fake log lines that contain a few attacks."""
    now = datetime.now() - timedelta(hours=3)
    normal = ["192.168.1.10", "192.168.1.22", "192.168.1.35", "10.0.0.5"]
    users = ["admin", "sara", "ali", "guest", "root"]
    lines = []

    def add(ip, event, user, detail, status):
        t = (now + timedelta(seconds=len(lines) * 55)).strftime("%Y-%m-%d %H:%M:%S")
        lines.append(f"{t} | {ip} | {event} | {user} | {detail} | {status}")

    for _ in range(80):
        add(random.choice(normal), random.choice(["LOGIN_SUCCESS", "FILE_ACCESS", "HTTP_REQUEST"]),
            random.choice(users), random.choice(["/home", "/reports", "/files/a.pdf"]), "200")
    for _ in range(9):
        add("203.0.113.45", "LOGIN_FAILED", "admin", "/login", "401")
    add("203.0.113.45", "LOGIN_SUCCESS", "admin", "/login", "200")
    for p in (21, 22, 23, 80, 3389):
        add("198.51.100.7", "PORT_SCAN", "-", f"port {p}", "403")
    add("45.33.32.156", "HTTP_REQUEST", "-", "/search?q=' OR 1=1 --", "500")
    add("45.33.32.156", "HTTP_REQUEST", "-", "/page?x=<script>alert(1)</script>", "400")
    add("45.33.32.156", "HTTP_REQUEST", "-", "/download?f=../../etc/passwd", "403")
    for _ in range(6):
        add("192.168.1.99", "LOGIN_FAILED", "root", "/ssh", "401")
    return "\n".join(sorted(lines))


# ---------- Threat analysis ----------
def analyze():
    """Re-scan every log and rebuild the alerts table."""
    db("DELETE FROM alerts", fetch=False)
    rows = db("SELECT ip, event, detail FROM logs ORDER BY id")
    failed, scans, success, found = {}, {}, set(), []
    for r in rows:
        if r.event == "LOGIN_FAILED":
            failed[r.ip] = failed.get(r.ip, 0) + 1
        elif r.event == "LOGIN_SUCCESS":
            success.add(r.ip)
        elif r.event == "PORT_SCAN":
            scans[r.ip] = scans.get(r.ip, 0) + 1
        text = r.detail or ""
        if SQLI.search(text):
            found.append((r.ip, "SQL Injection", "CRITICAL", "Suspicious SQL in request: " + text))
        if XSS.search(text):
            found.append((r.ip, "Cross-Site Scripting", "HIGH", "Script code in request: " + text))
        if TRAVERSAL.search(text):
            found.append((r.ip, "Path Traversal", "HIGH", "Tried to read system files: " + text))
    for ip, n in failed.items():
        if n >= FAIL_LIMIT:
            found.append((ip, "Brute Force", "HIGH", f"{n} failed logins from this IP"))
            if ip in success:
                found.append((ip, "Account Compromise", "CRITICAL",
                              "Login succeeded after many failures - password may be stolen"))
    for ip, n in scans.items():
        if n >= SCAN_LIMIT:
            found.append((ip, "Port Scan", "MEDIUM", f"{n} ports probed by this IP"))
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    seen = set()
    for ip, kind, sev, msg in found:
        if (ip, kind) in seen:
            continue
        seen.add((ip, kind))
        db("INSERT INTO alerts (ip, alert_type, severity, message, created) VALUES (?,?,?,?,?)",
           (ip, kind, sev, msg[:250], now), fetch=False)
    return len(seen)


def bars(rows, key, color_map=None):
    """Turn query rows into [(label, count, percent)] for the CSS bar charts."""
    top = max([r.total for r in rows] or [1])
    return [(getattr(r, key), r.total, int(r.total * 100 / top)) for r in rows]


# ---------- Login / logout (added) ----------
# Passwords are never stored in plain text: only a salted PBKDF2-SHA256 hash is saved
# in the separate "app_users" table. Existing tables are not touched.
HASH_METHOD = "pbkdf2:sha256"
MAX_ATTEMPTS = 5            # wrong passwords allowed before a short lock-out
LOCK_SECONDS = 120          # lock-out time
DEFAULT_ADMIN_PASSWORD = "Admin@123"   # default first-run login: admin / Admin@123
SESSION_HOURS = 2           # automatic logout after this many hours
FAILED_LOGINS = {}          # (ip, username) -> [count, locked_until]
DUMMY_HASH = generate_password_hash("not-a-real-password", method=HASH_METHOD)


def _load_secret_key():
    """Use NETSEC_SECRET_KEY if set, otherwise a random key saved once in secret.key."""
    key = os.environ.get("NETSEC_SECRET_KEY")
    if key:
        return key
    path = os.path.join(BASE, "secret.key")
    if os.path.exists(path):
        with open(path) as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(path, "w") as f:
        f.write(key)
    return key


# overrides the fixed key above so session cookies cannot be forged
app.secret_key = _load_secret_key()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_HOURS))


def get_user(username):
    rows = db("SELECT id, username, password_hash FROM app_users WHERE username=?", (username,))
    return rows[0] if rows else None


def add_user(username, password):
    """Create a user (or return False if the name already exists)."""
    if get_user(username):
        return False
    db("INSERT INTO app_users (username, password_hash, created) VALUES (?,?,?)",
       (username, generate_password_hash(password, method=HASH_METHOD),
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")), fetch=False)
    return True


def set_password(username, password):
    db("UPDATE app_users SET password_hash=? WHERE username=?",
       (generate_password_hash(password, method=HASH_METHOD), username), fetch=False)


def ensure_admin_user():
    """First run only: create the default login  admin / Admin@123  (change it after logging in
    with:  python manage_users.py passwd admin).  NETSEC_ADMIN_PASSWORD overrides the password."""
    if one("SELECT COUNT(*) FROM app_users") > 0:
        return
    password = os.environ.get("NETSEC_ADMIN_PASSWORD") or DEFAULT_ADMIN_PASSWORD
    add_user("admin", password)
    print("\n" + "=" * 60)
    print(" FIRST RUN - database and login account created")
    print("   Username : admin")
    print("   Password : " + (password if password == DEFAULT_ADMIN_PASSWORD else "(your NETSEC_ADMIN_PASSWORD)"))
    print(" Change it with:  python manage_users.py passwd admin")
    print("=" * 60 + "\n")


def safe_next(target):
    """Only allow redirects to a page inside this site."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return None


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


def csrf_ok():
    return hmac.compare_digest(request.form.get("csrf_token", ""), session.get("csrf_token", ""))


@app.before_request
def require_login():
    """Every page except the login page and static files needs a signed-in user."""
    if request.endpoint in (None, "login", "static") or session.get("user"):
        return None
    nxt = request.full_path.rstrip("?") if request.method == "GET" else None
    return redirect(url_for("login", next=nxt))


@app.after_request
def no_cache(resp):
    """Stop the browser Back button from showing private pages after logout."""
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user"):
        return redirect(url_for("dashboard"))
    nxt = safe_next(request.values.get("next"))
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:50]
        password = request.form.get("password", "")[:200]
        key = (request.remote_addr, username.lower())
        count, locked_until = FAILED_LOGINS.get(key, [0, 0])
        if not csrf_ok():
            error = "Session expired. Please try again."
        elif locked_until > time.time():
            error = f"Too many failed attempts. Try again in {int(locked_until - time.time()) + 1} seconds."
        else:
            user = get_user(username) if username else None
            ok = check_password_hash(user.password_hash if user else DUMMY_HASH, password)
            if user and ok:
                FAILED_LOGINS.pop(key, None)
                session.clear()                      # new session on login
                session.permanent = True
                session["user"] = user.username
                csrf_token()
                db("UPDATE app_users SET last_login=? WHERE id=?",
                   (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), user.id), fetch=False)
                return redirect(nxt or url_for("dashboard"))
            count += 1
            FAILED_LOGINS[key] = [count, time.time() + LOCK_SECONDS if count >= MAX_ATTEMPTS else 0]
            if count >= MAX_ATTEMPTS:
                FAILED_LOGINS[key][0] = 0
            error = "Invalid username or password."
    return render_template("login.html", error=error, next=nxt, csrf_token=csrf_token(),
                           info=get_flashed_messages())


@app.route("/logout", methods=["POST"])
def logout():
    if csrf_ok():
        session.clear()
        flash("You have been logged out.", "ok")
    return redirect(url_for("login"))


# ---------- Pages ----------
@app.route("/")
def dashboard():
    total = one("SELECT COUNT(*) FROM logs")
    alerts_n = one("SELECT COUNT(*) FROM alerts")
    stats = {
        "total": total,
        "failed": one("SELECT COUNT(*) FROM logs WHERE event='LOGIN_FAILED'"),
        "alerts": alerts_n,
        "blocked": one("SELECT COUNT(*) FROM blocked"),
        "ips": len({r.ip for r in db("SELECT ip FROM logs")}),
    }
    sev = db("SELECT severity, COUNT(*) AS total FROM alerts GROUP BY severity")
    score = min(100, sum(SEVERITY_POINTS.get(r.severity, 0) * r.total for r in sev) * 3)
    level = "Safe" if score < 25 else "Warning" if score < 60 else "Danger"
    top_ips = db("SELECT TOP 5 ip, COUNT(*) AS total FROM logs GROUP BY ip ORDER BY COUNT(*) DESC")
    events = db("SELECT event, COUNT(*) AS total FROM logs GROUP BY event ORDER BY COUNT(*) DESC")
    recent = db("SELECT TOP 5 * FROM alerts ORDER BY id DESC")
    return render_template("dashboard.html", stats=stats, score=score, level=level,
                           top_ips=bars(top_ips, "ip"), events=bars(events, "event"),
                           sev=bars(sev, "severity"), recent=recent, page="dashboard")


@app.route("/logs")
def logs():
    q = request.args.get("q", "").strip()
    event = request.args.get("event", "")
    sql, params = "SELECT TOP 200 * FROM logs WHERE 1=1", []
    if q:
        sql += " AND (ip LIKE ? OR username LIKE ? OR detail LIKE ?)"
        params += ["%" + q + "%"] * 3
    if event:
        sql += " AND event=?"
        params.append(event)
    rows = db(sql + " ORDER BY id DESC", params)
    types = [r.event for r in db("SELECT DISTINCT event FROM logs")]
    blocked = {r.ip for r in db("SELECT ip FROM blocked")}
    return render_template("logs.html", rows=rows, q=q, event=event, types=types,
                           blocked=blocked, page="logs")


@app.route("/alerts")
def alerts():
    order = "IIF(severity='CRITICAL',1,IIF(severity='HIGH',2,3))"
    rows = db("SELECT * FROM alerts ORDER BY " + order + ", id")
    blocked = {r.ip for r in db("SELECT ip FROM blocked")}
    return render_template("alerts.html", rows=rows, blocked=blocked, page="alerts")


@app.route("/blocklist")
def blocklist():
    return render_template("blocklist.html", rows=db("SELECT * FROM blocked ORDER BY id DESC"),
                           page="blocklist")


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "POST":
        text = request.form.get("pasted", "")
        file = request.files.get("logfile")
        if file and file.filename:
            text += "\n" + file.read().decode("utf-8", errors="ignore")
        good, bad = save_logs(text)
        found = analyze()
        flash(f"Imported {good} log lines ({bad} skipped). {found} threats detected.", "ok")
        return redirect(url_for("dashboard"))
    return render_template("upload.html", page="upload")


@app.route("/sample")
def sample():
    good, _ = save_logs(generate_sample())
    found = analyze()
    flash(f"Loaded {good} sample log lines. {found} threats detected.", "ok")
    return redirect(url_for("dashboard"))


@app.route("/block", methods=["POST"])
def block():
    ip = request.form["ip"]
    if one("SELECT COUNT(*) FROM blocked WHERE ip=?", (ip,)) == 0:
        db("INSERT INTO blocked (ip, reason, added) VALUES (?,?,?)",
           (ip, request.form.get("reason", "Suspicious activity"),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")), fetch=False)
        flash(f"{ip} added to the block list.", "ok")
    return redirect(request.referrer or url_for("blocklist"))


@app.route("/unblock/<int:item_id>")
def unblock(item_id):
    db("DELETE FROM blocked WHERE id=?", (item_id,), fetch=False)
    flash("IP removed from the block list.", "ok")
    return redirect(url_for("blocklist"))


@app.route("/clear")
def clear():
    for table in ("logs", "alerts"):
        db("DELETE FROM " + table, fetch=False)
    flash("All logs and alerts were deleted.", "ok")
    return redirect(url_for("dashboard"))


@app.route("/export")
def export():
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["IP", "Threat", "Severity", "Details", "Time"])
    for r in db("SELECT * FROM alerts"):
        writer.writerow([r.ip, r.alert_type, r.severity, r.message, r.created])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=alerts_report.csv"})


if __name__ == "__main__":
    init_db()
    # host 0.0.0.0 lets other computers (and ngrok) reach the app
    app.run(host="0.0.0.0", port=5000, debug=True)
