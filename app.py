import os, re, sqlite3, secrets
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.utils import secure_filename

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DATABASE_PATH", os.path.join(APP_DIR, "reactiv.db"))
UPLOAD_DIR = os.environ.get("UPLOAD_DIR", os.path.join(APP_DIR, "uploads"))
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-before-deploying")
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "change-me-now")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            account_type TEXT NOT NULL,
            disable_type TEXT NOT NULL,
            appeal_available TEXT NOT NULL,
            previous_appeal TEXT NOT NULL,
            message TEXT,
            analysis TEXT,
            appeal_draft TEXT,
            status TEXT NOT NULL DEFAULT 'new',
            image_name TEXT,
            created_at TEXT NOT NULL
        )""")
init_db()

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def diagnose(data):
    t = data.get("disable_type", "")
    appeal = data.get("appeal_available", "")
    previous = data.get("previous_appeal", "")
    msg = (data.get("message") or "").lower()
    notes = []
    next_steps = []

    if "hacked" in msg or "هک" in msg:
        notes.append("نشانه‌هایی از مسئله هک در توضیحات دیده می‌شود؛ این پرونده خارج از محدوده این سامانه است.")
        next_steps.append("از مسیر رسمی بازیابی حساب هک‌شده اینستاگرام استفاده شود؛ این سامانه برای پرونده‌های هک طراحی نشده است.")
    elif t == "age":
        notes.append("پرونده احتمالاً به احراز شرط سنی مربوط است.")
        next_steps += ["پیام دقیق اینستاگرام و هر درخواست مدرک سنی بررسی شود.", "فقط از فرایند رسمی تأیید سن استفاده شود."]
    elif t == "intellectual":
        notes.append("پرونده احتمالاً به ادعای مالکیت فکری یا حق نشر مربوط است.")
        next_steps += ["جزئیات اعلان و مرجع گزارش بررسی شود.", "اگر ادعا اشتباه است، فقط از فرایند رسمی اعتراض یا پاسخ به گزارش استفاده شود."]
    elif t == "impersonation":
        notes.append("پرونده احتمالاً به جعل هویت یا تشابه هویتی مربوط است.")
        next_steps += ["مدارک معتبر مالکیت هویت یا برند آماده شود.", "از مسیر رسمی بازبینی متا استفاده شود."]
    elif t == "guidelines":
        notes.append("پرونده احتمالاً به استانداردهای جامعه مربوط است.")
        next_steps += ["محتوای یا فعالیت ذکرشده در اعلان شناسایی شود.", "اگر گزینه بازبینی یا درخواست بررسی در حساب/مرکز پشتیبانی موجود است، از همان مسیر استفاده شود."]
    elif t == "unknown":
        notes.append("نوع محدودیت هنوز مشخص نیست؛ متن کامل اعلان برای تشخیص دقیق لازم است.")
        next_steps += ["اسکرین‌شات کامل پیام و صفحه ورود ذخیره شود.", "مرکز راهنمای رسمی اینستاگرام برای نوع اعلان بررسی شود."]
    else:
        notes.append("نوع محدودیت از اطلاعات واردشده مشخص شده، اما تشخیص قطعی فقط با بررسی اعلان اصلی ممکن است.")
        next_steps.append("متن دقیق پیام اینستاگرام و تاریخ شروع محدودیت ثبت شود.")

    if appeal == "no":
        notes.append("گزینه Appeal در رابط کاربر دیده نمی‌شود.")
        next_steps += ["از مسیرهای رسمی موجود در Instagram Help Center و Meta Support بررسی شود که آیا فرم یا بازبینی جایگزین متناسب با علت پرونده وجود دارد.", "اگر هیچ مسیر رسمی برای این نوع تصمیم ارائه نشده، امکان ثبت اعتراض تضمین‌شده نیست."]
    elif appeal == "yes":
        next_steps.append("در صورت نمایش گزینه Appeal، درخواست از همان رابط رسمی حساب ثبت شود.")
    else:
        next_steps.append("وجود یا نبود گزینه Appeal هنوز تأیید نشده است.")

    if previous == "rejected":
        notes.append("اعتراض قبلی رد شده است؛ تکرار متن قبلی بدون مدرک یا دلیل تازه توصیه نمی‌شود.")
        next_steps.append("فقط در صورت وجود اطلاعات تازه، اشتباه قابل توضیح یا مسیر بازبینی مجاز، درخواست تکمیلی تهیه شود.")
    elif previous == "none":
        next_steps.append("سابقه اعتراض ثبت نشده است.")
    elif previous == "pending":
        next_steps.append("درخواست قبلی هنوز در انتظار پاسخ است؛ از ارسال درخواست‌های تکراری و متعدد خودداری شود.")

    analysis = " ".join(notes) + "\n\nگام‌های پیشنهادی:\n" + "\n".join("• " + x for x in next_steps)
    return analysis

def make_appeal(data):
    username = data.get("username", "").strip().lstrip("@")
    reason = data.get("message", "").strip()
    category = {
        "guidelines": "a decision related to Community Standards",
        "age": "an age-related account restriction",
        "intellectual": "an intellectual-property or copyright-related decision",
        "impersonation": "an identity or impersonation-related decision",
        "unknown": "the disabling of my Instagram account",
        "other": "the disabling or restriction of my Instagram account",
    }.get(data.get("disable_type"), "the disabling of my Instagram account")
    return f"""Hello Meta Support,

I am requesting a review of the decision affecting my Instagram account, @{username}.

I understand the importance of Instagram's Terms and Community Standards. I believe {category} may have been applied in error, or that relevant context may not have been considered.

The message shown to me is:
{reason or "[Paste the exact notice shown by Instagram here]"}

Please review the account and let me know whether any additional information or verification is required. I am willing to provide accurate supporting information through Instagram's official secure process.

Thank you for your time.

Regards,
The account owner (@{username})"""

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if secrets.compare_digest(username, ADMIN_USER) and secrets.compare_digest(password, ADMIN_PASSWORD):
            session.clear()
            session["logged_in"] = True
            return redirect(url_for("index"))
        flash("نام کاربری یا رمز عبور اشتباه است.", "error")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
@login_required
def index():
    with db() as conn:
        cases = conn.execute("SELECT * FROM cases ORDER BY id DESC").fetchall()
        counts = conn.execute("""SELECT
            COUNT(*) total,
            SUM(CASE WHEN status='restored' THEN 1 ELSE 0 END) restored,
            SUM(CASE WHEN status IN ('pending','submitted') THEN 1 ELSE 0 END) active
            FROM cases""").fetchone()
    return render_template("index.html", cases=cases, counts=counts)

@app.route("/new", methods=["GET", "POST"])
@login_required
def new_case():
    if request.method == "POST":
        username = re.sub(r"[^A-Za-z0-9._]", "", request.form.get("username", "").strip().lstrip("@"))
        if not username:
            flash("آیدی معتبر وارد کن.", "error")
            return redirect(url_for("new_case"))
        data = {
            "username": username,
            "account_type": request.form.get("account_type", "personal"),
            "disable_type": request.form.get("disable_type", "unknown"),
            "appeal_available": request.form.get("appeal_available", "unknown"),
            "previous_appeal": request.form.get("previous_appeal", "none"),
            "message": request.form.get("message", "").strip()
        }
        image_name = None
        file = request.files.get("screenshot")
        if file and file.filename:
            if not allowed_file(file.filename):
                flash("فقط تصویر PNG، JPG یا WEBP مجاز است.", "error")
                return redirect(url_for("new_case"))
            image_name = secrets.token_hex(12) + "." + file.filename.rsplit(".", 1)[1].lower()
            file.save(os.path.join(UPLOAD_DIR, image_name))
        analysis = diagnose(data)
        appeal = make_appeal(data)
        with db() as conn:
            cur = conn.execute("""INSERT INTO cases
                (username,account_type,disable_type,appeal_available,previous_appeal,message,analysis,appeal_draft,status,image_name,created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (data["username"],data["account_type"],data["disable_type"],data["appeal_available"],
                 data["previous_appeal"],data["message"],analysis,appeal,"new",image_name,
                 datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")))
            case_id = cur.lastrowid
        return redirect(url_for("case_detail", case_id=case_id))
    return render_template("new.html")

@app.route("/case/<int:case_id>")
@login_required
def case_detail(case_id):
    with db() as conn:
        case = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if not case:
        abort(404)
    return render_template("case.html", case=case)

@app.route("/case/<int:case_id>/status", methods=["POST"])
@login_required
def update_status(case_id):
    status = request.form.get("status", "new")
    allowed = {"new","reviewing","submitted","pending","restored","rejected","closed"}
    if status not in allowed:
        abort(400)
    with db() as conn:
        conn.execute("UPDATE cases SET status=? WHERE id=?", (status, case_id))
    flash("وضعیت پرونده ذخیره شد.", "success")
    return redirect(url_for("case_detail", case_id=case_id))

@app.route("/case/<int:case_id>/delete", methods=["POST"])
@login_required
def delete_case(case_id):
    with db() as conn:
        row = conn.execute("SELECT image_name FROM cases WHERE id=?", (case_id,)).fetchone()
        conn.execute("DELETE FROM cases WHERE id=?", (case_id,))
    if row and row["image_name"]:
        try: os.remove(os.path.join(UPLOAD_DIR, row["image_name"]))
        except OSError: pass
    flash("پرونده حذف شد.", "success")
    return redirect(url_for("index"))

@app.errorhandler(413)
def too_large(_):
    return "حجم تصویر بیشتر از ۸ مگابایت است.", 413

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
