import os
import random
import sqlite3
from pathlib import Path

from flask import (
    Flask, render_template, request, redirect, session,
    send_from_directory, url_for
)
from flask_mail import Mail, Message
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "loanverify.db"
UPLOAD_FOLDER = BASE_DIR / "uploads"

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "change-this-development-secret")
app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
UPLOAD_FOLDER.mkdir(exist_ok=True)

# Email is optional for local development. If credentials are configured,
# OTPs are emailed; otherwise the OTP is printed in the terminal.
app.config.update(
    MAIL_SERVER="smtp.gmail.com",
    MAIL_PORT=587,
    MAIL_USE_TLS=True,
    MAIL_USERNAME=os.environ.get("MAIL_USERNAME"),
    MAIL_PASSWORD=os.environ.get("MAIL_PASSWORD"),
)
mail = Mail(app)


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fullname TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                mobile TEXT,
                password TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                is_verified INTEGER NOT NULL DEFAULT 0,
                loan_status TEXT DEFAULT 'Pending',
                credit_score INTEGER DEFAULT 0,
                emi REAL DEFAULT 0,
                approval_progress INTEGER DEFAULT 0,
                employment TEXT,
                loan_amount REAL,
                status TEXT,
                application_id TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS applications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fullname TEXT NOT NULL,
                email TEXT NOT NULL,
                age INTEGER,
                salary INTEGER,
                employment TEXT,
                loan_amount REAL,
                emi REAL,
                status TEXT DEFAULT 'Pending',
                application_id TEXT UNIQUE,
                passport TEXT,
                aadhaar TEXT,
                pan TEXT,
                statement TEXT,
                FOREIGN KEY(email) REFERENCES users(email)
            )
        """)


def find_user(email):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        return dict(row) if row else None


def find_application(email):
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM applications WHERE email = ? ORDER BY id DESC LIMIT 1",
            (email,)
        ).fetchone()
        return dict(row) if row else None


init_db()


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/login?signup=success")
    email = session["user"]
    user = find_user(email)
    application = find_application(email)
    return render_template(
        "dashboard.html", data=user, application=application,
        username=session["user"]
    )


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        fullname = request.form["fullname"].strip()
        email = request.form["email"].strip().lower()
        mobile = request.form["mobile"].strip()
        password = request.form["password"]
        role = "admin" if email == "bhaveshsugandhi2004@gmail.com" else "user"

        if find_user(email):
            return "User already exists"

        with get_db() as conn:
            conn.execute("""
                INSERT INTO users
                (fullname, email, mobile, password, role, is_verified,
                 loan_status, credit_score, emi, approval_progress)
                VALUES (?, ?, ?, ?, ?, 0, 'Pending', 0, 0, 0)
            """, (fullname, email, mobile, generate_password_hash(password), role))
        return redirect("/login?signup=success")
    return render_template("signup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        user = find_user(email)

        # Support old plaintext passwords if a pre-existing SQLite DB is used,
        # then upgrade them to a secure hash after successful login.
        valid = False
        if user:
            try:
                valid = check_password_hash(user["password"], password)
            except (ValueError, TypeError):
                valid = False
            if not valid and user["password"] == password:
                valid = True
                with get_db() as conn:
                    conn.execute(
                        "UPDATE users SET password = ? WHERE email = ?",
                        (generate_password_hash(password), email)
                    )

        if user and valid:
            session["user"] = email
            session["email"] = email
            session["admin"] = user["role"] == "admin"
            otp = str(random.randint(100000, 999999))
            session["otp"] = otp

            if app.config.get("MAIL_USERNAME") and app.config.get("MAIL_PASSWORD"):
                try:
                    msg = Message(
                        "LoanVerify OTP",
                        sender=app.config["MAIL_USERNAME"],
                        recipients=[email]
                    )
                    msg.body = f"Your LoanVerify OTP is: {otp}"
                    mail.send(msg)
                except Exception:
                    app.logger.exception("Could not send OTP email; using terminal OTP for development.")
                    print(f"[DEV ONLY] OTP for {email}: {otp}")
            else:
                print(f"[DEV ONLY] OTP for {email}: {otp}")

            return redirect("/otp")
        message = "Invalid Email or Password"

    return render_template(
        "login.html", message=message,
        signup_success=request.args.get("signup")
    )


@app.route("/otp", methods=["GET", "POST"])
def otp():
    message = ""
    if request.method == "POST":
        entered_otp = request.form["otp"]
        if entered_otp == session.get("otp"):
            session.pop("otp", None)
            if session.get("admin"):
                return redirect("/admin")
            if session.get("next_page") == "status":
                session.pop("next_page", None)
                return redirect("/status")
            user = find_user(session["user"])
            if user and user["is_verified"]:
                return redirect("/dashboard")
            return redirect("/verify")
        message = "Invalid OTP"
    return render_template("otp.html", message=message)


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    message = ""
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        user = find_user(email)
        # Do not display stored passwords. Password reset should use a secure token.
        message = "Account found. Please contact the administrator to reset your password." if user else "Email not found"
    return render_template("forgot.html", message=message)


@app.route("/verify", methods=["GET", "POST"])
def verify():
    if "user" not in session:
        return redirect("/login")

    if request.method == "POST":
        fullname = request.form["fullname"].strip()
        age = int(request.form["age"])
        salary = int(request.form["salary"])
        employment = request.form["employment"]

        required_files = {
            "passport_photo": "passport",
            "aadhaar_card": "aadhaar",
            "pan_card": "pan",
            "bank_statement": "statement",
        }
        saved = {}
        for field, db_field in required_files.items():
            uploaded = request.files.get(field)
            if not uploaded or not uploaded.filename:
                return f"Please upload {field.replace('_', ' ')}", 400
            safe_name = secure_filename(uploaded.filename)
            unique_name = f"{random.randint(100000, 999999)}_{safe_name}"
            uploaded.save(UPLOAD_FOLDER / unique_name)
            saved[db_field] = unique_name

        max_allowed_emi = salary * 0.25
        loan_amount = max_allowed_emi * 24
        emi = max_allowed_emi
        result = "Pending"
        message = "Loan under review"
        application_id = "LV" + str(random.randint(100000, 999999))
        email = session["user"]

        data = {
            "fullname": fullname, "email": email, "employment": employment,
            "loan_amount": loan_amount, "emi": emi, "status": result,
            "application_id": application_id,
        }

        with get_db() as conn:
            conn.execute("""
                INSERT INTO applications
                (fullname, email, age, salary, employment, loan_amount, emi,
                 status, application_id, passport, aadhaar, pan, statement)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                fullname, email, age, salary, employment, loan_amount, emi,
                result, application_id, saved["passport"], saved["aadhaar"],
                saved["pan"], saved["statement"]
            ))
            conn.execute("""
                UPDATE users SET is_verified = 1, fullname = ?, employment = ?,
                    loan_amount = ?, emi = ?, status = ?, application_id = ?
                WHERE email = ?
            """, (fullname, employment, loan_amount, emi, result, application_id, email))

        return render_template(
            "dashboard.html", data=find_user(email), application=data,
            result=result, message=message, popup=True, username=email
        )
    return render_template("verify.html")


@app.route("/uploads/<filename>")
def uploaded_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


@app.route("/loan_activity")
def loan_activity():
    if "user" not in session:
        return redirect("/login")
    application = find_application(session["user"])
    return render_template("loan_activity.html", application=application)


@app.route("/status")
def status():
    if "user" not in session:
        session["next_page"] = "status"
        return redirect("/login")
    application = find_application(session["user"])
    return render_template("status.html", application=application)


@app.route("/admin")
def admin():
    if session.get("admin") is not True:
        return "Access Denied", 403
    with get_db() as conn:
        all_users = [dict(row) for row in conn.execute("SELECT * FROM users").fetchall()]
        all_applications = [dict(row) for row in conn.execute("SELECT * FROM applications").fetchall()]
    return render_template(
        "admin.html", users=all_users, applications=all_applications,
        total_users=len(all_users), total_applications=len(all_applications)
    )


@app.route("/approve/<int:application_id>")
def approve(application_id):
    if session.get("admin") is not True:
        return "Access Denied", 403
    with get_db() as conn:
        conn.execute("UPDATE applications SET status = 'Approved' WHERE id = ?", (application_id,))
        conn.execute("""
            UPDATE users SET status = 'Approved', loan_status = 'Approved'
            WHERE email = (SELECT email FROM applications WHERE id = ?)
        """, (application_id,))
    return redirect("/admin")


@app.route("/reject/<int:application_id>")
def reject(application_id):
    if session.get("admin") is not True:
        return "Access Denied", 403
    with get_db() as conn:
        conn.execute("UPDATE applications SET status = 'Rejected' WHERE id = ?", (application_id,))
        conn.execute("""
            UPDATE users SET status = 'Rejected', loan_status = 'Rejected'
            WHERE email = (SELECT email FROM applications WHERE id = ?)
        """, (application_id,))
    return redirect("/admin")


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "POST":
        uploaded = request.files.get("document")
        if uploaded and uploaded.filename:
            filename = secure_filename(uploaded.filename)
            filepath = UPLOAD_FOLDER / f"{random.randint(100000, 999999)}_{filename}"
            uploaded.save(filepath)
            return "Document Uploaded Successfully"
    return render_template("upload.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


if __name__ == "__main__":
    app.run(debug=True)
