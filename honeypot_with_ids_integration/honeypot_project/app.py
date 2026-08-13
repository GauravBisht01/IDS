from flask import Flask, render_template, request, redirect, url_for, flash, session
from werkzeug.security import generate_password_hash, check_password_hash
import pymysql
from pymysql.cursors import DictCursor
import requests
from datetime import datetime

# ------------------ DB CONFIG ------------------
DB_HOST = "127.0.0.1"
DB_USER = "root"
DB_PASS = ""
DB_NAME = "honeypot_db"
DB_PORT = 3306

IDS_ENDPOINT = "http://127.0.0.1:5500/ingest_log"  # IDS Flask app

app = Flask(__name__)
app.secret_key = "CHANGE_THIS_SECRET_KEY"

# ------------------ DB CONNECTION ------------------
def get_conn():
    return pymysql.connect(
        host=DB_HOST,
        user=DB_USER,
        password=DB_PASS,
        database=DB_NAME,
        port=DB_PORT,
        cursorclass=DictCursor,
        autocommit=True
    )

# ------------------ IDS LOGGING HELPER ------------------
def send_to_ids(ip, etype, detail):
    payload = {
        "ts": int(datetime.utcnow().timestamp()),
        "ip": ip,
        "type": etype,
        "detail": detail
    }
    try:
        requests.post(IDS_ENDPOINT, json=payload, timeout=1)
    except Exception as e:
        print("IDS logging failed:", e)

# ------------------ HELPERS ------------------
def get_user(identifier):
    conn = get_conn()
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM users WHERE username=%s OR email=%s LIMIT 1", (identifier, identifier))
        user = cur.fetchone()
    conn.close()
    return user

# ------------------ ROUTES ------------------
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip()
        password = request.form["password"]
        ip = request.remote_addr

        # Check for empty fields
        if not username or not password:
            detail = f"username={username} email={email} signup failed - empty fields"
            send_to_ids(ip, "signup_failure", detail)
            flash("Username and password required.", "error")
            return redirect(url_for("signup"))

        # Check if user already exists
        if get_user(username) or get_user(email):
            detail = f"username={username} email={email} signup failed - user exists"
            send_to_ids(ip, "signup_failure", detail)
            flash("User already exists!", "error")
            return redirect(url_for("signup"))

        # Success
        pw_hash = generate_password_hash(password)
        conn = get_conn()
        with conn.cursor() as cur:
            cur.execute("INSERT INTO users (username, email, password_hash) VALUES (%s,%s,%s)", (username, email, pw_hash))
        conn.close()

        detail = f"username={username} email={email} signup successful"
        send_to_ids(ip, "signup_success", detail)
        flash("Account created successfully!", "success")
        return redirect(url_for("login"))

    return render_template("signup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identifier = request.form["username"]
        password = request.form["password"]
        ip = request.remote_addr

        user = get_user(identifier)
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["is_admin"] = bool(user.get("is_admin", 0))

            detail = f"username={identifier} login successful"
            send_to_ids(ip, "login_success", detail)
            flash("Login successful.", "success")
            return redirect(url_for("dashboard"))

        else:
            detail = f"username={identifier} login failed - invalid credentials"
            send_to_ids(ip, "login_failure", detail)
            flash("Invalid credentials.", "error")
            return redirect(url_for("login"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out successfully.", "info")
    return redirect(url_for("index"))


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        flash("Please login first.", "error")
        return redirect(url_for("login"))
    return render_template("dashboard.html", username=session["username"])


@app.route("/profile")
def profile():
    if "user_id" not in session:
        flash("Login required.", "error")
        return redirect(url_for("login"))

    conn = get_conn()
    with conn.cursor() as cur:
        cur.execute("SELECT username, email, created_at FROM users WHERE id=%s", (session["user_id"],))
        user = cur.fetchone()
    conn.close()

    return render_template("profile.html", user=user)


@app.route("/change-password", methods=["GET", "POST"])
def change_password():
    if "user_id" not in session:
        flash("Login first.", "error")
        return redirect(url_for("login"))

    if request.method == "POST":
        newpw = request.form["new_password"]
        ip = request.remote_addr
        hashed = generate_password_hash(newpw)

        conn = get_conn()
        with conn.cursor() as cur:
            cur.execute("UPDATE users SET password_hash=%s WHERE id=%s", (hashed, session["user_id"]))
        conn.close()

        detail = f"user_id={session['user_id']} password change successful"
        send_to_ids(ip, "password_change", detail)
        flash("Password updated successfully!", "success")
        return redirect(url_for("dashboard"))

    return render_template("change_password.html")


# FAKE ADMIN PANEL (HONEYPOT)
@app.route("/admin", methods=["GET", "POST"])
def honeypot():
    ip = request.remote_addr
    if request.method == "POST":
        detail = f"Admin panel attempt with data: {request.form.to_dict()}"
        send_to_ids(ip, "admin_panel_attempt", detail)
        flash("Admin panel is currently unavailable.", "warning")
        return redirect(url_for("honeypot"))
    return render_template("honeypot.html")


# ------------------ RUN APP ------------------
if __name__ == "__main__":
    app.run(debug=True, port=5000)
