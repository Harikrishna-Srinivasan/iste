import io
import json
import jwt
import os
import psycopg2
import pytz
from psycopg2.extras import RealDictCursor
import random
import secrets
import string
import time
import socket

from argon2 import PasswordHasher
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from dbutils.pooled_db import PooledDB
from dotenv import load_dotenv
from flask import Flask, request, jsonify, render_template, make_response, session, redirect
from flask_cors import CORS
from threading import Lock
from flask_minify import Minify
from flask_compress import Compress
from functools import wraps
from waitress import serve
import requests

load_dotenv()

app = Flask(__name__, template_folder=".", static_folder=".", static_url_path="")
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_DOMAIN=None
)
app.config["SESSION_COOKIE_NAME"] = "iste_session"

Compress(app)
Minify(app=app, html=True, js=True, cssless=True)

CORS(app,
     origins=[
         "https://iste-ws2k.onrender.com",
         "capacitor://localhost",
         "capacitor://app.local",
         "https://app.local",
         "http://localhost",
         "http://localhost:5000",
         "null"
     ],
     supports_credentials=True,
     allow_headers=["Content-Type", "Authorization"],
      methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])

@app.after_request
def add_cache_headers(response):
    ct = response.content_type or ""
    if "application/json" in ct:
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        response.headers["Surrogate-Control"] = "no-store"
    response.headers["Vary"] = "Cookie"
    return response

app.config["SECRET_KEY"] = os.environ["secret_key"]
app.config["SERVER_NAME"] = None
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

IST = pytz.timezone("Asia/Kolkata")
ROMAN = {1: "I", 2: "II", 3: "III", 4: "IV", 5: "V", 6: "VI", 7: "VII", 8: "VIII", 9: "IX", 10: "X"}

def _pg_connect(**kwargs):
    """psycopg2 has no `autocommit` connect option, so set it after connecting."""
    kwargs.pop("autocommit", None)
    conn = psycopg2.connect(**kwargs)
    conn.autocommit = True
    return conn


student_pool = PooledDB(
    creator=_pg_connect,
    maxconnections=50,
    maxcached=20,
    blocking=True,
    host=os.environ["host"],
    port=int(os.environ["port"]),
    user=os.environ["student"],
    password=os.environ["stud_pwd"],
    database=os.environ["db"],
    sslmode=os.environ.get("sslmode", "require"),
)

def get_student_conn():
    return student_pool.connection()

ph = PasswordHasher()
JWT_SECRET = os.environ["jwt_secret"]
JWT_ALGO = "HS256"

otp_store = defaultdict(dict)
otp_lock = Lock()

GMAIL_RELAY_URL = os.environ.get("gmail_relay_url", "")
GMAIL_RELAY_KEY = os.environ.get("gmail_relay_key", "")

_orig_getaddrinfo = socket.getaddrinfo
def _ipv4_only(host, port, family=0, type=0, proto=0, flags=0):
    return _orig_getaddrinfo(host, port, socket.AF_INET, type, proto, flags)

socket.getaddrinfo = _ipv4_only

def _send_email(to_addr, subject, body):
    if not GMAIL_RELAY_URL:
        raise Exception("Gmail relay URL is not configured")
    payload = {
        "key": GMAIL_RELAY_KEY,
        "to": to_addr,
        "subject": subject,
        "body": body,
    }
    resp = requests.post(GMAIL_RELAY_URL, json=payload, timeout=20)
    if resp.status_code >= 400:
        raise Exception(f"Gmail relay error {resp.status_code}: {resp.text}")

def generate_otp():
    return ''.join(random.choices(string.digits, k=6))

def clean_user_id(val):
    if not val: return val
    val = str(val).strip().lower()
    if "@" in val: val = val.split("@")[0]
    return val

def verify_otp(user_id, otp, purpose=None):
    with otp_lock:
        key = f"otp_{user_id}"
        stored = otp_store.get(key, {})
        if not stored:
            return False
        if time.time() > stored.get("expires_at", 0):
            del otp_store[key]
            return False
        if stored.get("otp") != otp:
            return False
        if purpose is not None and stored.get("purpose") != purpose:
            return False
        del otp_store[key]
        return True

def make_reset_token(user_id):
    payload = {
        "user_id": user_id,
        "purpose": "password_reset",
        "exp": datetime.now(timezone.utc) + timedelta(minutes=5)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)

def verify_reset_token(token):
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
        if payload.get("purpose") != "password_reset":
            return None
        return payload
    except:
        return None

def make_token(uid, is_admin=False, expiry_days=14):
    payload = {
        "user_id": uid,
        "is_admin": is_admin,
        "exp": datetime.now(timezone.utc) + timedelta(days=expiry_days)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)

def verify_token(token):
    try:
        if not token: return None
        if token.startswith("Bearer "): token = token[7:]
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
    except:
        return None

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.cookies.get("token") or request.headers.get("Authorization")
        if not token:
            uid = session.get("user_id")
            if not uid:
                return jsonify({"error": "Not logged in"}), 401
            request.user = {"user_id": uid, "is_admin": session.get("is_admin", False)}
            return f(*args, **kwargs)
        payload = verify_token(token)
        if not payload:
            return jsonify({"error": "Invalid token"}), 401
        request.user = payload
        return f(*args, **kwargs)
    return decorated

@app.route("/")
def serve_index():
    token = request.cookies.get("token")
    if (token and verify_token(token)) or session.get("user_id"):
        ui = get_my_info()
        if "error" not in ui:
            return render_template("dashboard.html", user=ui)
    return render_template("index.html")

@app.route("/dashboard")
def serve_dashboard():
    token = request.cookies.get("token")
    if not (token and verify_token(token)) and not session.get("user_id"):
        return render_template("index.html")
    ui = get_my_info()
    if "error" in ui:
        return render_template("index.html")
    return render_template("dashboard.html", user=ui)

@app.route("/test")
def serve_test():
    token = request.cookies.get("token")
    if not (token and verify_token(token)) and not session.get("user_id"):
        return render_template("index.html")
    ui = get_my_info()
    if "error" in ui:
        return render_template("index.html")
    return render_template("test.html", user=ui)

@app.route("/health")
def health_check():
    try:
        conn = get_student_conn()
        conn.close()
        return jsonify({"status": "healthy", "timestamp": datetime.now(IST).isoformat()}), 200
    except Exception:
        return jsonify({"status": "unhealthy", "error": "Internal server error"}), 503

def get_my_info():
    try:
        token = request.cookies.get("token") or request.headers.get("Authorization")
        if token:
            payload = verify_token(token)
            if payload:
                uid = payload.get("user_id")
            else:
                uid = session.get("user_id")
        else:
            uid = session.get("user_id")
        if not uid: return {"error": "No token"}

        conn = get_student_conn()
        cur = conn.cursor(cursor_factory=RealDictCursor)
        try:
            cur.execute("SELECT user_id, name, details FROM users WHERE user_id=%s", (uid,))
            user = cur.fetchone()
        finally:
            cur.close()
            conn.close()

        if not user:
            return {"error": "User not found"}

        raw_details = user.get("details")
        details = json.loads(raw_details) if isinstance(raw_details, str) else (raw_details or {})
        year = ROMAN.get(int(details.get("year", 1)), "I")
        stream = details.get("stream", "")
        course = f"{year} - {details.get('degree', '')}" + (f" ({stream})" if stream else "")

        return {"name": str(user["name"]).title(), "reg_no": str(user["user_id"]), "course": course}
    except:
        return {"error": "Unauthorized"}

@app.route("/student/me", methods=["GET"])
def route_get_my_info():
    info = get_my_info()
    if "error" in info: return jsonify(info), 401
    return jsonify(info)

def make_registration_token(user_id):
    payload = {
        "user_id": user_id,
        "purpose": "registration",
        "exp": datetime.now(timezone.utc) + timedelta(minutes=5)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)

def verify_registration_token(token):
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
        return payload.get("purpose") == "registration" and payload.get("user_id")
    except:
        return None

@app.route("/student/send-registration-otp", methods=["POST"])
def send_registration_otp():
    data = request.json
    user_id = clean_user_id(data.get("user_id", ""))
    if not user_id:
        return jsonify({"error": "Enter your Register No"}), 400
    try:
        user_id = int(user_id)
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid Register No"}), 400

    conn, cur = None, None
    try:
        conn = get_student_conn()
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("SELECT user_id FROM users WHERE user_id=%s", (user_id,))
        if cur.fetchone():
            return jsonify({"error": "Register No already exists"}), 409

        otp = generate_otp()
        with otp_lock:
            otp_store[f"otp_{user_id}"] = {
                "otp": otp,
                "expires_at": time.time() + 600,
                "purpose": "registration"
            }

        email = f"{user_id}@sastra.ac.in"
        body = (
            f"Your OTP for ISTE Portal registration is: {otp}\n\n"
            f"This OTP will expire in 10 minutes.\n"
            f"If you did not request this, please ignore this email."
        )
        try:
            _send_email(email, "ISTE Portal - Registration OTP", body)
        except Exception as e:
            app.logger.error(f"Registration OTP email failed: {e}")
            return jsonify({"error": "Failed to send OTP. Please try again."}), 500

        return jsonify({"status": f"OTP sent to {email}"})
    except Exception as e:
        app.logger.error(f"Registration OTP error: {str(e)}")
        return jsonify({"error": "Failed to send OTP. Try again later."}), 500
    finally:
        if cur: cur.close()
        if conn: conn.close()

@app.route("/student/verify-registration-otp", methods=["POST"])
def verify_registration_otp():
    data = request.json
    user_id = clean_user_id(data.get("user_id", ""))
    otp_input = data.get("otp", "").strip()

    try: user_id = int(user_id)
    except: return jsonify({"error": "Invalid Register No"}), 400

    if not verify_otp(user_id, otp_input, purpose="registration"):
        return jsonify({"error": "Invalid or expired OTP"}), 401

    token = make_registration_token(user_id)
    return jsonify({"status": "OTP verified", "registration_token": token})

@app.route("/student/register", methods=["POST"])
def student_register():
    body = request.json
    reg_token = body.get("registration_token", "")
    token_user = verify_registration_token(reg_token)
    if not token_user:
        return jsonify({"error": "OTP verification required. Please verify OTP first."}), 403

    user_id = clean_user_id(body.get("user_id"))
    password = body.get("password")
    name = body.get("name", "").strip()
    year = body.get("year")
    degree = body.get("degree", "").strip()
    stream = body.get("stream", "").strip()

    if not user_id or not password or not name or not year or not degree:
        return jsonify({"error": "All required fields must be filled"}), 400

    try:
        user_id = int(user_id)
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid Register No"}), 400

    if str(user_id) != str(token_user):
        return jsonify({"error": "Register No does not match the verified OTP"}), 400

    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters"}), 400

    try:
        year = int(year)
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid year"}), 400

    if year < 1 or year > 4:
        return jsonify({"error": "Year must be between 1 and 4"}), 400

    conn = get_student_conn()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    try:
        cur.execute("SELECT user_id FROM users WHERE user_id=%s", (user_id,))
        if cur.fetchone():
            return jsonify({"error": "Register No already exists"}), 409

        hashed = ph.hash(password)
        details = {"year": year, "degree": degree, "stream": stream}
        cur.execute(
            "INSERT INTO users (user_id, name, details, password) VALUES (%s, %s, %s, %s)",
            (user_id, name, json.dumps(details), hashed)
        )
        conn.commit()
        return jsonify({"status": "Registration successful"}), 201
    except Exception as e:
        app.logger.error(f"Registration failed: {str(e)}")
        return jsonify({"error": "Server error"}), 500
    finally:
        cur.close()
        conn.close()

@app.route("/student/login", methods=["POST"])
def student_login():
    is_form = request.content_type and "application/x-www-form-urlencoded" in request.content_type
    body = request.json if not is_form else request.form
    user_id = clean_user_id(body.get("user_id"))
    password = body.get("password")
    if not user_id or not password: return jsonify({"error": "Missing credentials"}), 400

    conn, cur = None, None
    try:
        conn = get_student_conn()
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("SELECT user_id, password FROM users WHERE user_id=%s", (user_id,))
        user = cur.fetchone()

        if not user:
            if is_form:
                return render_template("index.html", error="Invalid credentials")
            return jsonify({"error": "Invalid credentials"}), 401

        try:
            ph.verify(user["password"], password)
        except Exception:
            if is_form:
                return render_template("index.html", error="Invalid credentials")
            return jsonify({"error": "Invalid credentials"}), 401

        token = make_token(user["user_id"], is_admin=False, expiry_days=31)
        session["user_id"] = user["user_id"]
        session["is_admin"] = False

        fcm_token = body.get("fcm_token")
        if fcm_token:
            try:
                cur.execute(
                    "INSERT INTO user_devices (user_id, fcm_token) VALUES (%s, %s) ON CONFLICT (fcm_token) DO UPDATE SET fcm_token = EXCLUDED.fcm_token",
                    (user["user_id"], fcm_token)
                )
                conn.commit()
            except Exception as e:
                app.logger.error(f"FCM registration failed: {str(e)}")

        resp = make_response(redirect("/dashboard") if is_form else jsonify({"status": "Success"}))
        resp.set_cookie("token", token, httponly=True, secure=True, samesite="Lax", max_age=timedelta(days=31))
        return resp
    except Exception as e:
        app.logger.error(f"Login failed: {str(e)}")
        return jsonify({"error": "Server error"}), 500
    finally:
        if cur: cur.close()
        if conn: conn.close()

@app.route("/logout")
def logout():
    session.clear()
    resp = make_response(jsonify({"status": "Logged out"}))
    resp.delete_cookie("token")
    return resp

@app.route("/student/delete_account", methods=["POST"])
@token_required
def delete_account():
    uid = request.user["user_id"]
    if request.user.get("is_admin"):
        return jsonify({"error": "Admins cannot delete their account from here"}), 403
    body = request.json or {}
    confirm_id = body.get("confirm_user_id")
    try:
        confirm_id = int(confirm_id)
    except (ValueError, TypeError):
        pass
    if confirm_id != uid:
        return jsonify({"error": "Confirmation mismatch"}), 400

    conn = get_student_conn()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM user_devices WHERE user_id=%s", (uid,))
        cur.execute("DELETE FROM student_submissions WHERE user_id=%s", (uid,))
        cur.execute("DELETE FROM sent_notifications WHERE user_id=%s", (uid,))
        cur.execute("DELETE FROM users WHERE user_id=%s", (uid,))
        conn.commit()
    finally:
        cur.close()
        conn.close()

    session.clear()
    resp = make_response(jsonify({"status": "Account deleted"}))
    resp.delete_cookie("token")
    return resp

@app.route("/student/forgot-password", methods=["POST"])
def forgot_password():
    body = request.json
    user_id = clean_user_id(body.get("user_id"))
    if not user_id:
        return jsonify({"error": "Register No is required"}), 400
    try:
        user_id = int(user_id)
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid Register No"}), 400
    conn = get_student_conn()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    try:
        cur.execute("SELECT user_id FROM users WHERE user_id=%s", (user_id,))
        if not cur.fetchone():
            return jsonify({"error": "Register No not found"}), 404
    finally:
        cur.close()
        conn.close()
    otp = generate_otp()
    with otp_lock:
        otp_store[f"otp_{user_id}"] = {
            "otp": otp,
            "expires_at": time.time() + 600,
            "purpose": "password_reset"
        }

    body = (
            f"Your OTP for ISTE Portal registration is: {otp}\n\n"
            f"This OTP will expire in 10 minutes.\n"
            f"If you did not request this, please ignore this email."
        )
    try:
        _send_email(f"{user_id}@sastra.ac.in", "ISTE Portal - Password Reset OTP", body)
    except Exception as e:
        app.logger.error(f"Password reset OTP email failed: {e}")
        return jsonify({"error": "Failed to send OTP. Please try again."}), 500
    return jsonify({"status": "OTP sent successfully", "email": f"{user_id}@sastra.ac.in"})

@app.route("/student/verify-otp", methods=["POST"])
def verify_otp_route():
    body = request.json
    user_id = clean_user_id(body.get("user_id"))
    otp = body.get("otp")
    if not user_id or not otp:
        return jsonify({"error": "Register No and OTP are required"}), 400
    try:
        user_id = int(user_id)
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid Register No"}), 400
    if not verify_otp(user_id, otp, purpose="password_reset"):
        return jsonify({"error": "Invalid or expired OTP"}), 401
    reset_token = make_reset_token(user_id)
    return jsonify({"status": "OTP verified", "reset_token": reset_token})

@app.route("/student/reset-password", methods=["POST"])
def reset_password():
    body = request.json
    reset_token = body.get("reset_token")
    new_password = body.get("new_password")
    confirm_password = body.get("confirm_password")
    if not reset_token or not new_password or not confirm_password:
        return jsonify({"error": "All fields are required"}), 400
    if new_password != confirm_password:
        return jsonify({"error": "Passwords do not match"}), 400
    if len(new_password) < 6:
        return jsonify({"error": "Password must be at least 6 characters"}), 400
    payload = verify_reset_token(reset_token)
    if not payload:
        return jsonify({"error": "Invalid or expired reset token"}), 401
    user_id = payload.get("user_id")
    hashed = ph.hash(new_password)
    conn = get_student_conn()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE users SET password=%s WHERE user_id=%s", (hashed, user_id))
        conn.commit()
    finally:
        cur.close()
        conn.close()
    return jsonify({"status": "Password reset successful"})

@app.route("/student/register_device", methods=["POST"])
@token_required
def register_device():
    uid = request.user["user_id"]
    token = request.json.get("fcm_token")
    if not token: return jsonify({"error": "Missing token"}), 400
    conn = get_student_conn()
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO user_devices (user_id, fcm_token) VALUES (%s, %s) ON CONFLICT (fcm_token) DO UPDATE SET fcm_token = EXCLUDED.fcm_token", (uid, token))
        conn.commit()
    finally:
        cur.close()
        conn.close()
    return jsonify({"status": "success"})

@app.route("/student/firebase-config")
def firebase_config():
    return jsonify({
        "apiKey": os.environ.get("firebase_api_key"),
        "authDomain": "iste-888e2.firebaseapp.com",
        "projectId": "iste-888e2",
        "storageBucket": "iste-888e2.firebasestorage.app",
        "messagingSenderId": "44434788534",
        "appId": "1:44434788534:android:b31f9a87ebbc37057ad617"
    })

@app.route("/student/gen_captcha")
def gen_captcha():
    code = "".join(random.choices(string.ascii_letters + "23456789" + "@#$&*", k=5))
    return jsonify({"captcha_val": code})

@app.route("/student/active", methods=["GET"])
@token_required
def get_active_assessments():
    uid = request.user["user_id"]
    conn = get_student_conn()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    try:
        cur.execute("""
            SELECT id, title, type, series_no, start_at, end_at, total_duration
            FROM assessments
            WHERE end_at IS NOT NULL
              AND end_at + make_interval(mins => COALESCE(total_duration, 60)::int) >= NOW()
            ORDER BY start_at ASC
        """)
        rows = cur.fetchall()
        for r in rows:
            if r["start_at"]: r["start_at"] = r["start_at"].isoformat()
            if r["end_at"]: r["end_at"] = r["end_at"].isoformat()

        cur.execute("SELECT assessment_id FROM student_submissions WHERE user_id=%s AND submitted_at IS NOT NULL", (uid,))
        submitted = {r["assessment_id"] for r in cur.fetchall()}

        result = []
        for r in rows:
            copy = r.copy()
            copy["is_attempted"] = r["id"] in submitted
            result.append(copy)

        return jsonify(result)
    finally:
        cur.close(); conn.close()

@app.route("/student/upcoming_reminders", methods=["GET"])
@token_required
def upcoming_reminders():
    uid = request.user["user_id"]
    conn = get_student_conn()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    try:
        now = datetime.now(IST)
        cur.execute("""
            SELECT a.id, a.title, a.type, a.series_no, a.start_at, a.reminders
            FROM assessments a
            LEFT JOIN student_submissions sub ON a.id = sub.assessment_id AND sub.user_id = %s
            WHERE sub.assessment_id IS NULL AND a.end_at >= %s
        """, (uid, now.strftime("%Y-%m-%d %H:%M:%S")))
        assessments = cur.fetchall()
        reminders = []
        for a in assessments:
            if not a.get("start_at"): continue
            start = a["start_at"]
            if start.tzinfo is None: start = IST.localize(start)
            title = f"{a['type']} {a['series_no']}: {a['title']}" if a.get("series_no") else a["title"]
            raw_reminders = a.get("reminders")
            reminders_list = (json.loads(raw_reminders) if isinstance(raw_reminders, str)
                              else (raw_reminders or []))
            for rem_str in reminders_list:
                delta = timedelta()
                for part in rem_str.split():
                    if "d" in part: delta += timedelta(days=int(part[:-1]))
                    elif "h" in part: delta += timedelta(hours=int(part[:-1]))
                    elif "m" in part: delta += timedelta(minutes=int(part[:-1]))
                trigger_time = start - delta
                if trigger_time > now:
                    reminders.append({"id": f"{a['id']}_{rem_str}", "title": title, "body": f"Starts in {rem_str}", "trigger_at": trigger_time.isoformat(), "assessment_id": a["id"], "reminder_str": rem_str})
        return jsonify(reminders)
    finally:
        cur.close()
        conn.close()

@app.route("/student/notification_sent", methods=["POST"])
@token_required
def notification_sent():
    uid = request.user["user_id"]
    data = request.json
    conn = get_student_conn()
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO sent_notifications (user_id, assessment_id, reminder_str) VALUES (%s, %s, %s)", (uid, data.get("assessment_id"), data.get("reminder_str")))
        conn.commit()
        return jsonify({"status": "success"})
    finally:
        cur.close()
        conn.close()

@app.route("/get_pending_notifications", methods=["GET"])
@token_required
def get_pending_notifications():
    uid = request.user["user_id"]
    conn = get_student_conn()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    try:
        cur.execute("SELECT id, title, start_at, total_duration, reminders FROM assessments WHERE start_at > NOW() - INTERVAL '1 day'")
        assessments = cur.fetchall()
        cur.execute("SELECT assessment_id, reminder_str FROM sent_notifications WHERE user_id = %s", (uid,))
        acked = {}
        for row in cur.fetchall():
            acked.setdefault(row["assessment_id"], set()).add(row["reminder_str"])

        pending = []
        now = datetime.now(IST)
        for a in assessments:
            aid, start_at = a["id"], a["start_at"]
            if start_at.tzinfo is None: start_at = IST.localize(start_at)
            reminders = json.loads(a.get("reminders") or "[]") if isinstance(a.get("reminders"), str) else (a.get("reminders") or [])

            milestones = ["CREATED"]
            for r in reminders:
                r_sec = 0
                if "d" in r: r_sec = int(r[:-1]) * 86400
                elif "h" in r: r_sec = int(r[:-1]) * 3600
                elif "m" in r: r_sec = int(r[:-1]) * 60

                if now >= (start_at - timedelta(seconds=r_sec)):
                    milestones.append(f"REMINDER_{r}")

            if now >= (start_at - timedelta(seconds=15)): milestones.append("STARTED")

            user_acked = acked.get(aid, set())
            for m in milestones:
                if m not in user_acked and (now < start_at + timedelta(minutes=a["total_duration"] or 60)):
                    pending.append({"assessment_id": aid, "title": a["title"], "milestone": m})
                    break
        return jsonify(pending)
    finally:
        cur.close()
        conn.close()

@app.route("/ack_notification", methods=["POST"])
@token_required
def ack_notification():
    uid = request.user["user_id"]
    data = request.json
    if not data.get("assessment_id") or not data.get("milestone"): return jsonify({"error": "Bad request"}), 400
    conn = get_student_conn()
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO sent_notifications (user_id, assessment_id, reminder_str, sent_at) VALUES (%s, %s, %s, NOW()) ON CONFLICT (user_id, assessment_id, reminder_str) DO UPDATE SET reminder_str = EXCLUDED.reminder_str, sent_at = NOW()", (uid, data.get("assessment_id"), data.get("milestone")))
        conn.commit()
        return jsonify({"success": True})
    finally:
        cur.close()
        conn.close()

@app.route("/student/messages", methods=["GET"])
@token_required
def get_student_messages():
    conn = get_student_conn()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    try:
        cur.execute("SELECT id, title, body, is_read, created_at FROM student_messages WHERE created_at <= NOW() ORDER BY created_at DESC LIMIT 50")
        messages = cur.fetchall()
        return jsonify(messages)
    finally:
        cur.close()
        conn.close()

@app.route("/student/messages/read", methods=["POST"])
@token_required
def mark_message_read():
    data = request.json
    msg_id = data.get("id")
    if not msg_id:
        return jsonify({"error": "Missing id"}), 400
    conn = get_student_conn()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE student_messages SET is_read = 1 WHERE id = %s", (msg_id,))
        conn.commit()
        return jsonify({"success": True})
    finally:
        cur.close()
        conn.close()

@app.route("/student/questions/<int:aid>", methods=["GET"])
@token_required
def get_questions(aid):
    uid = request.user["user_id"]
    conn = get_student_conn()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    try:
        cur.execute("SELECT user_id FROM student_submissions WHERE user_id=%s AND assessment_id=%s AND submitted_at IS NOT NULL", (uid, aid))
        if cur.fetchone(): return jsonify({"error": "Already submitted"}), 403

        cur.execute("SELECT start_at, end_at, total_duration FROM assessments WHERE id=%s", (aid,))
        a_row = cur.fetchone()
        if not a_row: return jsonify({"error": "Assessment not found"}), 404
        s_at = a_row["start_at"]
        e_at = a_row["end_at"]
        dur_min = a_row.get("total_duration") or 60
        GRACE_SEC = 15

        cur.execute("SELECT user_id, started_at, detailed_log FROM student_submissions WHERE user_id=%s AND assessment_id=%s", (uid, aid))
        existing = cur.fetchone()

        now = datetime.now(IST)
        if s_at and s_at.tzinfo is None: s_at = IST.localize(s_at)
        if e_at and e_at.tzinfo is None: e_at = IST.localize(e_at)

        if existing and existing.get("started_at"):
            started_at = existing["started_at"]
            if started_at.tzinfo is None: started_at = IST.localize(started_at)
            abs_end = started_at + timedelta(minutes=dur_min, seconds=GRACE_SEC)
            if now > abs_end:
                return jsonify({"error": "Time is up for this assessment."}), 403
            if e_at and now > e_at:
                pass
            saved_log = existing["detailed_log"]
            if isinstance(saved_log, str) and saved_log:
                try: saved_log = json.loads(saved_log)
                except: saved_log = {}
            elif not isinstance(saved_log, dict):
                saved_log = {}
            remaining_sec = max(0, int((abs_end - now).total_seconds()))
            server_state = {"started_at": started_at.isoformat(), "remaining_sec": remaining_sec, "responses": {}}
            for qid_str, log_entry in saved_log.items():
                resp = log_entry.get("resp", {})
                if resp:
                    server_state["responses"][str(qid_str)] = resp
        else:
            if s_at and now < s_at:
                return jsonify({"error": "Assessment has not started yet"}), 403
            if e_at and now > e_at:
                return jsonify({"error": "Assessment window has closed"}), 403
            cur.execute("INSERT INTO student_submissions (user_id, assessment_id, total_score, total_time_sec, detailed_log, submitted_at) VALUES (%s, %s, 0, 0, '{}', NULL) ON CONFLICT (user_id, assessment_id) DO NOTHING", (uid, aid))
            conn.commit()
            cur.execute("UPDATE student_submissions SET started_at=NOW() WHERE user_id=%s AND assessment_id=%s AND started_at IS NULL", (uid, aid))
            conn.commit()
            server_state = None

        cur.execute("SELECT q.id, q.type, q.question, q.answer, q.mark, q.negative_mark, q.question_image, q.option_images FROM assessment_questions aq JOIN questions q ON aq.question_id = q.id WHERE aq.assessment_id = %s", (aid,))
        rows = cur.fetchall()
        if not rows: return jsonify({"error": "No questions found"}), 404

        formatted = []
        for r in rows:
            ans = json.loads(r["answer"]) if isinstance(r["answer"], str) else (r["answer"].decode("utf-8") if isinstance(r["answer"], bytes) else r["answer"])
            q_dict = {"id": r["id"], "type": r["type"], "question": r["question"], "mark": float(r.get("mark", 1)), "negative_mark": float(r.get("negative_mark", 0))}
            if r.get("question_image"):
                q_dict["question_image"] = r["question_image"]
            if r.get("option_images"):
                opt_imgs = r["option_images"]
                if isinstance(opt_imgs, str):
                    opt_imgs = json.loads(opt_imgs)
                q_dict["option_images"] = opt_imgs
            if r["type"] in ("MCQ", "MSQ"): q_dict["options"] = ans.get("options", [])
            formatted.append(q_dict)
        resp = {"questions": formatted}
        if server_state:
            resp["server_state"] = server_state
        return jsonify(resp)
    finally:
        cur.close()
        conn.close()

@app.route("/student/submit", methods=["POST"])
@token_required
def submit_test():
    uid = request.user["user_id"]
    if request.user.get("is_admin"): return jsonify({"error": "Admins cannot submit"}), 403
    body = request.json
    aid = body.get("assessment_id")
    conn = get_student_conn()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    try:
        cur.execute("SELECT user_id FROM student_submissions WHERE user_id=%s AND assessment_id=%s AND submitted_at IS NOT NULL", (uid, aid))
        if cur.fetchone(): return jsonify({"error": "Already submitted"}), 403

        cur.execute("SELECT q.id, q.type, q.mark, q.negative_mark, q.answer FROM assessment_questions aq JOIN questions q ON aq.question_id = q.id WHERE aq.assessment_id = %s", (aid,))
        questions = cur.fetchall()
        total_score, total_time, detailed_log = 0.0, 0, {}

        for q in questions:
            qid = str(q["id"])
            correct = json.loads(q["answer"]) if isinstance(q["answer"], str) else q["answer"]
            resp = body.get("responses", {}).get(qid, {})
            time_taken = int(body.get("times", {}).get(qid, 0))
            score = 0.0
            if resp:
                is_correct = False
                try:
                    if q["type"] == "MCQ": is_correct = (resp.get("selected_id") == correct.get("correct_id"))
                    elif q["type"] == "MSQ": is_correct = (set(resp.get("selected_ids", [])) == set(correct.get("correct_ids", [])) and len(resp.get("selected_ids", [])) > 0)
                    elif q["type"] == "INT": is_correct = (int(resp.get("value", 0)) == int(correct.get("value", 0)))
                    elif q["type"] == "NUM":
                        v = float(resp.get("value", 0))
                        is_correct = correct["range"][0] <= v <= correct["range"][1] if "range" in correct else abs(v - float(correct.get("value", 0))) <= float(correct.get("tolerance", 0.1))
                except: pass
                score = float(q["mark"]) if is_correct else -float(q["negative_mark"])
            total_score += score
            total_time += time_taken
            detailed_log[qid] = {"score": score, "time": time_taken, "resp": resp if resp else {}}

        cur.execute("UPDATE student_submissions SET total_score=%s, total_time_sec=%s, detailed_log=%s, submitted_at=%s WHERE user_id=%s AND assessment_id=%s", (total_score, total_time, json.dumps(detailed_log), datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S"), uid, aid))
        conn.commit()
        return jsonify({"status": "Success"})
    finally:
        cur.close()
        conn.close()

@app.route("/student/attempts", methods=["GET"])
@token_required
def student_history():
    uid = request.user["user_id"]
    conn = get_student_conn()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    try:
        cur.execute("""
            SELECT a.title, a.type, a.series_no, a.start_at, a.end_at, a.total_duration,
                   a.id as assessment_id, COALESCE(sub.total_score, 0) as total_score,
                   COALESCE(sub.total_time_sec, 0) as total_time_taken_sec,
                   CASE WHEN sub.user_id IS NOT NULL AND sub.submitted_at IS NOT NULL THEN 1 ELSE 0 END as is_attempted,
                   sub.detailed_log,
                   (SELECT COUNT(*) FROM assessment_questions aq WHERE aq.assessment_id = a.id) as total_questions,
                   (SELECT SUM(q2.mark) FROM assessment_questions aq2 JOIN questions q2 ON aq2.question_id = q2.id WHERE aq2.assessment_id = a.id) as max_marks,
                    CASE WHEN sub.submitted_at IS NOT NULL THEN 1 + (
                        SELECT COUNT(DISTINCT sub2.total_score)
                        FROM student_submissions sub2
                        WHERE sub2.assessment_id = a.id
                          AND sub2.submitted_at IS NOT NULL
                          AND sub2.total_score > sub.total_score
                    ) ELSE NULL END as rank_pos
            FROM assessments a
            LEFT JOIN student_submissions sub ON a.id = sub.assessment_id AND sub.user_id = %s
            WHERE a.start_at <= %s OR sub.user_id IS NOT NULL
            ORDER BY a.start_at DESC
        """, (uid, datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")))
        rows, now = cur.fetchall(), datetime.now(IST)
        for r in rows:
            r["results_available"] = now > IST.localize(r["end_at"] + timedelta(minutes=(r["total_duration"] or 60))) if r["end_at"] else True
            if r["start_at"]: r["start_at"] = r["start_at"].isoformat()
            if r["end_at"]: r["end_at"] = r["end_at"].isoformat()
            if r.get("detailed_log"):
                log = json.loads(r["detailed_log"]) if isinstance(r["detailed_log"], str) else r["detailed_log"]
                attended = sum(1 for v in log.values() if v.get("resp"))
                r["attended"] = attended
            else:
                r["attended"] = 0
            r.pop("detailed_log", None)
        return jsonify(rows)
    finally:
        cur.close()
        conn.close()

@app.route("/student/attempt_details/<int:aid>", methods=["GET"])
@token_required
def student_attempt_details(aid):
    uid = request.user["user_id"]
    conn = get_student_conn()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    try:
        cur.execute("SELECT start_at, total_duration FROM assessments WHERE id=%s", (aid,))
        a = cur.fetchone()
        if not a: return jsonify({"error": "Not found"}), 404
        if datetime.now(IST) < IST.localize(a["start_at"] + timedelta(minutes=(a["total_duration"] or 60))): return jsonify({"error": "Results pending"}), 403

        cur.execute("SELECT detailed_log FROM student_submissions WHERE user_id=%s AND assessment_id=%s", (uid, aid))
        sub = cur.fetchone()
        raw_log = sub["detailed_log"] if sub else None
        log_data = json.loads(raw_log) if isinstance(raw_log, str) else (raw_log or {})

        cur.execute("SELECT q.id, q.question, q.type, q.answer as correct_answer, q.mark, q.negative_mark, q.question_image, q.option_images FROM assessment_questions aq JOIN questions q ON aq.question_id = q.id WHERE aq.assessment_id = %s", (aid,))
        result = []
        for q in cur.fetchall():
            qid = str(q["id"])
            q_log = log_data.get(qid, {})
            entry = {"question": q["question"], "type": q["type"], "mark": q["mark"], "negative_mark": q["negative_mark"], "correct_answer": json.loads(q["correct_answer"]) if isinstance(q["correct_answer"], str) else q["correct_answer"], "student_response": q_log.get("resp", {}), "score": q_log.get("score", 0), "time_taken_sec": q_log.get("time", 0)}
            if q.get("question_image"):
                entry["question_image"] = q["question_image"]
            if q.get("option_images"):
                opt_imgs = q["option_images"]
                if isinstance(opt_imgs, str):
                    opt_imgs = json.loads(opt_imgs)
                entry["option_images"] = opt_imgs
            result.append(entry)
        return jsonify(result)
    finally:
        cur.close()
        conn.close()

@app.route("/student/heartbeat", methods=["POST"])
@token_required
def student_heartbeat():
    uid = request.user["user_id"]
    body = request.json
    aid = body.get("assessment_id")
    responses = body.get("responses", {})
    q_times = body.get("q_times", {})
    if not aid: return jsonify({"error": "Missing assessment_id"}), 400
    conn = get_student_conn()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    try:
        cur.execute("SELECT user_id FROM student_submissions WHERE user_id=%s AND assessment_id=%s AND submitted_at IS NOT NULL", (uid, aid))
        if cur.fetchone(): return jsonify({"error": "Already submitted"}), 403

        cur.execute("SELECT start_at, total_duration FROM assessments WHERE id=%s", (aid,))
        a_row = cur.fetchone()
        if not a_row: return jsonify({"error": "Assessment not found"}), 404

        cur.execute("SELECT started_at FROM student_submissions WHERE user_id=%s AND assessment_id=%s", (uid, aid))
        sub = cur.fetchone()
        if not sub: return jsonify({"error": "No active session"}), 404

        started_at = sub["started_at"]
        if started_at:
            if started_at.tzinfo is None: started_at = IST.localize(started_at)
            dur_min = a_row.get("total_duration") or 60
            abs_end = started_at + timedelta(minutes=dur_min, seconds=15)
            now = datetime.now(IST)
            if now > abs_end:
                return jsonify({"error": "Time is up"}), 403
            remaining_sec = max(0, int((abs_end - now).total_seconds()))
        else:
            remaining_sec = (a_row.get("total_duration") or 60) * 60

        detailed_log = {}
        cur.execute("SELECT detailed_log FROM student_submissions WHERE user_id=%s AND assessment_id=%s", (uid, aid))
        existing = cur.fetchone()
        if existing and existing.get("detailed_log"):
            try:
                detailed_log = json.loads(existing["detailed_log"]) if isinstance(existing["detailed_log"], str) else existing["detailed_log"]
            except: detailed_log = {}

        for qid_str, resp in responses.items():
            if qid_str not in detailed_log:
                detailed_log[qid_str] = {"score": 0, "time": 0, "resp": {}}
            detailed_log[qid_str]["resp"] = resp
            if qid_str in q_times:
                detailed_log[qid_str]["time"] = int(q_times[qid_str])

        cur.execute("UPDATE student_submissions SET detailed_log=%s WHERE user_id=%s AND assessment_id=%s", (json.dumps(detailed_log), uid, aid))
        conn.commit()
        return jsonify({"status": "ok", "remaining_sec": remaining_sec})
    finally:
        cur.close()
        conn.close()

if __name__ == "__main__":
    try:
        c = get_student_conn()
        cur = c.cursor()
        cur.execute("SELECT COUNT(*) FROM information_schema.columns "
                    "WHERE table_schema='public' AND table_name='student_submissions' "
                    "AND column_name='started_at'")
        if cur.fetchone()[0] == 0:
            cur.execute("ALTER TABLE student_submissions ADD COLUMN started_at TIMESTAMP DEFAULT NULL")
            c.commit()
        cur.close(); c.close()
    except: pass
    serve(app, host="0.0.0.0", threads=64, port=5000)
