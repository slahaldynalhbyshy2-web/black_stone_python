import os
import re
import secrets
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import Flask, jsonify, render_template, request, session, send_from_directory, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", BASE_DIR / "uploads" / "visas"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_TYPES = {"زيارة", "عمل", "سياحة", "عمرة"}

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", ""),
    SQLALCHEMY_DATABASE_URI=os.environ.get("DATABASE_URL", "sqlite:///black_stone_dev.db"),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    MAX_CONTENT_LENGTH=30 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
)
if not app.config["SECRET_KEY"]:
    # Development fallback only. Set a long random SECRET_KEY in production.
    app.config["SECRET_KEY"] = secrets.token_urlsafe(48)

db = SQLAlchemy(app)


class RequestRecord(db.Model):
    id = db.Column(db.String(24), primary_key=True)
    passport_number = db.Column(db.String(40), unique=True, nullable=False, index=True)
    pilgrim_name = db.Column(db.String(180), nullable=False)
    pilgrim_phone = db.Column(db.String(40), default="")
    host_iqama = db.Column(db.String(40), default="")
    stage = db.Column(db.String(40), default="uploaded", nullable=False)
    payload = db.Column(db.JSON, nullable=False, default=dict)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class EmbassyVisa(db.Model):
    passport_number = db.Column(db.String(40), primary_key=True)
    visa_type = db.Column(db.String(20), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), nullable=False, unique=True)
    uploaded_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_authenticated"):
            return jsonify({"error": "يلزم تسجيل دخول المسؤول"}), 401
        return fn(*args, **kwargs)
    return wrapper


def clean_passport(value):
    value = re.sub(r"[^A-Za-z0-9_-]", "", str(value or "").strip()).upper()
    if not value or len(value) > 40:
        raise ValueError("رقم الجواز غير صالح")
    return value


def request_json(record):
    return {
        "id": record.id,
        "passportNumber": record.passport_number,
        "pilgrimName": record.pilgrim_name,
        "pilgrimPhone": record.pilgrim_phone,
        "hostIqama": record.host_iqama,
        "stage": record.stage,
        "createdAt": record.created_at.isoformat() if record.created_at else None,
        **(record.payload or {}),
    }


@app.get("/")
def home():
    if (BASE_DIR / "templates" / "index.html").exists():
        return render_template("index.html")
    if (BASE_DIR / "static" / "index.html").exists():
        return app.send_static_file("index.html")
    return "ضع واجهة HTML الحالية في templates/index.html ثم افتح الصفحة الرئيسية.", 200


@app.post("/api/admin/login")
def admin_login():
    body = request.get_json(silent=True) or {}
    password = str(body.get("password", ""))
    password_hash = os.environ.get("ADMIN_PASSWORD_HASH", "")
    if not password_hash or not check_password_hash(password_hash, password):
        return jsonify({"error": "كلمة المرور غير صحيحة"}), 401
    session.clear()
    session["admin_authenticated"] = True
    return jsonify({"ok": True})


@app.post("/api/admin/logout")
def admin_logout():
    session.clear()
    return jsonify({"ok": True})


@app.get("/api/requests")
def list_requests():
    if not session.get("admin_authenticated"):
        return jsonify({"error": "يلزم تسجيل دخول المسؤول"}), 401
    rows = RequestRecord.query.order_by(RequestRecord.created_at.desc()).all()
    return jsonify([request_json(row) for row in rows])


@app.post("/api/requests")
def create_request():
    body = request.get_json(silent=True) or {}
    try:
        passport = clean_passport(body.get("passportNumber"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if RequestRecord.query.filter_by(passport_number=passport).first():
        return jsonify({"error": "يوجد طلب مسجل مسبقاً برقم الجواز نفسه"}), 409
    rec_id = str(body.get("id") or f"UM-{secrets.randbelow(90000) + 10000}")
    name = str(body.get("pilgrimName", "")).strip()
    if not name:
        return jsonify({"error": "اسم المعتمر مطلوب"}), 400
    reserved = {"id", "passportNumber", "pilgrimName", "pilgrimPhone", "hostIqama", "stage"}
    payload = {k: v for k, v in body.items() if k not in reserved}
    row = RequestRecord(
        id=rec_id, passport_number=passport, pilgrim_name=name,
        pilgrim_phone=str(body.get("pilgrimPhone", "")),
        host_iqama=str(body.get("hostIqama", "")),
        stage="uploaded", payload=payload,
    )
    db.session.add(row)
    db.session.commit()
    return jsonify(request_json(row)), 201


@app.get("/api/requests/<query>")
def find_request(query):
    normalized = str(query).strip().upper()
    row = RequestRecord.query.filter(
        db.or_(RequestRecord.id == normalized, RequestRecord.passport_number == normalized)
    ).first()
    if not row:
        return jsonify({"error": "لا توجد معاملة بهذه البيانات"}), 404
    data = request_json(row)
    # Public inquiry returns only status-level data, not uploaded identity documents.
    data.pop("passportImg", None)
    data.pop("iqamaImg", None)
    data.pop("personalPhotoImg", None)
    data.pop("personalDetails", None)
    data.pop("arrivalDetails", None)
    return jsonify(data)


@app.patch("/api/admin/requests/<record_id>")
@admin_required
def update_request(record_id):
    row = db.session.get(RequestRecord, record_id)
    if not row:
        return jsonify({"error": "الطلب غير موجود"}), 404
    body = request.get_json(silent=True) or {}
    if "stage" in body:
        row.stage = str(body["stage"])
    if "visa" in body:
        payload = dict(row.payload or {})
        payload["visa"] = body["visa"]
        row.payload = payload
        if body["visa"]:
            row.stage = "visa_issued"
    db.session.commit()
    return jsonify(request_json(row))


@app.get("/api/embassy-visas/<passport_number>")
def search_embassy_visa(passport_number):
    try:
        passport = clean_passport(passport_number)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    row = db.session.get(EmbassyVisa, passport)
    if not row:
        return jsonify({"error": "لا توجد تأشيرة مسجلة لرقم الجواز"}), 404
    return jsonify({
        "passportNumber": row.passport_number,
        "visaType": row.visa_type,
        "fileName": row.original_filename,
        "uploadedAt": row.uploaded_at.isoformat() if row.uploaded_at else None,
        "downloadUrl": f"/api/embassy-visas/{row.passport_number}/file",
    })


@app.post("/api/admin/embassy-visas/bulk")
@admin_required
def upload_embassy_visas():
    visa_type = request.form.get("visaType", "زيارة")
    if visa_type not in ALLOWED_TYPES:
        return jsonify({"error": "نوع التأشيرة غير صالح"}), 400
    files = request.files.getlist("files")
    if not files:
        return jsonify({"error": "لم يتم اختيار ملفات PDF"}), 400
    saved, errors = [], []
    for file in files:
        original = secure_filename(file.filename or "")
        if not original.lower().endswith(".pdf"):
            errors.append({"file": original, "error": "الملف ليس PDF"})
            continue
        try:
            passport = clean_passport(Path(original).stem)
        except ValueError:
            errors.append({"file": original, "error": "اسم الملف لا يحتوي رقم جواز صالح"})
            continue
        stored = f"{passport}_{secrets.token_hex(8)}.pdf"
        target = UPLOAD_DIR / stored
        file.save(target)
        row = db.session.get(EmbassyVisa, passport)
        if row:
            old = UPLOAD_DIR / row.stored_filename
            if old.exists():
                old.unlink()
            row.visa_type = visa_type
            row.original_filename = original
            row.stored_filename = stored
            row.uploaded_at = datetime.now(timezone.utc)
        else:
            db.session.add(EmbassyVisa(
                passport_number=passport, visa_type=visa_type,
                original_filename=original, stored_filename=stored,
            ))
        saved.append(passport)
    db.session.commit()
    return jsonify({"saved": saved, "errors": errors, "count": len(saved)})


@app.get("/api/embassy-visas/<passport_number>/file")
def download_embassy_visa(passport_number):
    try:
        passport = clean_passport(passport_number)
    except ValueError:
        abort(400)
    row = db.session.get(EmbassyVisa, passport)
    if not row:
        abort(404)
    return send_from_directory(UPLOAD_DIR, row.stored_filename,
                               as_attachment=False, download_name=row.original_filename,
                               mimetype="application/pdf")


@app.get("/api/admin/embassy-visas")
@admin_required
def admin_list_visas():
    rows = EmbassyVisa.query.order_by(EmbassyVisa.uploaded_at.desc()).all()
    return jsonify([{
        "passportNumber": r.passport_number, "visaType": r.visa_type,
        "fileName": r.original_filename,
        "uploadedAt": r.uploaded_at.isoformat() if r.uploaded_at else None,
    } for r in rows])


@app.delete("/api/admin/embassy-visas/<passport_number>")
@admin_required
def admin_delete_visa(passport_number):
    row = db.session.get(EmbassyVisa, clean_passport(passport_number))
    if not row:
        return jsonify({"error": "التأشيرة غير موجودة"}), 404
    path = UPLOAD_DIR / row.stored_filename
    if path.exists():
        path.unlink()
    db.session.delete(row)
    db.session.commit()
    return jsonify({"ok": True})


@app.errorhandler(413)
def too_large(_error):
    return jsonify({"error": "حجم الملف أكبر من الحد المسموح (30 ميجابايت)"}), 413


with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=False)