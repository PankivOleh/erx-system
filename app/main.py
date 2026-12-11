"""Прототип ІС керованого обміну е-рецептами між клінікою та аптекою.

Демонструє мінімальний сценарій розд. 5.1 методички: автентифікація й роль, запит на обмін,
перевірка прав (RBAC + класифікація даних), перевірка згоди, валідація якості (JSON Schema),
передача даних аптеці (мінімізована проекція), журнал аудиту для ролі data governance.
"""
import hashlib
import hmac
import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import bcrypt
import jwt
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from jsonschema import Draft202012Validator, FormatChecker
from pydantic import BaseModel

from . import db
from .audit import log_event, now_iso, verify_chain

SECRET = os.environ.get("ERX_SECRET") or secrets.token_hex(32)
TOKEN_TTL_MIN = 30
MAX_LOGIN_FAILS, LOGIN_LOCK_MIN = 5, 15
MAX_CODE_FAILS, CODE_LOCK_MIN = 3, 30
VERIFY_WINDOW_MIN = 10
DEFAULT_VALIDITY_DAYS = 30
CONSENT_PURPOSE = "Передача даних е-рецепта аптеці для відпуску лікарського засобу"
CONSENT_VERSION = "1.0"

BASE = Path(__file__).parent
SCHEMA = json.loads((BASE / "prescription.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FormatChecker())

@asynccontextmanager
async def lifespan(_app):
    db.init_db()
    expire_prescriptions(None)   # UC-10: закриття прострочених під час запуску (у продакшні — cron щодня о 00:05)
    yield


app = FastAPI(title="Е-рецепт: керований обмін клініка → аптека", version="1.0", lifespan=lifespan)
bearer = HTTPBearer(auto_error=False)


# ---------------------------------------------------------------- helpers
def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse(ts: str | None) -> datetime | None:
    return datetime.fromisoformat(ts) if ts else None


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def hash_code(code: str, salt: str) -> str:
    return hashlib.sha256((salt + code).encode()).hexdigest()


def new_code() -> tuple[str, str, str]:
    code = f"{secrets.randbelow(10000):04d}"
    salt = secrets.token_hex(8)
    return code, salt, hash_code(code, salt)


def new_prescription_id() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(12))


def mask_name(last: str, first: str) -> str:
    return f"{last} {first[0]}."


def active_consent(conn, patient_id: str) -> bool:
    row = conn.execute(
        "SELECT status FROM consents WHERE patient_id=? AND purpose=? ORDER BY created_at DESC, rowid DESC LIMIT 1",
        (patient_id, CONSENT_PURPOSE),
    ).fetchone()
    return bool(row and row["status"] == "granted")


# ---------------------------------------------------------------- auth & RBAC
def current_user(request: Request, cred: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    if not cred:
        raise HTTPException(401, "Потрібна автентифікація")
    try:
        payload = jwt.decode(cred.credentials, SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "Недійсний або прострочений токен")
    with db.get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=? AND is_active=1", (payload["sub"],)).fetchone()
    if not row:
        raise HTTPException(401, "Користувача заблоковано або видалено")
    user = dict(row)
    user.pop("password_hash", None)
    request.state.user = user
    return user


def require_roles(*roles: str):
    """RBAC-перевірка на сервері: кожна відмова фіксується в журналі аудиту."""
    def dep(request: Request, user: dict = Depends(current_user)) -> dict:
        if user["role"] not in roles:
            with db.get_conn() as conn:
                log_event(conn, "ACCESS_DENIED", user=user, result="denied",
                          reason=f"{request.method} {request.url.path}: роль {user['role']} не має доступу",
                          ip=client_ip(request))
            raise HTTPException(403, "Доступ заборонено для вашої ролі")
        return user
    return dep


class LoginIn(BaseModel):
    username: str
    password: str


@app.post("/api/auth/login")
def login(body: LoginIn, request: Request):
    ip = client_ip(request)
    with db.get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username=?", (body.username,)).fetchone()
        if not row:
            log_event(conn, "LOGIN_FAILED", result="denied", reason=f"невідомий логін {body.username[:30]}", ip=ip)
            raise HTTPException(401, "Невірний логін або пароль")
        user = dict(row)
        locked = parse(user["locked_until"])
        if locked and locked > utcnow():
            log_event(conn, "LOGIN_FAILED", user=user, result="denied", reason="обліковий запис тимчасово заблоковано", ip=ip)
            raise HTTPException(423, "Обліковий запис тимчасово заблоковано. Спробуйте пізніше")
        if not user["is_active"] or not bcrypt.checkpw(body.password.encode(), user["password_hash"].encode()):
            fails = user["failed_logins"] + 1
            lock = (utcnow() + timedelta(minutes=LOGIN_LOCK_MIN)).isoformat() if fails >= MAX_LOGIN_FAILS else None
            conn.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?",
                         (0 if lock else fails, lock, user["id"]))
            log_event(conn, "LOGIN_FAILED", user=user, result="denied", reason="невірний пароль", ip=ip)
            raise HTTPException(401, "Невірний логін або пароль")
        conn.execute("UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=?", (user["id"],))
        log_event(conn, "LOGIN_SUCCESS", user=user, ip=ip)
    token = jwt.encode({"sub": user["id"], "role": user["role"],
                        "exp": utcnow() + timedelta(minutes=TOKEN_TTL_MIN)}, SECRET, algorithm="HS256")
    return {"access_token": token, "token_type": "bearer", "role": user["role"],
            "full_name": user["full_name"], "expires_in_min": TOKEN_TTL_MIN}


@app.get("/api/me")
def me(user: dict = Depends(current_user)):
    with db.get_conn() as conn:
        org = conn.execute("SELECT name FROM organizations WHERE id=?", (user["org_id"],)).fetchone()
    return {"id": user["id"], "full_name": user["full_name"], "role": user["role"],
            "organization": org["name"] if org else None}


# ---------------------------------------------------------------- reference data
@app.get("/api/medications")
def medications(user: dict = Depends(current_user)):
    with db.get_conn() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM medications ORDER BY inn")]


@app.get("/api/patients")
def patients(user: dict = Depends(require_roles("doctor"))):
    with db.get_conn() as conn:
        rows = conn.execute("SELECT id, last_name, first_name, birth_date FROM patients WHERE clinic_id=?",
                            (user["org_id"],)).fetchall()
        return [dict(r) | {"has_consent": active_consent(conn, r["id"])} for r in rows]


@app.get("/api/patients/{patient_id}/medical-card")
def medical_card(patient_id: str, request: Request, user: dict = Depends(require_roles("doctor"))):
    with db.get_conn() as conn:
        row = conn.execute("SELECT * FROM patients WHERE id=? AND clinic_id=?", (patient_id, user["org_id"])).fetchone()
        if not row:
            raise HTTPException(404, "Пацієнта не знайдено у вашій клініці")
        log_event(conn, "MEDICAL_CARD_VIEWED", user=user, patient_id=patient_id, ip=client_ip(request))
        return dict(row)


# ---------------------------------------------------------------- consent (UC-06)
class ConsentIn(BaseModel):
    action: str  # grant | revoke
    patient_id: str | None = None  # лише для лікаря (AC1 «на прийомі»)


def _record_consent(conn, patient_id: str, action: str, method: str, user: dict, ip):
    if action not in ("grant", "revoke"):
        raise HTTPException(422, "action має бути grant або revoke")
    status = "granted" if action == "grant" else "revoked"
    conn.execute("INSERT INTO consents VALUES (?,?,?,?,?,?,?,?)",
                 (db.new_id("cns"), patient_id, CONSENT_PURPOSE, CONSENT_VERSION, method, user["id"], status, now_iso()))
    log_event(conn, "CONSENT_GRANTED" if status == "granted" else "CONSENT_REVOKED",
              user=user, patient_id=patient_id, reason=f"спосіб: {method}", ip=ip)
    return {"patient_id": patient_id, "status": status, "purpose": CONSENT_PURPOSE, "version": CONSENT_VERSION}


@app.get("/api/consent")
def consent_status(user: dict = Depends(require_roles("patient"))):
    with db.get_conn() as conn:
        rows = conn.execute("SELECT purpose, text_version, method, status, created_at FROM consents "
                            "WHERE patient_id=? ORDER BY created_at DESC, rowid DESC", (user["patient_id"],)).fetchall()
        return {"active": active_consent(conn, user["patient_id"]), "purpose": CONSENT_PURPOSE,
                "version": CONSENT_VERSION, "history": [dict(r) for r in rows]}


@app.post("/api/consent")
def consent_change(body: ConsentIn, request: Request, user: dict = Depends(require_roles("patient", "doctor"))):
    with db.get_conn() as conn:
        if user["role"] == "patient":
            return _record_consent(conn, user["patient_id"], body.action, "self_service", user, client_ip(request))
        if body.action != "grant" or not body.patient_id:
            raise HTTPException(422, "Лікар може лише зафіксувати надання згоди пацієнтом на прийомі")
        if not conn.execute("SELECT 1 FROM patients WHERE id=? AND clinic_id=?", (body.patient_id, user["org_id"])).fetchone():
            raise HTTPException(404, "Пацієнта не знайдено у вашій клініці")
        return _record_consent(conn, body.patient_id, "grant", "at_visit", user, client_ip(request))


# ---------------------------------------------------------------- prescriptions: doctor (UC-02, UC-03)
def validate_prescription(conn, data: dict) -> list[str]:
    errors = [f"{'/'.join(map(str, e.path)) or 'body'}: {e.message}" for e in VALIDATOR.iter_errors(data)]
    if errors:
        return errors
    if not conn.execute("SELECT 1 FROM medications WHERE inn=? AND dosage_form=? AND strength=?",
                        (data["medication_inn"], data["dosage_form"], data["strength"])).fetchone():
        errors.append("medication: препарату з такою формою та дозуванням немає в довіднику МНН")
    valid_until = date.fromisoformat(data["valid_until"])
    today = utcnow().date()
    if valid_until < today:
        errors.append("valid_until: термін дії не може бути в минулому")
    if valid_until > today + timedelta(days=365):
        errors.append("valid_until: термін дії не може перевищувати 1 рік")
    return errors


@app.post("/api/prescriptions", status_code=201)
def create_prescription(data: dict, request: Request, user: dict = Depends(require_roles("doctor"))):
    ip = client_ip(request)
    with db.get_conn() as conn:
        patient = conn.execute("SELECT * FROM patients WHERE id=? AND clinic_id=?",
                               (data.get("patient_id"), user["org_id"])).fetchone()
        if not patient:
            log_event(conn, "VALIDATION_FAILED", user=user, result="error", reason="пацієнта не знайдено", ip=ip)
            raise HTTPException(404, "Пацієнта не знайдено у вашій клініці")
        if not active_consent(conn, patient["id"]):
            log_event(conn, "CONSENT_MISSING", user=user, patient_id=patient["id"], result="denied",
                      reason="немає чинної згоди на передачу даних е-рецепта", ip=ip)
            raise HTTPException(409, "Пацієнт не надав згоди на обмін даними е-рецепта (UC-06)")
        data = dict(data)
        data.setdefault("valid_until", (utcnow().date() + timedelta(days=DEFAULT_VALIDITY_DAYS)).isoformat())
        errors = validate_prescription(conn, data)
        if errors:
            log_event(conn, "VALIDATION_FAILED", user=user, patient_id=patient["id"], result="error",
                      reason="; ".join(errors)[:500], ip=ip)
            raise HTTPException(422, {"message": "Дані рецепта не пройшли перевірку якості", "errors": errors})
        code, salt, code_hash = new_code()
        rx_id, ts = new_prescription_id(), now_iso()
        conn.execute(
            "INSERT INTO prescriptions (id, patient_id, doctor_id, clinic_id, medication_inn, dosage_form, strength,"
            " quantity, dosage_instruction, diagnosis_code, issued_at, valid_until, status, status_changed_at,"
            " code_salt, code_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rx_id, patient["id"], user["id"], user["org_id"], data["medication_inn"], data["dosage_form"],
             data["strength"], data["quantity"], data["dosage_instruction"], data.get("diagnosis_code"),
             ts, data["valid_until"], "active", ts, salt, code_hash),
        )
        log_event(conn, "PRESCRIPTION_CREATED", user=user, prescription_id=rx_id, patient_id=patient["id"], ip=ip)
    return {"prescription_id": rx_id, "status": "active", "valid_until": data["valid_until"],
            "sms_simulation": {"to": patient["phone"][:6] + "****" + patient["phone"][-2:],
                               "text": f"Е-рецепт {rx_id}. Код підтвердження: {code}. Назвіть його лише фармацевту."}}


@app.get("/api/prescriptions")
def my_issued(user: dict = Depends(require_roles("doctor"))):
    with db.get_conn() as conn:
        rows = conn.execute(
            "SELECT r.id, r.medication_inn, r.dosage_form, r.strength, r.quantity, r.issued_at, r.valid_until, r.status,"
            " p.last_name || ' ' || p.first_name AS patient FROM prescriptions r JOIN patients p ON p.id=r.patient_id"
            " WHERE r.doctor_id=? ORDER BY r.issued_at DESC", (user["id"],)).fetchall()
        return [dict(r) for r in rows]


class CancelIn(BaseModel):
    reason: str


@app.post("/api/prescriptions/{rx_id}/cancel")
def cancel(rx_id: str, body: CancelIn, request: Request, user: dict = Depends(require_roles("doctor"))):
    with db.get_conn() as conn:
        cur = conn.execute(
            "UPDATE prescriptions SET status='cancelled', status_changed_at=?, cancel_reason=?, code_hash=NULL"
            " WHERE id=? AND doctor_id=? AND status='active'", (now_iso(), body.reason[:200], rx_id, user["id"]))
        if cur.rowcount != 1:
            log_event(conn, "PRESCRIPTION_CANCELLED", user=user, prescription_id=rx_id, result="denied",
                      reason="рецепт не активний або виписаний іншим лікарем", ip=client_ip(request))
            raise HTTPException(409, "Анулювати можна лише власний активний рецепт")
        pid = conn.execute("SELECT patient_id FROM prescriptions WHERE id=?", (rx_id,)).fetchone()["patient_id"]
        log_event(conn, "PRESCRIPTION_CANCELLED", user=user, prescription_id=rx_id, patient_id=pid,
                  reason=body.reason[:200], ip=client_ip(request))
    return {"prescription_id": rx_id, "status": "cancelled"}


# ---------------------------------------------------------------- pharmacy (UC-04, UC-05)
class VerifyIn(BaseModel):
    prescription_id: str
    code: str


def pharmacy_projection(conn, rx) -> dict:
    """Мінімізована проекція: лише те, що потрібно для відпуску. Без медкартки, діагнозу, контактів."""
    p = conn.execute("SELECT last_name, first_name, birth_date FROM patients WHERE id=?", (rx["patient_id"],)).fetchone()
    doc = conn.execute("SELECT full_name FROM users WHERE id=?", (rx["doctor_id"],)).fetchone()
    clinic = conn.execute("SELECT name FROM organizations WHERE id=?", (rx["clinic_id"],)).fetchone()
    med = conn.execute("SELECT trade_names FROM medications WHERE inn=? AND dosage_form=? AND strength=?",
                       (rx["medication_inn"], rx["dosage_form"], rx["strength"])).fetchone()
    return {
        "prescription_id": rx["id"], "status": rx["status"],
        "medication_inn": rx["medication_inn"], "dosage_form": rx["dosage_form"], "strength": rx["strength"],
        "quantity": rx["quantity"], "dosage_instruction": rx["dosage_instruction"],
        "issued_at": rx["issued_at"], "valid_until": rx["valid_until"],
        "doctor": doc["full_name"], "clinic": clinic["name"],
        "patient": mask_name(p["last_name"], p["first_name"]), "patient_birth_year": p["birth_date"][:4],
        "allowed_trade_names": med["trade_names"].split(",") if med else [],
    }


@app.post("/api/pharmacy/verify")
def verify(body: VerifyIn, request: Request, user: dict = Depends(require_roles("pharmacist"))):
    ip = client_ip(request)
    rx_id = body.prescription_id.strip().upper()
    with db.get_conn() as conn:
        rx = conn.execute("SELECT * FROM prescriptions WHERE id=?", (rx_id,)).fetchone()
        if not rx:
            log_event(conn, "CODE_INVALID", user=user, prescription_id=rx_id, result="denied", reason="рецепт не знайдено", ip=ip)
            raise HTTPException(404, "Рецепт із такою парою ID і коду не знайдено")
        locked = parse(rx["code_locked_until"])
        if locked and locked > utcnow():
            log_event(conn, "CODE_INVALID", user=user, prescription_id=rx_id, patient_id=rx["patient_id"],
                      result="denied", reason="перевірку тимчасово заблоковано після невдалих спроб", ip=ip)
            raise HTTPException(423, "Перевірку рецепта тимчасово заблоковано через невдалі спроби введення коду")
        if rx["status"] != "active":
            log_event(conn, "PRESCRIPTION_VIEWED", user=user, prescription_id=rx_id, patient_id=rx["patient_id"],
                      result="denied", reason=f"статус {rx['status']}", ip=ip)
            raise HTTPException(409, {"message": "Рецепт не активний", "status": rx["status"],
                                      "status_changed_at": rx["status_changed_at"]})
        if not rx["code_hash"] or not hmac.compare_digest(hash_code(body.code.strip(), rx["code_salt"]), rx["code_hash"]):
            fails = rx["failed_code_attempts"] + 1
            lock = (utcnow() + timedelta(minutes=CODE_LOCK_MIN)).isoformat() if fails >= MAX_CODE_FAILS else None
            conn.execute("UPDATE prescriptions SET failed_code_attempts=?, code_locked_until=? WHERE id=?",
                         (0 if lock else fails, lock, rx_id))
            log_event(conn, "CODE_INVALID", user=user, prescription_id=rx_id, patient_id=rx["patient_id"],
                      result="denied", reason=f"невірний код (спроба {fails})" + ("; рецепт заблоковано" if lock else ""), ip=ip)
            raise HTTPException(404, "Рецепт із такою парою ID і коду не знайдено")
        if date.fromisoformat(rx["valid_until"]) < utcnow().date():
            log_event(conn, "PRESCRIPTION_VIEWED", user=user, prescription_id=rx_id, patient_id=rx["patient_id"],
                      result="denied", reason="термін дії минув", ip=ip)
            raise HTTPException(409, {"message": "Термін дії рецепта минув", "status": "expired"})
        if not active_consent(conn, rx["patient_id"]):
            # згоду відкликано: вже виписаний рецепт пацієнт може використати (UC-06 AC2), але фіксуємо подію
            reason = "згоду відкликано після виписки; доступ за кодом пацієнта"
        else:
            reason = None
        conn.execute("UPDATE prescriptions SET failed_code_attempts=0 WHERE id=?", (rx_id,))
        conn.execute("INSERT OR REPLACE INTO verifications VALUES (?,?,?)", (user["id"], rx_id, now_iso()))
        log_event(conn, "PRESCRIPTION_VIEWED", user=user, prescription_id=rx_id, patient_id=rx["patient_id"],
                  reason=reason, ip=ip)
        return pharmacy_projection(conn, rx)


class DispenseIn(BaseModel):
    prescription_id: str
    trade_name: str
    quantity: int


@app.post("/api/pharmacy/dispense")
def dispense(body: DispenseIn, request: Request, user: dict = Depends(require_roles("pharmacist"))):
    ip = client_ip(request)
    rx_id = body.prescription_id.strip().upper()
    with db.get_conn() as conn:
        v = conn.execute("SELECT verified_at FROM verifications WHERE pharmacist_id=? AND prescription_id=?",
                         (user["id"], rx_id)).fetchone()
        if not v or parse(v["verified_at"]) < utcnow() - timedelta(minutes=VERIFY_WINDOW_MIN):
            raise HTTPException(428, "Спершу перевірте рецепт за ID і кодом (UC-04); перевірка дійсна 10 хв")
        rx = conn.execute("SELECT * FROM prescriptions WHERE id=?", (rx_id,)).fetchone()
        med = conn.execute("SELECT trade_names FROM medications WHERE inn=? AND dosage_form=? AND strength=?",
                           (rx["medication_inn"], rx["dosage_form"], rx["strength"])).fetchone()
        errors = []
        if body.quantity < 1 or body.quantity > rx["quantity"]:
            errors.append(f"quantity: має бути від 1 до {rx['quantity']}")
        if not med or body.trade_name not in med["trade_names"].split(","):
            errors.append("trade_name: препарат не відповідає призначеному МНН / формі / дозуванню")
        if errors:
            log_event(conn, "VALIDATION_FAILED", user=user, prescription_id=rx_id, patient_id=rx["patient_id"],
                      result="error", reason="; ".join(errors), ip=ip)
            raise HTTPException(422, {"message": "Погашення відхилено", "errors": errors})
        ts = now_iso()
        # атомарна зміна статусу: друге одночасне погашення не пройде (NFR-09)
        cur = conn.execute(
            "UPDATE prescriptions SET status='dispensed', status_changed_at=?, pharmacy_id=?, pharmacist_id=?,"
            " dispensed_trade_name=?, dispensed_quantity=?, code_hash=NULL WHERE id=? AND status='active'",
            (ts, user["org_id"], user["id"], body.trade_name, body.quantity, rx_id))
        if cur.rowcount != 1:
            log_event(conn, "DISPENSE_CONFLICT", user=user, prescription_id=rx_id, patient_id=rx["patient_id"],
                      result="denied", reason="рецепт уже погашено або він не активний", ip=ip)
            raise HTTPException(409, "Рецепт уже погашено або він не активний")
        conn.execute("DELETE FROM verifications WHERE pharmacist_id=? AND prescription_id=?", (user["id"], rx_id))
        log_event(conn, "PRESCRIPTION_DISPENSED", user=user, prescription_id=rx_id, patient_id=rx["patient_id"],
                  reason=f"{body.trade_name} × {body.quantity}", ip=ip)
    return {"prescription_id": rx_id, "status": "dispensed", "dispensed_at": ts}


# ---------------------------------------------------------------- patient (UC-07)
@app.get("/api/patient/prescriptions")
def patient_prescriptions(user: dict = Depends(require_roles("patient"))):
    with db.get_conn() as conn:
        rows = conn.execute(
            "SELECT id, medication_inn, dosage_form, strength, quantity, dosage_instruction, issued_at, valid_until,"
            " status, status_changed_at FROM prescriptions WHERE patient_id=? ORDER BY issued_at DESC",
            (user["patient_id"],)).fetchall()
        return [dict(r) for r in rows]


@app.post("/api/patient/prescriptions/{rx_id}/new-code")
def patient_new_code(rx_id: str, request: Request, user: dict = Depends(require_roles("patient"))):
    with db.get_conn() as conn:
        code, salt, code_hash = new_code()
        cur = conn.execute(
            "UPDATE prescriptions SET code_salt=?, code_hash=?, failed_code_attempts=0, code_locked_until=NULL"
            " WHERE id=? AND patient_id=? AND status='active'", (salt, code_hash, rx_id, user["patient_id"]))
        if cur.rowcount != 1:
            raise HTTPException(404, "Активний рецепт не знайдено")
        log_event(conn, "CODE_REISSUED", user=user, prescription_id=rx_id, patient_id=user["patient_id"],
                  ip=client_ip(request))
    return {"prescription_id": rx_id, "sms_simulation": {"text": f"Новий код для е-рецепта {rx_id}: {code}"}}


# ---------------------------------------------------------------- data governance (UC-08, UC-09, UC-10)
@app.get("/api/audit")
def audit(request: Request, event_type: str | None = None, prescription_id: str | None = None,
          result: str | None = None, user_id: str | None = None, limit: int = 200,
          user: dict = Depends(require_roles("dg_admin"))):
    q, args = "SELECT * FROM audit_log WHERE 1=1", []
    for col, val in (("event_type", event_type), ("prescription_id", prescription_id),
                     ("result", result), ("user_id", user_id)):
        if val:
            q += f" AND {col}=?"
            args.append(val)
    q += " ORDER BY seq DESC LIMIT ?"
    args.append(max(1, min(limit, 1000)))
    with db.get_conn() as conn:
        rows = [dict(r) for r in conn.execute(q, args)]
        log_event(conn, "AUDIT_VIEWED", user=user, reason=f"фільтри: {event_type or '-'}/{prescription_id or '-'}/{result or '-'}",
                  ip=client_ip(request))
    return rows


@app.get("/api/audit/verify")
def audit_verify(user: dict = Depends(require_roles("dg_admin"))):
    with db.get_conn() as conn:
        return verify_chain(conn)


@app.get("/api/admin/users")
def list_users(user: dict = Depends(require_roles("dg_admin"))):
    with db.get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT u.id, u.username, u.full_name, u.role, o.name AS organization, u.is_active "
            "FROM users u LEFT JOIN organizations o ON o.id=u.org_id ORDER BY u.role, u.username")]


class UserActiveIn(BaseModel):
    is_active: bool


@app.post("/api/admin/users/{uid}/active")
def set_active(uid: str, body: UserActiveIn, request: Request, user: dict = Depends(require_roles("dg_admin"))):
    with db.get_conn() as conn:
        if conn.execute("UPDATE users SET is_active=? WHERE id=?", (int(body.is_active), uid)).rowcount != 1:
            raise HTTPException(404, "Користувача не знайдено")
        log_event(conn, "USER_UPDATED", user=user, reason=f"{uid}: is_active={body.is_active}", ip=client_ip(request))
    return {"id": uid, "is_active": body.is_active}


def expire_prescriptions(actor: dict | None) -> int:
    today = utcnow().date().isoformat()
    with db.get_conn() as conn:
        rows = conn.execute("SELECT id, patient_id FROM prescriptions WHERE status='active' AND valid_until < ?",
                            (today,)).fetchall()
        for r in rows:
            conn.execute("UPDATE prescriptions SET status='expired', status_changed_at=?, code_hash=NULL WHERE id=?",
                         (now_iso(), r["id"]))
            log_event(conn, "PRESCRIPTION_EXPIRED", user=actor, prescription_id=r["id"], patient_id=r["patient_id"],
                      reason="планувальник: термін дії минув")
    return len(rows)


@app.post("/api/admin/expire")
def run_expire(user: dict = Depends(require_roles("dg_admin"))):
    return {"expired": expire_prescriptions(user)}


# ---------------------------------------------------------------- frontend
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")


@app.get("/")
def index():
    return FileResponse(BASE / "static" / "index.html")
