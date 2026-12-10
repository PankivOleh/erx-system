"""Шар доступу до даних: SQLite-схема, підключення та початкові (демо) дані."""
import os
import sqlite3
import uuid
from contextlib import contextmanager

import bcrypt

DB_PATH = os.environ.get("ERX_DB", os.path.join(os.path.dirname(__file__), "..", "erx.sqlite3"))

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('clinic', 'pharmacy', 'operator'))
);

CREATE TABLE IF NOT EXISTS patients (
    id TEXT PRIMARY KEY,
    last_name TEXT NOT NULL,
    first_name TEXT NOT NULL,
    birth_date TEXT NOT NULL,
    phone TEXT NOT NULL,
    clinic_id TEXT NOT NULL REFERENCES organizations(id),
    medical_card TEXT NOT NULL DEFAULT ''          -- особлива категорія: лише для лікаря
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('doctor', 'pharmacist', 'patient', 'dg_admin')),
    org_id TEXT REFERENCES organizations(id),
    patient_id TEXT REFERENCES patients(id),
    is_active INTEGER NOT NULL DEFAULT 1,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT
);

CREATE TABLE IF NOT EXISTS medications (
    inn TEXT NOT NULL,
    dosage_form TEXT NOT NULL,
    strength TEXT NOT NULL,
    trade_names TEXT NOT NULL,                      -- через кому
    PRIMARY KEY (inn, dosage_form, strength)
);

CREATE TABLE IF NOT EXISTS consents (
    id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL REFERENCES patients(id),
    purpose TEXT NOT NULL,
    text_version TEXT NOT NULL,
    method TEXT NOT NULL CHECK (method IN ('self_service', 'at_visit')),
    recorded_by TEXT REFERENCES users(id),
    status TEXT NOT NULL CHECK (status IN ('granted', 'revoked')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS prescriptions (
    id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL REFERENCES patients(id),
    doctor_id TEXT NOT NULL REFERENCES users(id),
    clinic_id TEXT NOT NULL REFERENCES organizations(id),
    medication_inn TEXT NOT NULL,
    dosage_form TEXT NOT NULL,
    strength TEXT NOT NULL,
    quantity INTEGER NOT NULL,
    dosage_instruction TEXT NOT NULL,
    diagnosis_code TEXT,
    issued_at TEXT NOT NULL,
    valid_until TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'dispensed', 'cancelled', 'expired')),
    status_changed_at TEXT NOT NULL,
    code_salt TEXT,
    code_hash TEXT,
    failed_code_attempts INTEGER NOT NULL DEFAULT 0,
    code_locked_until TEXT,
    cancel_reason TEXT,
    pharmacy_id TEXT REFERENCES organizations(id),
    pharmacist_id TEXT REFERENCES users(id),
    dispensed_trade_name TEXT,
    dispensed_quantity INTEGER
);

CREATE TABLE IF NOT EXISTS verifications (
    pharmacist_id TEXT NOT NULL,
    prescription_id TEXT NOT NULL,
    verified_at TEXT NOT NULL,
    PRIMARY KEY (pharmacist_id, prescription_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    event_type TEXT NOT NULL,
    user_id TEXT,
    role TEXT,
    org_id TEXT,
    prescription_id TEXT,
    patient_ref TEXT,
    result TEXT NOT NULL CHECK (result IN ('success', 'denied', 'error')),
    reason TEXT,
    ip TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

-- Журнал аудиту: лише додавання (append-only)
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, isolation_level=None, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def get_conn():
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


def hash_password(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=10)).decode()


DEMO_PASSWORD = "demo1234"


def init_db(seed: bool = True) -> None:
    with get_conn() as conn:
        conn.executescript(SCHEMA)
        if not seed or conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return
        clinic, clinic2 = "org-clinic-1", "org-clinic-2"
        pharm, pharm2 = "org-pharm-1", "org-pharm-2"
        operator = "org-operator"
        conn.executemany(
            "INSERT INTO organizations VALUES (?,?,?)",
            [
                (clinic, "Клініка «Здоров'я» (Львів)", "clinic"),
                (clinic2, "Медичний центр «Добробут»", "clinic"),
                (pharm, "Аптека №1 «Подорожник»", "pharmacy"),
                (pharm2, "Аптека «Біла ромашка»", "pharmacy"),
                (operator, "Оператор системи е-рецептів", "operator"),
            ],
        )
        p1, p2 = "pat-0001", "pat-0002"
        conn.executemany(
            "INSERT INTO patients VALUES (?,?,?,?,?,?,?)",
            [
                (p1, "Коваленко", "Марія", "1985-04-12", "+380671112233", clinic,
                 "Діагноз: J20.9 гострий бронхіт. Алергія: пеніцилін. Анамнез: бронхіальна астма."),
                (p2, "Шевчук", "Андрій", "1972-09-30", "+380504445566", clinic,
                 "Діагноз: I10 есенціальна гіпертензія. Анамнез: цукровий діабет 2 типу."),
            ],
        )
        pw = hash_password(DEMO_PASSWORD)
        users = [
            ("usr-doc-1", "doctor", "Іваненко Олена Петрівна", "doctor", clinic, None),
            ("usr-doc-2", "doctor2", "Мельник Тарас Ігорович", "doctor", clinic2, None),
            ("usr-ph-1", "pharmacist", "Бондар Ірина Василівна", "pharmacist", pharm, None),
            ("usr-ph-2", "pharmacist2", "Ткачук Олег Романович", "pharmacist", pharm2, None),
            ("usr-pat-1", "patient", "Коваленко Марія", "patient", None, p1),
            ("usr-pat-2", "patient2", "Шевчук Андрій", "patient", None, p2),
            ("usr-dg-1", "dgadmin", "Адміністратор DG", "dg_admin", operator, None),
        ]
        conn.executemany(
            "INSERT INTO users (id, username, password_hash, full_name, role, org_id, patient_id)"
            " VALUES (?,?,?,?,?,?,?)",
            [(u[0], u[1], pw, u[2], u[3], u[4], u[5]) for u in users],
        )
        conn.executemany(
            "INSERT INTO medications VALUES (?,?,?,?)",
            [
                ("Amoxicillin", "капсули", "500 мг", "Амоксил,Оспамокс"),
                ("Azithromycin", "таблетки", "500 мг", "Сумамед,Азитрокс"),
                ("Metformin", "таблетки", "850 мг", "Глюкофаж,Сіофор"),
                ("Amlodipine", "таблетки", "5 мг", "Норваск,Амлодипін-Здоров'я"),
                ("Salbutamol", "аерозоль", "100 мкг/доза", "Вентолін,Сальбутамол"),
                ("Ibuprofen", "таблетки", "400 мг", "Нурофєн,Ібупрофен-Дарниця"),
            ],
        )
        # Пацієнтка Коваленко вже надала згоду (час — момент ініціалізації БД); Шевчук — ні.
        from datetime import datetime, timezone
        conn.execute(
            "INSERT INTO consents VALUES (?,?,?,?,?,?,?,?)",
            (new_id("cns"), p1, "Передача даних е-рецепта аптеці для відпуску лікарського засобу", "1.0",
             "self_service", "usr-pat-1", "granted", datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"
