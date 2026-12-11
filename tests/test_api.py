"""Автотести прототипу: по одному або більше сценарію на кожен основний UC, включно з негативними.

ID тест-кейсів (TC-xx) збігаються з таблицею тестових сценаріїв у звіті.
"""
import threading
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient

from app import db
from app import main


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "test.sqlite3"))
    db.init_db()
    with TestClient(main.app) as c:
        yield c


def login(c, username, password=db.DEMO_PASSWORD):
    r = c.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


RX = {"patient_id": "pat-0001", "medication_inn": "Amoxicillin", "dosage_form": "капсули",
      "strength": "500 мг", "quantity": 2, "dosage_instruction": "По 1 капсулі 3 рази на день"}


def issue(c, h, **over):
    body = dict(RX, **over)
    return c.post("/api/prescriptions", json=body, headers=h)


def code_of(resp):
    return resp.json()["sms_simulation"]["text"].split("Код підтвердження: ")[1][:4]


def audit(c, **params):
    return c.get("/api/audit", params=params, headers=login(c, "dgadmin")).json()


# ---------------- UC-01
def test_tc01_login_success_returns_role(client):
    r = client.post("/api/auth/login", json={"username": "doctor", "password": "demo1234"})
    assert r.status_code == 200 and r.json()["role"] == "doctor"


def test_tc02_wrong_password_and_lockout(client):
    for _ in range(5):
        assert client.post("/api/auth/login", json={"username": "doctor", "password": "x"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "doctor", "password": "demo1234"}).status_code == 423
    assert any(e["reason"] == "невірний пароль" for e in audit(client, event_type="LOGIN_FAILED"))


def test_tc03_no_token_rejected(client):
    assert client.get("/api/prescriptions").status_code == 401


# ---------------- UC-02
def test_tc04_issue_prescription(client):
    h = login(client, "doctor")
    r = issue(client, h)
    assert r.status_code == 201
    rx_id = r.json()["prescription_id"]
    assert len(rx_id) == 12 and r.json()["status"] == "active"
    ev = audit(client, event_type="PRESCRIPTION_CREATED")
    assert ev[0]["prescription_id"] == rx_id and ev[0]["patient_ref"].startswith("P-")


def test_tc05_default_validity_30_days(client):
    r = issue(client, login(client, "doctor"))
    assert r.json()["valid_until"] == (date.today() + timedelta(days=30)).isoformat()


def test_tc06_validation_fails_past_date_and_bad_quantity(client):
    h = login(client, "doctor")
    r = issue(client, h, quantity=0, valid_until=(date.today() - timedelta(days=1)).isoformat())
    assert r.status_code == 422
    assert any("quantity" in e for e in r.json()["detail"]["errors"])
    r = issue(client, h, valid_until=(date.today() - timedelta(days=1)).isoformat())
    assert r.status_code == 422 and "минулому" in str(r.json())
    assert audit(client, event_type="VALIDATION_FAILED")


def test_tc07_unknown_medication_rejected(client):
    r = issue(client, login(client, "doctor"), medication_inn="Unobtainium")
    assert r.status_code == 422 and "довіднику" in str(r.json())


def test_tc08_no_consent_blocks_issue(client):
    r = issue(client, login(client, "doctor"), patient_id="pat-0002")
    assert r.status_code == 409
    assert audit(client, event_type="CONSENT_MISSING")[0]["result"] == "denied"


def test_tc09_pharmacist_cannot_issue(client):
    r = issue(client, login(client, "pharmacist"))
    assert r.status_code == 403
    assert audit(client, event_type="ACCESS_DENIED")


def test_tc10_doctor_of_other_clinic_cannot_issue_for_patient(client):
    assert issue(client, login(client, "doctor2")).status_code == 404


# ---------------- UC-04
def test_tc11_verify_returns_minimal_projection(client):
    r = issue(client, login(client, "doctor"), diagnosis_code="J20.9")
    rx_id, code = r.json()["prescription_id"], code_of(r)
    v = client.post("/api/pharmacy/verify", json={"prescription_id": rx_id, "code": code}, headers=login(client, "pharmacist"))
    assert v.status_code == 200
    body = v.json()
    assert body["patient"] == "Коваленко М." and body["patient_birth_year"] == "1985"
    for forbidden in ("diagnosis_code", "medical_card", "phone", "patient_id", "birth_date", "code_hash"):
        assert forbidden not in body
    assert "J20.9" not in v.text and "астма" not in v.text
    assert audit(client, event_type="PRESCRIPTION_VIEWED")[0]["prescription_id"] == rx_id


def test_tc12_wrong_code_reveals_nothing_and_locks_after_3(client):
    r = issue(client, login(client, "doctor"))
    rx_id, code = r.json()["prescription_id"], code_of(r)
    bad = "0000" if code != "0000" else "1111"
    ph = login(client, "pharmacist")
    for _ in range(3):
        v = client.post("/api/pharmacy/verify", json={"prescription_id": rx_id, "code": bad}, headers=ph)
        assert v.status_code == 404 and "medication_inn" not in v.text
    v = client.post("/api/pharmacy/verify", json={"prescription_id": rx_id, "code": code}, headers=ph)
    assert v.status_code == 423


def test_tc13_pharmacist_cannot_open_medical_card(client):
    r = client.get("/api/patients/pat-0001/medical-card", headers=login(client, "pharmacist"))
    assert r.status_code == 403
    assert "medical-card" in audit(client, event_type="ACCESS_DENIED")[0]["reason"]


# ---------------- UC-05
def _verified(client, ph="pharmacist"):
    r = issue(client, login(client, "doctor"))
    rx_id, code = r.json()["prescription_id"], code_of(r)
    h = login(client, ph)
    assert client.post("/api/pharmacy/verify", json={"prescription_id": rx_id, "code": code}, headers=h).status_code == 200
    return rx_id, code, h


def test_tc14_dispense_success_then_reuse_blocked(client):
    rx_id, code, h = _verified(client)
    d = client.post("/api/pharmacy/dispense", json={"prescription_id": rx_id, "trade_name": "Амоксил", "quantity": 2}, headers=h)
    assert d.status_code == 200 and d.json()["status"] == "dispensed"
    v = client.post("/api/pharmacy/verify", json={"prescription_id": rx_id, "code": code}, headers=h)
    assert v.status_code == 409


def test_tc15_dispense_without_verify_rejected(client):
    r = issue(client, login(client, "doctor"))
    d = client.post("/api/pharmacy/dispense", json={"prescription_id": r.json()["prescription_id"], "trade_name": "Амоксил", "quantity": 1},
                    headers=login(client, "pharmacist"))
    assert d.status_code == 428


def test_tc16_dispense_wrong_drug_or_quantity_rejected(client):
    rx_id, _, h = _verified(client)
    assert client.post("/api/pharmacy/dispense", json={"prescription_id": rx_id, "trade_name": "Сумамед", "quantity": 1}, headers=h).status_code == 422
    assert client.post("/api/pharmacy/dispense", json={"prescription_id": rx_id, "trade_name": "Амоксил", "quantity": 5}, headers=h).status_code == 422


def test_tc17_concurrent_dispense_only_one_succeeds(client):
    r = issue(client, login(client, "doctor"))
    rx_id, code = r.json()["prescription_id"], code_of(r)
    heads = [login(client, "pharmacist"), login(client, "pharmacist2")]
    for h in heads:
        assert client.post("/api/pharmacy/verify", json={"prescription_id": rx_id, "code": code}, headers=h).status_code == 200
    results = []
    def go(h):
        results.append(client.post("/api/pharmacy/dispense", json={"prescription_id": rx_id, "trade_name": "Амоксил", "quantity": 1}, headers=h).status_code)
    ts = [threading.Thread(target=go, args=(h,)) for h in heads]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sorted(results) == [200, 409]


# ---------------- UC-03, UC-06, UC-07
def test_tc18_cancel_own_prescription_only(client):
    r = issue(client, login(client, "doctor"))
    rx_id = r.json()["prescription_id"]
    assert client.post(f"/api/prescriptions/{rx_id}/cancel", json={"reason": "x"}, headers=login(client, "doctor2")).status_code == 409
    assert client.post(f"/api/prescriptions/{rx_id}/cancel", json={"reason": "помилка дозування"}, headers=login(client, "doctor")).status_code == 200
    v = client.post("/api/pharmacy/verify", json={"prescription_id": rx_id, "code": code_of(r)}, headers=login(client, "pharmacist"))
    assert v.status_code == 409


def test_tc19_consent_revoke_blocks_new_prescriptions(client):
    ph = login(client, "patient")
    assert client.post("/api/consent", json={"action": "revoke"}, headers=ph).json()["status"] == "revoked"
    assert issue(client, login(client, "doctor")).status_code == 409
    assert client.post("/api/consent", json={"action": "grant"}, headers=ph).status_code == 200
    assert issue(client, login(client, "doctor")).status_code == 201
    types = [e["event_type"] for e in audit(client)]
    assert "CONSENT_REVOKED" in types and "CONSENT_GRANTED" in types


def test_tc20_patient_sees_only_own_and_can_reissue_code(client):
    r = issue(client, login(client, "doctor"))
    rx_id, old = r.json()["prescription_id"], code_of(r)
    mine = client.get("/api/patient/prescriptions", headers=login(client, "patient")).json()
    assert [x["id"] for x in mine] == [rx_id]
    assert client.get("/api/patient/prescriptions", headers=login(client, "patient2")).json() == []
    new = client.post(f"/api/patient/prescriptions/{rx_id}/new-code", headers=login(client, "patient")).json()["sms_simulation"]["text"][-4:]
    ph = login(client, "pharmacist")
    if new != old:
        assert client.post("/api/pharmacy/verify", json={"prescription_id": rx_id, "code": old}, headers=ph).status_code == 404
    assert client.post("/api/pharmacy/verify", json={"prescription_id": rx_id, "code": new}, headers=ph).status_code == 200


# ---------------- UC-08, UC-10
def test_tc21_audit_only_for_dg_admin(client):
    for u in ("doctor", "pharmacist", "patient"):
        assert client.get("/api/audit", headers=login(client, u)).status_code == 403
    assert client.get("/api/audit", headers=login(client, "dgadmin")).status_code == 200


def test_tc22_audit_chain_detects_tampering(client):
    issue(client, login(client, "doctor"))
    h = login(client, "dgadmin")
    assert client.get("/api/audit/verify", headers=h).json()["valid"] is True
    with db.get_conn() as conn:
        with pytest.raises(Exception):
            conn.execute("UPDATE audit_log SET reason='підроблено' WHERE seq=1")
        conn.execute("DROP TRIGGER audit_no_update")          # імітація зловмисника з доступом до БД
        conn.execute("UPDATE audit_log SET reason='підроблено' WHERE seq=1")
    res = client.get("/api/audit/verify", headers=h).json()
    assert res["valid"] is False and res["broken_at_seq"] == 1


def test_tc23_expire_job(client):
    r = issue(client, login(client, "doctor"))
    rx_id = r.json()["prescription_id"]
    with db.get_conn() as conn:  # моделюємо, що термін дії минув
        conn.execute("UPDATE prescriptions SET valid_until=? WHERE id=?", ((date.today() - timedelta(days=1)).isoformat(), rx_id))
    assert client.post("/api/admin/expire", headers=login(client, "dgadmin")).json()["expired"] == 1
    v = client.post("/api/pharmacy/verify", json={"prescription_id": rx_id, "code": code_of(r)}, headers=login(client, "pharmacist"))
    assert v.status_code == 409
