# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The keys of an AuC record are write-only.

K and OPc authenticate a subscriber towards every network; whoever reads
them can clone the SIM. They used to come back in the answer to PUT /auc/,
in the operation log (and so in GET /operation_logs/), in webhooks and in
debug logs. Also covered here: an AuC record needs keys or the reference of
its credentials in the external AuC, and the key-based vector endpoints
refuse a record of the external AuC."""
import json

import pytest
import requests

from database import AUC, AUC_SECRET_COLUMNS, Database
from logtool import LogTool
from pyhss_config import config

base_url = "http://localhost:8080"
KI = "fad51018f65affc04e6d56d699df3a76"
OPC = "44d51018f65affc04e6d56d699df3a77"
SECRETS = {"ki": KI, "opc": OPC, "des": "0123456789abcdefdes", "kid": "kid-secret-1",
           "psk": "psk-secret-12345", "adm1": "adm-secret-1"}


class Recorder:
    """Stands in for Redis: keeps what would be sent to webhooks and logs."""

    def __init__(self):
        self.sent = []

    def sendMessage(self, **kwargs):  # noqa: N802
        self.sent.append(kwargs)

    def sendLogMessage(self, **kwargs):  # noqa: N802
        self.sent.append(kwargs)

    def __getattr__(self, name):
        return lambda *args, **kwargs: ""


@pytest.fixture
def database(tmp_path, monkeypatch):
    monkeypatch.setitem(config["database"], "database", str(tmp_path / "keys.db"))
    monkeypatch.setitem(config, "webhooks", {"enabled": True, "endpoints": ["http://127.0.0.1:1/hook"]})
    db = Database(LogTool(config), main_service=True)
    db.redisMessaging = Recorder()
    yield db
    db.engine.dispose()


def assert_no_secret(text, where):
    for name, value in SECRETS.items():
        assert value not in text, f"{name} must not appear in {where}"


def test_operation_log_holds_no_keys(database):
    database.CreateObj(AUC, dict(SECRETS, auc_id=1, amf="8000", sqn=1, imsi="001010000000201"))
    database.UpdateObj(AUC, {"ki": "00" * 16, "sim_vendor": "vendor-a"}, 1)
    database.DeleteObj(AUC, 1)
    logs = json.dumps(database.get_all_operation_logs_by_table("auc", 0, 50))
    assert_no_secret(logs, "the operation log")
    assert "00" * 16 not in logs
    # The log still shows that the key was changed and everything else in clear.
    assert "ki: [redacted]" in logs and "vendor-a" in logs


def test_webhooks_hold_no_keys(database):
    database.CreateObj(AUC, dict(SECRETS, auc_id=1, amf="8000", sqn=1, imsi="001010000000201"))
    database.UpdateObj(AUC, {"sim_vendor": "vendor-a"}, 1)
    webhooks = [message for message in database.redisMessaging.sent if message.get("queue") == "webhook"]
    assert len(webhooks) == 2
    assert_no_secret(json.dumps(webhooks), "a webhook")
    assert "001010000000201" in json.dumps(webhooks)


def test_debug_log_holds_no_keys(database, capsys):
    database.CreateObj(AUC, dict(SECRETS, auc_id=1, amf="8000", sqn=1, imsi="001010000000201"))
    database.UpdateObj(AUC, {"opc": OPC}, 1)
    database.Get_AuC(imsi="001010000000201")
    database.Get_Vectors_AuC(1, "air", plmn="00f110")
    database.Get_Vectors_AuC(1, "sip_auth", plmn="00f110")
    captured = capsys.readouterr()
    assert_no_secret(captured.out + captured.err + json.dumps(database.redisMessaging.sent), "the log")


def test_rollback_of_an_update_keeps_the_current_key(database):
    database.CreateObj(AUC, dict(SECRETS, auc_id=1, amf="8000", sqn=1, imsi="001010000000201"))
    database.UpdateObj(AUC, {"ki": "00" * 16, "sim_vendor": "vendor-a"}, 1, False, "update-1")
    message = database.rollback_change_by_operation_id("update-1")
    record = database.GetObj(AUC, 1)
    assert record["sim_vendor"] is None, message
    assert record["ki"] == "00" * 16, "the old key is not in the log and cannot come back"


def test_rollback_of_a_delete_is_refused(database):
    database.CreateObj(AUC, dict(SECRETS, auc_id=1, amf="8000", sqn=1, imsi="001010000000201"))
    database.DeleteObj(AUC, 1, False, "delete-1")
    message = database.rollback_change_by_operation_id("delete-1")
    assert "Cannot roll back" in str(message)
    with pytest.raises(ValueError):
        database.GetObj(AUC, 1)


def test_upgrade_removes_keys_from_an_existing_operation_log(database):
    import sqlalchemy
    from database import Base
    from databaseSchema import DatabaseSchema

    old = "\r\n\r\n".join(f"{name}: [NoneType] None ----> [str] {value}" for name, value in SECRETS.items())
    old += "\r\n\r\namf: [NoneType] None ----> [str] 8000"
    with database.engine.connect() as conn:
        conn.execute(sqlalchemy.text(
            "INSERT INTO operation_log (item_id, operation_id, operation, changes, table_name) "
            "VALUES (7, 'op-1', 'INSERT', :changes, 'auc')"), {"changes": old})
        conn.execute(sqlalchemy.text("UPDATE database_schema_version SET upgrade_id = 8"))
        conn.commit()
    DatabaseSchema(LogTool(config), Base, database.engine, True).upgrade_add_external_auc()
    with database.engine.connect() as conn:
        changes = conn.execute(sqlalchemy.text("SELECT changes FROM operation_log WHERE operation_id = 'op-1'")).scalar()
    assert_no_secret(changes, "the upgraded operation log")
    assert "amf: [NoneType] None ----> [str] 8000" in changes


# --- API ---------------------------------------------------------------------

@pytest.fixture
def api(create_test_db, run_pyhss_api):
    created = []

    def put(body):
        response = requests.put(base_url + "/auc/", json=body)
        if response.status_code == 200:
            created.append(response.json()["auc_id"])
        return response

    yield put
    for auc_id in created:
        requests.delete(f"{base_url}/auc/{auc_id}")


def test_api_put_answer_holds_no_keys(api):
    response = api(dict(SECRETS, amf="8000", sqn=1, imsi="001010000000211"))
    assert response.status_code == 200
    assert not set(AUC_SECRET_COLUMNS) & set(response.json()), "the answer repeats no key"
    assert_no_secret(response.text, "the answer to PUT /auc/")
    assert_no_secret(requests.get(base_url + "/operation_logs/list?page=1&page_size=50").text, "GET /operation_logs/list")


def test_api_record_needs_keys_or_a_reference(api):
    response = api({"amf": "8000", "imsi": "001010000000212"})
    assert response.status_code == 400 and "auc_reference" in response.json()["reason"]
    assert api({"amf": "8000", "imsi": "001010000000212", "ki": KI}).status_code == 400
    assert api({"amf": "8000", "imsi": "001010000000212", "auth_backend": "external"}).status_code == 400
    assert api({"amf": "8000", "imsi": "001010000000212", "auth_backend": "hsm", "ki": KI, "opc": OPC}).status_code == 400
    assert api({"amf": "8000", "imsi": "001010000000212", "auth_backend": "external", "auc_reference": "a b"}).status_code == 400


def test_api_external_record_without_keys(api):
    response = api({"amf": "8000", "imsi": "001010000000213", "auth_backend": "external", "auc_reference": "sim-213"})
    assert response.status_code == 200, response.text
    auc_id = response.json()["auc_id"]
    record = requests.get(f"{base_url}/auc/{auc_id}").json()
    assert record["auth_backend"] == "external" and record["auc_reference"] == "sim-213"
    # Taking the reference away would leave a record that cannot authenticate.
    assert requests.patch(f"{base_url}/auc/{auc_id}", json={"auc_reference": None}).status_code == 400
    assert requests.patch(f"{base_url}/auc/{auc_id}", json={"auth_backend": "local"}).status_code == 400
    assert requests.patch(f"{base_url}/auc/{auc_id}", json={"auc_reference": "sim-213b"}).status_code == 200
