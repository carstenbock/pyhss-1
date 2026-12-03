# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
"""External AuC end to end: Diameter request -> HSS -> mock AuC over mutual TLS.

The subscriber of these tests has no K and no OPc in the HSS database, only
the reference of its credentials in the AuC. The answers are checked the way
a USIM checks them: with the subscriber key, which only the test and the mock
AuC know."""
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("fastapi", reason="the mock AuC needs fastapi (requirements-test.txt)")
pytest.importorskip("uvicorn", reason="the mock AuC needs uvicorn (requirements-test.txt)")
if shutil.which("openssl") is None:
    pytest.skip("the test PKI needs openssl", allow_module_level=True)

import yaml  # noqa: E402

import external_auc  # noqa: E402
from database import APN, AUC, Database, SUBSCRIBER  # noqa: E402
from diameter import Diameter  # noqa: E402
from logtool import LogTool  # noqa: E402
from milenage import Milenage, xor  # noqa: E402
from pyhss_config import config  # noqa: E402

TOP = Path(__file__).resolve().parent.parent
REALM = "epc.mnc001.mcc001.3gppnetwork.org"
KI = bytes.fromhex("465b5ce8b199b49faa5f0a2ee238a6bc")
OPC = bytes.fromhex("cd63cb71954a9f4e48a5994e37a02baf")
AMF = bytes.fromhex("8000")
PLMN = "00f110"                                   # 001/01
IMSI_EXTERNAL = "001010000000101"                 # reference only, no keys in the HSS
IMSI_LOCAL = "001010000000102"                    # keys in the HSS, as before
IMSI_BOTH = "001010000000103"                     # external, keys still present
IMSI_UNKNOWN_IN_AUC = "001010000000104"


class NullMessaging:
    def __getattr__(self, name):
        return lambda *args, **kwargs: ""


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class MockAuc:
    def __init__(self, directory):
        self.directory = directory
        self.port = free_port()
        self.process = None
        subprocess.run([str(TOP / "mock_auc/make-test-pki.sh"), str(directory / "pki"), "localhost,127.0.0.1"],
                       check=True, capture_output=True)
        (directory / "keys.yaml").write_text(yaml.safe_dump({"subscribers": {
            "sim-101": {"ki": KI.hex(), "opc": OPC.hex(), "amf": "8000", "sqn": 0},
            "sim-103": {"ki": KI.hex(), "opc": OPC.hex()},
        }}))

    def start(self):
        pki = self.directory / "pki"
        env = dict(os.environ, MOCK_AUC_KEYS=str(self.directory / "keys.yaml"), MOCK_AUC_LISTEN_ADDRESS="127.0.0.1",
                   MOCK_AUC_LISTEN_PORT=str(self.port), MOCK_AUC_TLS_CERT=str(pki / "auc.crt"),
                   MOCK_AUC_TLS_KEY=str(pki / "auc.key"), MOCK_AUC_TLS_CA=str(pki / "ca.crt"))
        self.process = subprocess.Popen([sys.executable, "-m", "mock_auc"], cwd=TOP, env=env)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                assert self.process.poll() is None, "the mock AuC did not start"
                time.sleep(0.1)
        raise AssertionError("the mock AuC did not open its port")

    def stop(self):
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=10)
            self.process = None


@pytest.fixture
def auc(tmp_path):
    mock = MockAuc(tmp_path)
    mock.start()
    yield mock
    mock.stop()


def auc_settings(auc, **overrides):
    pki = auc.directory / "pki"
    block = {"enabled": True, "url": f"https://127.0.0.1:{auc.port}", "tls_cert": str(pki / "hss.crt"),
             "tls_key": str(pki / "hss.key"), "tls_ca": str(pki / "ca.crt"), "timeout": 2.0,
             "connect_timeout": 0.5, "on_failure": "fail", "down_hold_seconds": 0}
    block.update(overrides)
    return block


@pytest.fixture
def hss(tmp_path, monkeypatch, auc):
    monkeypatch.setitem(config["database"], "database", str(tmp_path / "auc.db"))
    monkeypatch.setitem(config["hss"], "OriginHost", "hss01")
    monkeypatch.setitem(config["hss"], "auth_backend", "local")
    monkeypatch.setitem(config["hss"], "external_auc", auc_settings(auc))

    db = Database(LogTool(config), main_service=True)
    db.CreateObj(APN, {"apn_id": 1, "apn": "internet", "apn_ambr_dl": 100000000, "apn_ambr_ul": 100000000})
    db.CreateObj(AUC, {"auc_id": 1, "amf": "8000", "imsi": IMSI_EXTERNAL, "auth_backend": "external", "auc_reference": "sim-101"})
    db.CreateObj(AUC, {"auc_id": 2, "ki": KI.hex(), "opc": OPC.hex(), "amf": "8000", "sqn": 0, "imsi": IMSI_LOCAL})
    db.CreateObj(AUC, {"auc_id": 3, "ki": KI.hex(), "opc": OPC.hex(), "amf": "8000", "sqn": 0, "imsi": IMSI_BOTH,
                       "auth_backend": "external", "auc_reference": "sim-103"})
    db.CreateObj(AUC, {"auc_id": 4, "amf": "8000", "imsi": IMSI_UNKNOWN_IN_AUC, "auth_backend": "external", "auc_reference": "sim-none"})
    for auc_id, imsi in ((1, IMSI_EXTERNAL), (2, IMSI_LOCAL), (3, IMSI_BOTH), (4, IMSI_UNKNOWN_IN_AUC)):
        db.CreateObj(SUBSCRIBER, {"auc_id": auc_id, "default_apn": 1, "apn_list": "1", "imsi": imsi, "msisdn": "49151000001%02d" % auc_id})

    node = Diameter.__new__(Diameter)
    node.logTool = LogTool(config)
    node.redisMessaging = NullMessaging()
    node.zn_enabled = False                      # no B-TID bookkeeping in these tests
    db.redisMessaging = NullMessaging()
    node.database = db
    node.OriginHost = node.string_to_hex("hss01")
    node.OriginRealm = node.string_to_hex(REALM)
    node.MNC = "01"
    node.MCC = "001"
    node.home_plmns = [("001", "01")]
    node.hostname = "hss01"
    node.auc = auc
    yield node
    db.engine.dispose()


# --- requests and answers -------------------------------------------------------

def answer_avps(node, answer):
    packet_vars, avps = node.decode_diameter_packet(bytes.fromhex(answer))
    return packet_vars, avps


def result_code(node, avps):
    value = node.get_avp_data(avps, 268)
    return int(value[0], 16) if value else None


def experimental_result(node, avps):
    result = next((avp for avp in avps if avp["avp_code"] == 297), None)
    if result is None:
        return None
    return int(dict(grouped(result.get("grouped_data") or result["misc_data"]))[298], 16)


def air(node, imsi, count=1, resync=None):
    avp = node.generate_avp(263, 40, node.string_to_hex("mme;1;1"))
    avp += node.generate_avp(264, 40, node.string_to_hex("mme01." + REALM))
    avp += node.generate_avp(296, 40, node.string_to_hex(REALM))
    avp += node.generate_avp(1, 40, node.string_to_hex(imsi))
    requested = node.generate_vendor_avp(1410, "c0", 10415, node.int_to_hex(count, 4))
    if resync:
        requested += node.generate_vendor_avp(1411, "c0", 10415, resync)
    avp += node.generate_vendor_avp(1408, "c0", 10415, requested)
    avp += node.generate_vendor_avp(1407, "c0", 10415, PLMN)
    packet = node.generate_diameter_packet("01", "c0", 318, 16777251, "00000001", "00000002", avp)
    packet_vars, avps = node.decode_diameter_packet(bytes.fromhex(packet))
    answer = node.Answer_16777251_318(packet_vars, avps)
    assert answer is not None, "an AIR must always be answered"
    return answer_avps(node, answer)


def grouped(data_hex):
    """(code, payload hex) of the AVPs in the payload of a grouped AVP."""
    data, position, result = bytes.fromhex(data_hex), 0, []
    while position < len(data):
        code = int.from_bytes(data[position:position + 4], "big")
        flags = data[position + 4]
        length = int.from_bytes(data[position + 5:position + 8], "big")
        header = 12 if flags & 0x80 else 8
        result.append((code, data[position + header:position + length].hex()))
        position += (length + 3) // 4 * 4
    return result


def eutran_vectors(node, avps):
    info = next(avp for avp in avps if avp["avp_code"] == 1413)
    vectors = []
    for code, payload in grouped(info.get("grouped_data") or info["misc_data"]):
        if code == 1414:
            fields = dict(grouped(payload))
            vectors.append({"rand": fields[1447], "xres": fields[1448], "autn": fields[1449], "kasme": fields[1450]})
    return vectors


def mar(node, imsi, application_id, scheme, resync=None):
    avp = node.generate_avp(263, 40, node.string_to_hex("scscf;1;1"))
    avp += node.generate_avp(264, 40, node.string_to_hex("scscf." + REALM))
    avp += node.generate_avp(296, 40, node.string_to_hex(REALM))
    avp += node.generate_avp(1, 40, node.string_to_hex(imsi + "@ims.mnc001.mcc001.3gppnetwork.org"))
    avp += node.generate_vendor_avp(601, "c0", 10415, node.string_to_hex("sip:" + imsi + "@ims.mnc001.mcc001.3gppnetwork.org"))
    item = node.generate_vendor_avp(608, "c0", 10415, node.string_to_hex(scheme))
    if resync:
        item += node.generate_vendor_avp(610, "c0", 10415, resync)
    avp += node.generate_vendor_avp(612, "c0", 10415, item)
    avp += node.generate_vendor_avp(607, "c0", 10415, node.int_to_hex(1, 4))
    packet = node.generate_diameter_packet("01", "c0", 303, application_id, "00000001", "00000002", avp)
    packet_vars, avps = node.decode_diameter_packet(bytes.fromhex(packet))
    handler = {16777216: node.Answer_16777216_303, 16777265: node.Answer_16777265_303,
               16777221: node.Answer_16777221_303}[application_id]
    return answer_avps(node, handler(packet_vars, avps))


def sip_vector(node, avps):
    item = next(avp for avp in avps if avp["avp_code"] == 612)
    fields = dict(grouped(item.get("grouped_data") or item["misc_data"]))
    return {"rand": fields[609][:32], "autn": fields[609][32:], "xres": fields[610], "ck": fields[625], "ik": fields[626]}


# --- what the USIM does ---------------------------------------------------------

def usim_check(vector):
    """Verify AUTN with the subscriber key (TS 33.102 section 6.3.3). Returns
    the SQN of the vector and the keys the USIM derives."""
    rand, autn = bytes.fromhex(vector["rand"]), bytes.fromhex(vector["autn"])
    res, ak = Milenage.f2_f5(KI, rand, OPC)
    sqn = xor(autn[:6], ak)
    mac_a, _ = Milenage.f1(KI, sqn, rand, OPC, AMF)
    assert autn[6:8] == AMF
    assert autn[8:] == mac_a, "AUTN was not made with this subscriber's key"
    assert bytes.fromhex(vector["xres"]) == res
    ck, ik = Milenage.f3(KI, rand, OPC), Milenage.f4(KI, rand, OPC)
    return {"sqn": int.from_bytes(sqn, "big"), "sqn_bytes": sqn, "ak": ak, "ck": ck, "ik": ik}


def auts_for(rand_hex, sqn_ms):
    """AUTS of a USIM whose highest accepted SQN is sqn_ms; MAC-S uses AMF 0000."""
    return Milenage(b"\x00\x00").generate_auts(KI, OPC, bytes.fromhex(rand_hex), sqn_ms).hex()


# --- tests -------------------------------------------------------------------------

def test_s6a_air_external_subscriber_gets_valid_vectors(hss):
    _, avps = air(hss, IMSI_EXTERNAL, count=2)
    assert result_code(hss, avps) == 2001
    vectors = eutran_vectors(hss, avps)
    assert len(vectors) == 2
    sqns = []
    for vector in vectors:
        usim = usim_check(vector)
        kasme = Milenage.generate_kasme(usim["ck"], usim["ik"], bytes.fromhex(PLMN), usim["sqn_bytes"], usim["ak"])
        assert bytes.fromhex(vector["kasme"]) == kasme, "KASME must be bound to the visited PLMN of the AIR"
        sqns.append(usim["sqn"])
    assert sqns[0] != sqns[1], "every vector has its own SQN"


def test_cx_mar_external_subscriber_gets_a_valid_vector(hss):
    _, avps = mar(hss, IMSI_EXTERNAL, 16777216, "Digest-AKAv1-MD5")
    assert result_code(hss, avps) == 2001
    vector = sip_vector(hss, avps)
    usim = usim_check(vector)
    assert bytes.fromhex(vector["ck"]) == usim["ck"] and bytes.fromhex(vector["ik"]) == usim["ik"]


def test_swx_mar_external_subscriber_gets_a_valid_vector(hss):
    _, avps = mar(hss, IMSI_EXTERNAL, 16777265, "EAP-AKA")
    assert result_code(hss, avps) == 2001
    usim_check(sip_vector(hss, avps))


def test_resync_round_trip_on_s6a(hss):
    _, avps = air(hss, IMSI_EXTERNAL)
    first = eutran_vectors(hss, avps)[0]
    # The USIM is far ahead of the AuC and answers the challenge with AUTS.
    sqn_ms = 5000 << 5
    _, avps = air(hss, IMSI_EXTERNAL, resync=first["rand"] + auts_for(first["rand"], sqn_ms))
    assert result_code(hss, avps) == 2001
    fresh = usim_check(eutran_vectors(hss, avps)[0])
    assert fresh["sqn"] > sqn_ms, "after the resync the AuC continues above the SQN of the USIM"
    assert fresh["sqn"] >> 5 == 5001


def test_resync_round_trip_on_cx(hss):
    _, avps = mar(hss, IMSI_EXTERNAL, 16777216, "Digest-AKAv1-MD5")
    first = sip_vector(hss, avps)
    sqn_ms = 7000 << 5
    _, avps = mar(hss, IMSI_EXTERNAL, 16777216, "Digest-AKAv1-MD5", resync=first["rand"] + auts_for(first["rand"], sqn_ms))
    assert usim_check(sip_vector(hss, avps))["sqn"] >> 5 == 7001


def test_auts_of_another_key_does_not_move_the_sqn(hss):
    _, avps = air(hss, IMSI_EXTERNAL)
    first = eutran_vectors(hss, avps)[0]
    before = usim_check(first)["sqn"]
    forged = Milenage(b"\x00\x00").generate_auts(bytes(16), OPC, bytes.fromhex(first["rand"]), 9000 << 5).hex()
    _, avps = air(hss, IMSI_EXTERNAL, resync=first["rand"] + forged)
    after = usim_check(eutran_vectors(hss, avps)[0])["sqn"]
    assert after >> 5 == (before >> 5) + 1, "an AUTS that fails MAC-S must not set the SQN"


def test_pool_serves_the_second_request_and_is_flushed_by_a_resync(hss, monkeypatch):
    monkeypatch.setitem(config["hss"], "external_auc", auc_settings(
        hss.auc, pool={"enabled": True, "depth": 3, "low_water": 0, "max_age_seconds": 600}))
    _, avps = air(hss, IMSI_EXTERNAL)
    first = eutran_vectors(hss, avps)[0]
    backend = hss.database._external_auc()
    key = ("sim-101", "EPS_AKA", "mnc01.mcc001.3gppnetwork.org")
    assert backend.pool.size(key) == 2
    hss.auc.stop()                                 # the pool answers without the AuC
    _, avps = air(hss, IMSI_EXTERNAL)
    assert result_code(hss, avps) == 2001
    assert usim_check(eutran_vectors(hss, avps)[0])["sqn"] != usim_check(first)["sqn"]
    hss.auc.start()
    sqn_ms = 6000 << 5
    _, avps = air(hss, IMSI_EXTERNAL, resync=first["rand"] + auts_for(first["rand"], sqn_ms))
    assert usim_check(eutran_vectors(hss, avps)[0])["sqn"] > sqn_ms, "a pooled vector would carry the old SQN"


def test_subscriber_unknown_in_the_auc(hss):
    _, avps = air(hss, IMSI_UNKNOWN_IN_AUC)
    assert experimental_result(hss, avps) == 5001 and result_code(hss, avps) is None
    _, avps = mar(hss, IMSI_UNKNOWN_IN_AUC, 16777216, "Digest-AKAv1-MD5")
    assert experimental_result(hss, avps) == 5001
    _, avps = mar(hss, IMSI_UNKNOWN_IN_AUC, 16777265, "EAP-AKA")
    assert experimental_result(hss, avps) == 5001


def test_auc_down_fails_with_the_code_of_each_interface(hss):
    # S6a has a transient code of its own (TS 29.272). Cx has none, so the
    # S-CSCF gets a protocol error it may retry. On SWx TS 29.273 clause
    # 8.1.2.1.2 asks for Result-Code DIAMETER_UNABLE_TO_COMPLY and defines no
    # transient codes; a third-party AAA server does not know 4181 there.
    hss.auc.stop()
    _, avps = air(hss, IMSI_EXTERNAL)
    assert experimental_result(hss, avps) == 4181       # DIAMETER_AUTHENTICATION_DATA_UNAVAILABLE
    packet_vars, avps = mar(hss, IMSI_EXTERNAL, 16777216, "Digest-AKAv1-MD5")
    assert result_code(hss, avps) == 3004               # DIAMETER_TOO_BUSY
    assert int(packet_vars["flags"], 16) & 0x20, "a protocol error carries the E bit"
    packet_vars, avps = mar(hss, IMSI_EXTERNAL, 16777265, "EAP-AKA")
    assert result_code(hss, avps) == 5012               # DIAMETER_UNABLE_TO_COMPLY
    assert experimental_result(hss, avps) is None, "TS 29.273 defines no 4181"
    assert not int(packet_vars["flags"], 16) & 0x20, "5012 is no protocol error"


def test_auc_down_does_not_touch_local_subscribers(hss):
    hss.auc.stop()
    _, avps = air(hss, IMSI_LOCAL)
    assert result_code(hss, avps) == 2001
    usim_check(eutran_vectors(hss, avps)[0])


def test_fallback_local_only_with_keys_in_the_database(hss, monkeypatch):
    monkeypatch.setitem(config["hss"], "external_auc", auc_settings(hss.auc, on_failure="fallback_local"))
    hss.auc.stop()
    _, avps = air(hss, IMSI_BOTH)
    assert result_code(hss, avps) == 2001
    usim_check(eutran_vectors(hss, avps)[0])
    _, avps = air(hss, IMSI_EXTERNAL)                    # no keys here: nothing to fall back to
    assert experimental_result(hss, avps) == 4181


def test_sip_digest_needs_the_key_and_is_refused(hss):
    _, avps = mar(hss, IMSI_EXTERNAL, 16777216, "Digest-MD5")
    assert experimental_result(hss, avps) == 5006       # DIAMETER_ERROR_AUTH_SCHEME_NOT_SUPPORTED


def test_feature_disabled_ignores_the_record_setting(hss, monkeypatch):
    monkeypatch.setitem(config["hss"], "external_auc", {"enabled": False})
    _, avps = air(hss, IMSI_BOTH)                        # computed from the keys in the database
    assert result_code(hss, avps) == 2001
    assert hss.database.GetObj(AUC, 3)["sqn"] == 100
    _, avps = air(hss, IMSI_EXTERNAL)                    # no keys and no AuC
    assert experimental_result(hss, avps) == 4181


def test_mock_auc_refuses_a_client_without_certificate(hss):
    client = external_auc.ExternalAucClient(f"https://127.0.0.1:{hss.auc.port}", tls_ca=str(hss.auc.directory / "pki/ca.crt"))
    with pytest.raises(external_auc.Unavailable):
        client.fetch("sim-101", "IMS_AKA")


def test_mock_auc_implements_the_published_specification():
    # The mock is the reference for implementers: what it accepts and returns
    # must be what docs/auc-vector-service-v1.yaml says.
    sys.path.insert(0, str(TOP))
    from mock_auc.app import KeyStore, create_app

    published = yaml.safe_load((TOP / "docs/auc-vector-service-v1.yaml").read_text())
    served = create_app(KeyStore({})).openapi()
    path = "/auc/v1/subscribers/{aucReference}/authentication-vectors"
    assert list(published["paths"]) == list(served["paths"]) == [path]
    assert set(published["paths"][path]["post"]["responses"]) == {"200", "400", "404", "409", "503"}
    assert set(published["paths"][path]["post"]["responses"]) <= set(served["paths"][path]["post"]["responses"]) | {"200"}

    def fields(schemas, name):
        schema = schemas[name]
        result = {}
        for field, definition in schema["properties"].items():
            if "anyOf" in definition:  # an optional field of the mock: the type or null
                definition = next(option for option in definition["anyOf"] if option.get("type") != "null")
            while "$ref" in definition and definition["$ref"].split("/")[-1] in schemas \
                    and "properties" not in schemas[definition["$ref"].split("/")[-1]]:
                definition = schemas[definition["$ref"].split("/")[-1]]
            result[field] = (definition.get("pattern"), definition.get("minimum"), definition.get("maximum"), definition.get("enum") and sorted(definition["enum"]))
        return sorted(schema.get("required", [])), result

    for name, served_name in (("AuthenticationVectorRequest",) * 2, ("ResynchronizationInfo",) * 2,
                              ("AvEpsAka",) * 2, ("AvImsAka",) * 2):
        published_required, published_fields = fields(published["components"]["schemas"], name)
        served_required, served_fields = fields(served["components"]["schemas"], served_name)
        assert published_required == served_required, name
        assert set(published_fields) == set(served_fields), name
        for field, (pattern, minimum, maximum, _) in published_fields.items():
            if pattern:
                assert served_fields[field][0] == pattern, f"{name}.{field}"
            if minimum is not None:
                assert served_fields[field][1:3] == (minimum, maximum), f"{name}.{field}"


# --- Zh (GBA): TS 29.109 clause 4.2 -------------------------------------------

def test_zh_vector_from_the_external_auc(hss):
    _, avps = mar(hss, IMSI_EXTERNAL, 16777221, "Digest-AKAv1-MD5")
    assert result_code(hss, avps) == 2001
    usim_check(sip_vector(hss, avps))


def test_zh_errors_carry_one_result_avp_with_the_code_of_ts_29109(hss):
    # A BSF of another vendor knows 5401 and 5012 on Zh and nothing else; the
    # answers used to carry 4181 (an S6a code) or 5001 in the Result-Code AVP
    # and in an Experimental-Result AVP at once, with the error bit.
    packet_vars, avps = mar(hss, IMSI_UNKNOWN_IN_AUC, 16777221, "Digest-AKAv1-MD5")
    assert experimental_result(hss, avps) == 5401       # DIAMETER_ERROR_IDENTITY_UNKNOWN
    assert result_code(hss, avps) is None
    assert not int(packet_vars["flags"], 16) & 0x20
    _, avps = mar(hss, "001010000000999", 16777221, "Digest-AKAv1-MD5")
    assert experimental_result(hss, avps) == 5401 and result_code(hss, avps) is None
    hss.auc.stop()
    packet_vars, avps = mar(hss, IMSI_EXTERNAL, 16777221, "Digest-AKAv1-MD5")
    assert result_code(hss, avps) == 5012               # DIAMETER_UNABLE_TO_COMPLY
    assert experimental_result(hss, avps) is None
    assert not int(packet_vars["flags"], 16) & 0x20
    assert not [avp for avp in avps if avp["avp_code"] == 612], "no authentication information"


def test_zh_disabled_subscriber_is_an_error_like_any_other(hss):
    # TS 29.109 clause 4.2 lists no code for a disabled subscriber, so it is
    # DIAMETER_UNABLE_TO_COMPLY and no vector is handed out for it.
    hss.database.UpdateObj(SUBSCRIBER, {"enabled": False}, 1)
    _, avps = mar(hss, IMSI_EXTERNAL, 16777221, "Digest-AKAv1-MD5")
    assert result_code(hss, avps) == 5012 and experimental_result(hss, avps) is None
    assert not [avp for avp in avps if avp["avp_code"] == 612]


def test_swx_disabled_subscriber_is_unable_to_comply(hss):
    # TS 29.273 clause 8.1.2.1.2: a case the clause does not list is
    # DIAMETER_UNABLE_TO_COMPLY; 5003 is no SWx answer of the HSS.
    hss.database.UpdateObj(SUBSCRIBER, {"enabled": False}, 1)
    _, avps = mar(hss, IMSI_EXTERNAL, 16777265, "EAP-AKA")
    assert result_code(hss, avps) == 5012 and experimental_result(hss, avps) is None
    assert not [avp for avp in avps if avp["avp_code"] == 612]
    # The registration that would follow is refused the same way.
    avp = hss.generate_avp(263, 40, hss.string_to_hex("aaa;1;2"))
    avp += hss.generate_avp(264, 40, hss.string_to_hex("aaa." + REALM))
    avp += hss.generate_avp(296, 40, hss.string_to_hex(REALM))
    avp += hss.generate_avp(1, 40, hss.string_to_hex(IMSI_EXTERNAL + "@nai.epc.mnc001.mcc001.3gppnetwork.org"))
    avp += hss.generate_vendor_avp(614, "c0", 10415, hss.int_to_hex(1, 4))     # Server-Assignment-Type REGISTRATION
    packet = hss.generate_diameter_packet("01", "c0", 301, 16777265, "00000001", "00000002", avp)
    packet_vars, avps = hss.decode_diameter_packet(bytes.fromhex(packet))
    _, avps = answer_avps(hss, hss.Answer_16777265_301(packet_vars, avps))
    assert result_code(hss, avps) == 5012


def test_cx_mar_for_a_disabled_subscriber_is_unable_to_comply(hss):
    # TS 29.228 clause 6.3.1: a case the clause does not list is
    # DIAMETER_UNABLE_TO_COMPLY and no authentication information is returned.
    hss.database.UpdateObj(SUBSCRIBER, {"enabled": False}, 1)
    _, avps = mar(hss, IMSI_EXTERNAL, 16777216, "Digest-AKAv1-MD5")
    assert result_code(hss, avps) == 5012 and experimental_result(hss, avps) is None
    assert not [avp for avp in avps if avp["avp_code"] == 612]


# --- local re-synchronisation: TS 33.102 section 6.3.5 (KI-362) -----------------

def stored_sqn(hss, auc_id=2):
    return hss.database.GetObj(AUC, auc_id)["sqn"]


def test_local_resync_with_a_valid_auts_moves_the_sqn(hss):
    _, avps = air(hss, IMSI_LOCAL)
    first = eutran_vectors(hss, avps)[0]
    sqn_ms = 5000 << 5
    _, avps = air(hss, IMSI_LOCAL, resync=first["rand"] + auts_for(first["rand"], sqn_ms))
    assert result_code(hss, avps) == 2001
    assert usim_check(eutran_vectors(hss, avps)[0])["sqn"] > sqn_ms, "the HSS continues above the SQN of the USIM"


@pytest.mark.parametrize("interface", ["s6a", "cx", "swx"])
def test_local_resync_with_a_forged_auts_leaves_the_sqn(hss, interface):
    # Anybody who can send an AIR or a MAR could set the SQN of a subscriber
    # with a made-up AUTS: far ahead locks the SIM out of the range the USIM
    # accepts, back allows the replay of old vectors. Only an AUTS made with
    # the subscriber key may reset it. The answer still carries vectors.
    _, avps = air(hss, IMSI_LOCAL)
    first = eutran_vectors(hss, avps)[0]
    before = stored_sqn(hss)
    forged = Milenage(b"\x00\x00").generate_auts(bytes(16), OPC, bytes.fromhex(first["rand"]), 9000 << 5).hex()
    if interface == "s6a":
        _, avps = air(hss, IMSI_LOCAL, resync=first["rand"] + forged)
        fresh = usim_check(eutran_vectors(hss, avps)[0])
    else:
        application = 16777216 if interface == "cx" else 16777265
        _, avps = mar(hss, IMSI_LOCAL, application, "Digest-AKAv1-MD5" if interface == "cx" else "EAP-AKA",
                      resync=first["rand"] + forged)
        fresh = usim_check(sip_vector(hss, avps))
    assert result_code(hss, avps) == 2001, "vectors are sent whether or not the SQN was reset (step 6)"
    assert fresh["sqn"] < 9000 << 5 and stored_sqn(hss) < 9000 << 5
    assert stored_sqn(hss) >= before


def test_local_resync_checks_mac_s_with_an_amf_of_zeros(hss):
    # TS 33.102 section 6.3.3: the USIM computes MAC-S with AMF 0000, so the
    # check must not use the AMF of the subscriber (8000 here).
    _, avps = air(hss, IMSI_LOCAL)
    first = eutran_vectors(hss, avps)[0]
    with_subscriber_amf = Milenage(AMF).generate_auts(KI, OPC, bytes.fromhex(first["rand"]), 7000 << 5).hex()
    air(hss, IMSI_LOCAL, resync=first["rand"] + with_subscriber_amf)
    assert stored_sqn(hss) < 7000 << 5
    air(hss, IMSI_LOCAL, resync=first["rand"] + "00" * 3)        # truncated AUTS: ignored, no exception
    assert stored_sqn(hss) < 7000 << 5
