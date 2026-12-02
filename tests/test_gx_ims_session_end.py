# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The S-CSCF learns that a UE lost its IMS bearer (helm KI-367).

A UE that goes out of coverage sends no de-REGISTER. When its IP-CAN session of
the IMS APN ends (Gx CCR-T), its contact address is gone: the P-CSCF is told
with an Rx ASR, and this HSS forgets the serving S-CSCF. The S-CSCF itself was
told nothing and kept the binding until it expired, up to two hours, so a
caller waited for a UE that could not answer. The HSS must end the registration
at the S-CSCF with a Cx RTR (TS 29.228 6.1.3)."""
import pytest

from database import APN, AUC, IMS_SUBSCRIBER, Database, SUBSCRIBER
from diameter import Diameter
from logtool import LogTool
from pyhss_config import config

IMSI = "001010000000001"
MSISDN = "4915100000001"
SCSCF = "sip:scscf.ims.mnc001.mcc001.3gppnetwork.org"
SCSCF_POD = "cnaas-scscf-2.scscf.ims.mnc001.mcc001.3gppnetwork.org"
SCSCF_REALM = "mnc001.mcc001.3gppnetwork.org"


@pytest.fixture
def hss(tmp_path, monkeypatch):
    monkeypatch.setitem(config["database"], "database", str(tmp_path / "ims.db"))
    db = Database(LogTool(config), main_service=True)
    db.CreateObj(APN, {"apn_id": 2, "apn": "ims", "apn_ambr_dl": 100000000, "apn_ambr_ul": 100000000})
    db.CreateObj(AUC, {"auc_id": 1, "ki": "3c6e0b8a9c15224a8228b9a98ca1531d",
                       "opc": "762a2206fe0b4151ace403c86a11e479", "amf": "8000", "sqn": 0, "imsi": IMSI})
    db.CreateObj(SUBSCRIBER, {"auc_id": 1, "default_apn": 2, "apn_list": "2", "imsi": IMSI, "msisdn": MSISDN})
    db.CreateObj(IMS_SUBSCRIBER, {"imsi": IMSI, "msisdn": MSISDN, "sh_profile": ""})

    node = Diameter.__new__(Diameter)
    node.logTool = LogTool(config)
    node.redisMessaging = None
    node.database = db
    node.MNC, node.MCC, node.hostname = "001", "001", "hss01"
    node.sent = []

    def send(requestType, hostname, via=None, **kwargs):
        node.sent.append((requestType, hostname, kwargs))
        return "01"
    node.sendDiameterRequest = send
    yield node
    db.engine.dispose()


def register(node):
    node.database.Update_Serving_CSCF(IMSI, serving_cscf=SCSCF, scscf_realm=SCSCF_REALM,
                                      scscf_peer=SCSCF_POD + ";hss01", propagate=False)


def test_registered_ue_is_deregistered_at_its_scscf(hss):
    register(hss)

    hss.gx_ims_session_ended(IMSI)

    assert len(hss.sent) == 1, "exactly one Cx RTR, to the serving S-CSCF"
    request, peer, avps = hss.sent[0]
    assert request == "RTR"
    # The pod that holds the registration, not the shared Server-Name (KI-38).
    assert peer == SCSCF_POD and avps["destinationHost"] == SCSCF_POD
    assert avps["imsi"] == IMSI
    assert any(MSISDN in identity for identity in avps["publicIdentities"])
    # The trace must not call a lost bearer an administrative deregistration.
    assert avps["reasonInfo"] == Diameter.RTR_REASON_IMS_SESSION_ENDED
    # The UE vanished without fault and may register again: not
    # PERMANENT_TERMINATION (0), which watchers are told as "rejected" (KI-372).
    assert avps["reasonCode"] == 2  # SERVER_CHANGE
    assert hss.database.Get_IMS_Subscriber(imsi=IMSI)["scscf"] is None


def test_ue_that_deregistered_first_causes_no_rtr(hss):
    # A normal detach: the UE de-registered, the S-CSCF's SAR cleared the record.
    hss.gx_ims_session_ended(IMSI)

    assert hss.sent == []
    assert hss.database.Get_IMS_Subscriber(imsi=IMSI)["scscf"] is None


def test_record_is_cleared_even_when_the_rtr_cannot_be_sent(hss):
    # No Diameter path to the S-CSCF: the HSS must not keep routing calls to it.
    register(hss)
    hss.sendDiameterRequest = lambda requestType, hostname, via=None, **kwargs: ""

    hss.gx_ims_session_ended(IMSI)

    assert hss.database.Get_IMS_Subscriber(imsi=IMSI)["scscf"] is None
