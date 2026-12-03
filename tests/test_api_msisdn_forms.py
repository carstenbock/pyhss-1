# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
"""MSISDN forms the provisioning API accepts (volte.io KI-391).

The API stores and returns an MSISDN as digits only. A record read from it
must be accepted unchanged when it is written back or created again, e.g.
to restore a subscriber that was deleted by mistake; the '+' used to be
mandatory on input, so exactly that was refused.
"""
import json

import pytest
import requests

base_url = "http://localhost:8080"
JSON = {"Content-Type": "application/json"}
IMSI = "001019990000777"
MSISDN = "4930777000"


@pytest.fixture(scope="module")
def api(create_test_db, run_pyhss_api):
    yield


def _create(msisdn, msisdn_list=None):
    body = {"msisdn": msisdn, "imsi": IMSI, "ifc_path": "default_ifc.xml"}
    if msisdn_list is not None:
        body["msisdn_list"] = msisdn_list
    return requests.put(base_url + '/ims_subscriber/', headers=JSON, data=json.dumps(body))


def test_a_record_read_from_the_api_can_be_created_again(api):
    r = _create("+" + MSISDN, "+" + MSISDN)
    assert r.status_code == 200, r.text
    record = r.json()
    assert record["msisdn"] == MSISDN, "storage stays digits-only"
    ims_subscriber_id = record["ims_subscriber_id"]

    # Read, write back unchanged: the digits-only form of the answer is accepted.
    read = requests.get(base_url + '/ims_subscriber/' + str(ims_subscriber_id)).json()
    r = requests.patch(base_url + '/ims_subscriber/' + str(ims_subscriber_id), headers=JSON,
                       data=json.dumps({"msisdn": read["msisdn"], "msisdn_list": read["msisdn_list"]}))
    assert r.status_code == 200, r.text
    assert r.json()["msisdn"] == MSISDN and r.json()["msisdn_list"] == MSISDN

    # Delete, then create again from what the API returned.
    assert requests.delete(base_url + '/ims_subscriber/' + str(ims_subscriber_id)).status_code == 200
    r = _create(read["msisdn"], read["msisdn_list"])
    assert r.status_code == 200, r.text
    assert r.json()["msisdn"] == MSISDN and r.json()["msisdn_list"] == MSISDN
    requests.delete(base_url + '/ims_subscriber/' + str(r.json()["ims_subscriber_id"]))


@pytest.mark.parametrize("msisdn", [
    "030777000",        # national number with trunk prefix
    "004930777000",     # international prefix instead of '+'
    "+0030777000",
    "++4930777000",
    "49307",            # too short
    "4930777000123456",  # longer than 15 digits
    "49 30 777000",
    "tel:+4930777000",
])
def test_numbers_that_are_not_global_e164_are_still_refused(api, msisdn):
    """Dropping the mandatory '+' must not let national or malformed numbers
    in: they would become IMPUs and ENUM entries nobody can reach."""
    r = _create(msisdn)
    assert r.status_code == 400, r.text
    assert "E.164" in r.json()["error"]
    r = _create("+" + MSISDN, "+" + MSISDN + "," + msisdn)
    assert r.status_code == 400, r.text
