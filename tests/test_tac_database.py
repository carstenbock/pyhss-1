# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Learned TAC database of the EIR (volte.io ADR-0074).

The table tells an operator which device an IMEI belongs to, from what the
platform's own devices said. Three things must hold or the answer misleads:
a device that names vendor and model is believed over a guess from a
User-Agent, a User-Agent of an unknown form is kept but names nothing, and
the serial number of an IMEI never reaches the table.

The User-Agents are those of phones registered on hetzner-helsinki
(2026-12-03).
"""
import json

import pytest
import requests

import tac_database

base_url = "http://localhost:8080"
JSON = {"Content-Type": "application/json"}
SAMSUNG_UA = "SM-A556B-A556BXXUIEZJ1 Samsung IMS 6.0"


def test_tac_is_the_first_eight_digits_in_every_notation():
    assert tac_database.tac_of("359150569291070") == "35915056"
    assert tac_database.tac_of("35915056-929107-0") == "35915056"
    assert tac_database.tac_of("<urn:gsma:imei:35915056-929107-0>".strip("<>")) == "35915056"
    assert tac_database.tac_of("35915056") == "35915056"


def test_a_uuid_instance_or_a_short_number_has_no_tac():
    assert tac_database.tac_of("urn:uuid:e877e9e5-4726-41e6-a46e-e7f693135181") is None
    assert tac_database.tac_of("3591505") is None
    assert tac_database.tac_of(None) is None


@pytest.mark.parametrize("user_agent, device", [
    (SAMSUNG_UA, ("Samsung", "SM-A556B")),
    ("iOS/27.2.1 iPhone", ("Apple", "iPhone")),
    ("Nothing_A059_C5.0-261106-1007", ("Nothing", "A059")),
    ("SIPp v3.7", ("", "")),
    ("", ("", "")),
])
def test_device_named_by_a_user_agent(user_agent, device):
    assert tac_database.device_from_user_agent(user_agent) == device


def test_user_agent_observation_ignores_claimed_vendor_and_keeps_the_raw_string():
    """The harvester sends what it read; only the HSS derives the device."""
    row = tac_database.normalise({"imei": "359150569291070", "source": "user-agent",
                                  "user_agent": SAMSUNG_UA, "vendor": "x", "model": "y"})
    assert row == {"tac": "35915056", "vendor": "Samsung", "model": "SM-A556B",
                   "source": "user-agent", "user_agent": SAMSUNG_UA}


def test_observations_that_teach_nothing_are_dropped():
    assert tac_database.normalise({"imei": "urn:uuid:1", "source": "user-agent", "user_agent": "x"}) is None
    assert tac_database.normalise({"imei": "359150569291070", "source": "guess", "vendor": "x"}) is None
    assert tac_database.normalise({"imei": "359150569291070", "source": "entitlement"}) is None


def test_precedence_of_sources():
    entitlement = {"vendor": "Samsung", "model": "Galaxy A55", "source": "entitlement"}
    guess = {"vendor": "Samsung", "model": "SM-A556B", "source": "user-agent"}
    unnamed = {"vendor": "", "model": "", "source": "user-agent"}
    assert tac_database.replaces("user-agent", True, entitlement)
    assert not tac_database.replaces("entitlement", True, guess)
    assert tac_database.replaces("user-agent", True, guess), "the latest word of the same source"
    assert not tac_database.replaces("user-agent", True, unnamed), "an unknown User-Agent does not erase a name"
    assert tac_database.replaces(None, False, guess)


@pytest.fixture(scope="module")
def api(create_test_db, run_pyhss_api):
    yield


def _observe(*observations):
    r = requests.put(base_url + "/eir/tac/observations", headers=JSON, data=json.dumps({"observations": list(observations)}))
    assert r.status_code == 200, r.text
    return r.json()


def test_api_learns_and_answers_the_imei_lookup(api):
    assert requests.get(base_url + "/eir/lookup_imei/359150569291070").status_code != 200

    counts = _observe({"imei": "35915056-929107-0", "source": "user-agent", "user_agent": SAMSUNG_UA},
                      {"imei": "urn:uuid:1", "source": "user-agent", "user_agent": "SIPp"})
    assert counts == {"created": 1, "updated": 0, "ignored": 1}
    found = requests.get(base_url + "/eir/lookup_imei/359150560000001").json()
    assert (found["tacPrefix"], found["name"], found["model"], found["source"]) == \
        ("35915056", "Samsung", "SM-A556B", "user-agent")

    # The device's own statement replaces the guess, and a later guess does not undo it.
    _observe({"imei": "359150569291070", "source": "entitlement", "vendor": "Samsung", "model": "Galaxy A55 5G"})
    assert _observe({"tac": "35915056", "source": "user-agent", "user_agent": SAMSUNG_UA}) == \
        {"created": 0, "updated": 1, "ignored": 0}
    found = requests.get(base_url + "/eir/lookup_imei/359150569291070").json()
    assert (found["model"], found["source"], found["user_agent"]) == ("Galaxy A55 5G", "entitlement", SAMSUNG_UA)

    rows = [r for r in requests.get(base_url + "/eir/tac/list").json() if r["tac"] == "35915056"]
    assert len(rows) == 1 and rows[0]["observations"] == 3
    assert "929107" not in json.dumps(rows), "no IMEI serial number in the table"


def test_api_refuses_a_body_without_a_list(api):
    r = requests.put(base_url + "/eir/tac/observations", headers=JSON, data=json.dumps({"observations": "x"}))
    assert r.status_code == 400
