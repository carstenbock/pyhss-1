# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
import pytest

import bulk_deregister
from database import Database, IMS_SUBSCRIBER, SUBSCRIBER
from logtool import LogTool
from pyhss_config import config

IMSIS = ["001010000000001", "001010000000002", "001010000000003"]


class FakeRedis:
    def __init__(self):
        self.data = {}

    def set(self, key, value, nx=False, ex=None):
        if nx and key in self.data:
            return None
        self.data[key] = value
        return True

    def get(self, key):
        return self.data.get(key)

    def delete(self, *keys):
        for key in keys:
            self.data.pop(key, None)


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(round(seconds, 3))
        self.now += seconds


def run(redis, teardown, rate=10, mode="full", clock=None):
    clock = clock or FakeClock()
    return bulk_deregister.start(redis, IMSIS, mode, rate, teardown, sleep=clock.sleep, clock=clock, run_in_thread=False)


def test_every_subscriber_is_torn_down_once_in_the_domains_of_the_mode():
    """'epc' must leave IMS and VoWiFi alone: it is the mode for an MME
    problem, where dropping registrations and calls would add damage."""
    calls = []
    redis = FakeRedis()
    run(redis, lambda imsi, domains: calls.append((imsi, tuple(domains))) or [], mode="epc")
    assert calls == [(imsi, ("epc",)) for imsi in IMSIS]
    job = bulk_deregister.status(redis)
    assert (job["state"], job["total"], job["processed"], job["failed"]) == ("completed", 3, 3, 0)


def test_the_rate_is_an_upper_bound():
    """The rate protects MME, HSS and S-CSCF from the re-attach storm, so the
    job must wait out every slot and must not catch up after a slow teardown."""
    clock = FakeClock()

    def slow_first(imsi, domains):
        if imsi == IMSIS[0]:
            clock.now += 5  # far longer than the 0.5 s slot
        return []

    run(FakeRedis(), slow_first, rate=2, clock=clock)
    # The second subscriber goes at once (its slot is long past), but the third
    # still waits a full slot: the 5 s lost are not made up for by a burst.
    assert clock.slept == [0.5]


def test_a_second_job_is_refused_while_one_runs():
    """Two jobs at once would double the load the rate was chosen for."""
    redis = FakeRedis()
    redis.set(bulk_deregister.LOCK_KEY, "other-job")
    assert run(redis, lambda imsi, domains: []) is None


def test_cancel_stops_before_the_next_subscriber():
    redis = FakeRedis()
    done = []

    def teardown(imsi, domains):
        done.append(imsi)
        assert bulk_deregister.cancel(redis)["state"] == "running"
        return []

    run(redis, teardown)
    assert done == IMSIS[:1]
    job = bulk_deregister.status(redis)
    assert (job["state"], job["processed"]) == ("cancelled", 1)
    # The lock is free again: the operator can start over.
    assert run(redis, lambda imsi, domains: []) is not None


def test_a_failed_subscriber_is_reported_and_does_not_stop_the_job():
    """In the worst case some nodes are down; the rest must still be reached,
    and the operator must see who was not."""
    def teardown(imsi, domains):
        if imsi == IMSIS[0]:
            return ["epc"]
        if imsi == IMSIS[1]:
            raise RuntimeError("database gone")
        return []

    redis = FakeRedis()
    run(redis, teardown)
    job = bulk_deregister.status(redis)
    assert (job["state"], job["processed"], job["failed"]) == ("completed", 3, 2)
    assert [failure["imsi"] for failure in job["failures"]] == IMSIS[:2]


def test_a_job_whose_process_died_is_reported_as_interrupted():
    """Without this the page would show 'running' forever and the operator
    would not know to start again."""
    redis = FakeRedis()
    run(redis, lambda imsi, domains: [])
    job = dict(bulk_deregister.status(redis), state="running")
    redis.set(bulk_deregister.JOB_KEY, bulk_deregister.json.dumps(job))
    assert bulk_deregister.status(redis)["state"] == "interrupted"
    assert bulk_deregister.cancel(redis) is None


@pytest.mark.parametrize("mode, rate", [("ims", 10), ("full", 0), ("full", 101), ("full", "fast")])
def test_bad_requests_are_refused(mode, rate):
    with pytest.raises(ValueError):
        bulk_deregister.validate(mode, rate)


def test_served_imsis_per_mode(create_test_db):
    """'full' must also reach a UE that is registered in IMS without an LTE
    attach (VoWiFi); 'epc' and the MME filter must not."""
    database = Database(LogTool(config))
    rows = database.Bulk_Create_Subscribers("001019998000000", "494099998000000", 3,
                                            {"ki": "3c6e0b8a9c15224a8228b9a98ca1531d", "opc": "762a2206fe0b4151ace403c86a11e479", "amf": "8000", "sqn": 0},
                                            {"default_apn": 1, "apn_list": "1"}, {"pcscf_realm": "ims.example.org"})
    lte_a, lte_b, wifi = [row["imsi"] for row in rows]
    try:
        database.UpdateObj(SUBSCRIBER, {"serving_mme": "mme-a.example.org"}, rows[0]["subscriber_id"], True)
        database.UpdateObj(SUBSCRIBER, {"serving_mme": "mme-b.example.org"}, rows[1]["subscriber_id"], True)
        database.UpdateObj(IMS_SUBSCRIBER, {"scscf": "sip:scscf.ims.example.org:5060"}, rows[2]["ims_subscriber_id"], True)

        def ours(imsis):
            return [imsi for imsi in imsis if imsi in (lte_a, lte_b, wifi)]

        assert ours(database.Served_Imsis("epc")) == [lte_a, lte_b]
        assert ours(database.Served_Imsis("full")) == [lte_a, lte_b, wifi]
        assert ours(database.Served_Imsis("full", "mme-b.example.org")) == [lte_b]
        by_mme = database.Count_Served_By_MME()
        assert (by_mme["mme-a.example.org"], by_mme["mme-b.example.org"]) == (1, 1)
    finally:
        database.Bulk_Delete_Subscribers("001019998000000", 3)
