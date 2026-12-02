# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Client and vector pool of the external AuC (lib/external_auc.py).

The rules these tests hold on to: a vector is used once, so a request is
repeated only when no connection came about; a re-synchronisation makes every
pooled vector of the subscriber worthless; and the serial Diameter worker must
not wait for an AuC that just failed."""
import http.server
import json
import socket
import threading

import pytest
import requests

import external_auc
from external_auc import ExternalAuc, ExternalAucClient, VectorPool

EPS = {"rand": "11" * 16, "xres": "22" * 8, "autn": "33" * 16, "kasme": "44" * 32}
IMS = {"rand": "11" * 16, "xres": "22" * 8, "autn": "33" * 16, "ck": "55" * 16, "ik": "66" * 16}


class Answer:
    def __init__(self, status, body):
        self.status_code, self.body = status, body

    def json(self):
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


def client_with(*results):
    """Client whose HTTP layer returns or raises the given results in turn."""
    calls = []
    results = list(results)

    def post(url, **kwargs):
        calls.append((url, kwargs))
        result = results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    return ExternalAucClient("https://auc.test", "c.crt", "c.key", "ca.crt", post=post), calls


def refused():
    try:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        requests.post(f"http://127.0.0.1:{port}/", timeout=1)
    except requests.exceptions.ConnectionError as error:
        return error
    raise AssertionError("connection was not refused")


# --- client ---------------------------------------------------------------

def test_request_follows_the_api():
    client, calls = client_with(Answer(200, {"avType": "EPS_AKA", "authenticationVectors": [EPS, EPS]}))
    vectors = client.fetch("sim/1", "EPS_AKA", 2, "mnc01.mcc001.3gppnetwork.org", ("aa" * 16, "bb" * 14))
    assert vectors == [EPS, EPS]
    url, kwargs = calls[0]
    assert url == "https://auc.test/auc/v1/subscribers/sim%2F1/authentication-vectors"
    assert kwargs["json"] == {"avType": "EPS_AKA", "count": 2, "servingNetworkName": "mnc01.mcc001.3gppnetwork.org",
                              "resynchronizationInfo": {"rand": "aa" * 16, "auts": "bb" * 14}}
    assert kwargs["cert"] == ("c.crt", "c.key") and kwargs["verify"] == "ca.crt"
    assert kwargs["timeout"] == (0.5, 2.0)


def test_connect_failure_is_retried_once():
    client, calls = client_with(refused(), Answer(200, {"avType": "IMS_AKA", "authenticationVectors": [IMS]}))
    assert client.fetch("ref", "IMS_AKA") == [IMS]
    assert len(calls) == 2


def test_second_connect_failure_is_unavailable():
    client, calls = client_with(refused(), refused())
    with pytest.raises(external_auc.Unavailable):
        client.fetch("ref", "IMS_AKA")
    assert len(calls) == 2


@pytest.mark.parametrize("error", [
    requests.exceptions.ReadTimeout("no answer in time"),
    requests.exceptions.ConnectionError("Connection aborted", ConnectionResetError(104)),
    requests.exceptions.SSLError("handshake failed"),
])
def test_no_retry_once_the_request_may_have_reached_the_auc(error):
    # The AuC may have issued vectors for the lost request: asking again
    # would consume a second set.
    client, calls = client_with(error, Answer(200, {"avType": "IMS_AKA", "authenticationVectors": [IMS]}))
    with pytest.raises(external_auc.Unavailable):
        client.fetch("ref", "IMS_AKA")
    assert len(calls) == 1


@pytest.mark.parametrize("status,body,expected", [
    (404, {"status": 404, "cause": "UNKNOWN_SUBSCRIBER"}, external_auc.UnknownSubscriber),
    (409, {"status": 409, "cause": "RESYNC_REQUIRED"}, external_auc.ResyncRequired),
    (503, {"status": 503, "cause": "UNAVAILABLE"}, external_auc.Unavailable),
    (500, ValueError("not JSON"), external_auc.Unavailable),
    (400, {"status": 400, "cause": "INVALID_REQUEST"}, external_auc.Unavailable),
])
def test_problem_causes_map_to_errors(status, body, expected):
    client, calls = client_with(Answer(status, body))
    with pytest.raises(expected) as raised:
        client.fetch("ref", "IMS_AKA")
    assert type(raised.value) is expected
    assert len(calls) == 1, "an answer is never followed by a retry"


@pytest.mark.parametrize("vectors", [
    [dict(EPS, kasme="44" * 31)],                 # KASME too short
    [dict(EPS, rand="zz" * 16)],                  # not hexadecimal
    [{k: v for k, v in EPS.items() if k != "autn"}],
    [dict(EPS, ck="55" * 16)],                    # field of the other type
    [EPS, EPS],                                   # more than requested
    [],
])
def test_malformed_vectors_are_refused(vectors):
    client, _ = client_with(Answer(200, {"avType": "EPS_AKA", "authenticationVectors": vectors}))
    with pytest.raises(external_auc.Unavailable):
        client.fetch("ref", "EPS_AKA", 1, "mnc01.mcc001.3gppnetwork.org")


def test_answer_of_the_wrong_type_is_refused():
    client, _ = client_with(Answer(200, {"avType": "IMS_AKA", "authenticationVectors": [IMS]}))
    with pytest.raises(external_auc.Unavailable):
        client.fetch("ref", "EPS_AKA", 1, "mnc01.mcc001.3gppnetwork.org")


class CountingHandler(http.server.BaseHTTPRequestHandler):
    requests_seen = 0
    answer = True

    def do_POST(self):  # noqa: N802
        type(self).requests_seen += 1
        self.rfile.read(int(self.headers["Content-Length"]))
        if not self.answer:
            threading.Event().wait(1.5)
            return
        body = json.dumps({"status": 503, "cause": "UNAVAILABLE"}).encode()
        self.send_response(503)
        self.send_header("Content-Type", "application/problem+json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    CountingHandler.requests_seen = 0
    CountingHandler.answer = True
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CountingHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def test_real_server_error_answer_is_requested_once(server):
    with pytest.raises(external_auc.Unavailable):
        ExternalAucClient(server).fetch("ref", "IMS_AKA")
    assert CountingHandler.requests_seen == 1


def test_real_server_timeout_is_requested_once(server):
    CountingHandler.answer = False
    with pytest.raises(external_auc.Unavailable):
        ExternalAucClient(server, timeout=0.3).fetch("ref", "IMS_AKA")
    assert CountingHandler.requests_seen == 1


def test_real_refused_connection_is_tried_twice():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    attempts = []

    def post(url, **kwargs):
        attempts.append(url)
        return requests.post(url, **kwargs)

    with pytest.raises(external_auc.Unavailable):
        ExternalAucClient(f"http://127.0.0.1:{port}", post=post).fetch("ref", "IMS_AKA")
    assert len(attempts) == 2


# --- pool -------------------------------------------------------------------

class FakeAuc:
    """Stands in for the client: numbered vectors, optional failure."""

    def __init__(self):
        self.calls, self.serial, self.error = [], 0, None

    def fetch(self, reference, av_type, count, serving_network, resync):
        self.calls.append({"reference": reference, "av_type": av_type, "count": count,
                           "serving_network": serving_network, "resync": resync})
        if self.error:
            raise self.error
        vectors = []
        for _ in range(count):
            self.serial += 1
            vectors.append({"n": self.serial})
        return vectors


class Clock:
    def __init__(self):
        self.time = 1000.0

    def __call__(self):
        return self.time


def backend(pool=True, **overrides):
    current = {"url": "https://auc.test", "tls_cert": None, "tls_key": None, "tls_ca": None, "timeout": 2.0,
               "connect_timeout": 0.5, "on_failure": "fail", "down_hold_seconds": 5.0, "pool_enabled": pool,
               "pool_depth": 3, "pool_low_water": 1, "pool_max_age_seconds": 600.0, "pool_max_subscribers": 1000}
    current.update(overrides)
    auc, clock, metrics = FakeAuc(), Clock(), []
    instance = ExternalAuc(current, client=auc, now=clock, start=False,
                           metric=lambda name, kind, action, value, labels, help_text: metrics.append((name, action, value, labels)))
    return instance, auc, clock, metrics


def drain(instance):
    """Run the refills the background thread would run."""
    while not instance.refills.empty():
        instance.refill_once(instance.refills.get())


def test_without_pool_every_request_goes_to_the_auc():
    instance, auc, _, _ = backend(pool=False)
    assert instance.get("ref", "IMS_AKA") == [{"n": 1}]
    assert instance.get("ref", "IMS_AKA") == [{"n": 2}]
    assert [call["count"] for call in auc.calls] == [1, 1]


def test_cold_pool_fetches_a_batch_and_serves_the_rest_without_the_auc():
    instance, auc, _, _ = backend()
    assert instance.get("ref", "IMS_AKA") == [{"n": 1}]
    assert auc.calls[0]["count"] == 3
    assert instance.get("ref", "IMS_AKA") == [{"n": 2}]
    assert len(auc.calls) == 1, "the second request must not wait for the AuC"


def test_pooled_vector_is_handed_out_once():
    instance, _, _, _ = backend(pool_depth=5, pool_low_water=0)
    seen = [instance.get("ref", "IMS_AKA")[0]["n"] for _ in range(12)]
    assert len(set(seen)) == len(seen)


def test_refill_below_low_water_runs_in_the_background():
    instance, auc, _, _ = backend()
    instance.get("ref", "IMS_AKA")                    # fetches 3, keeps 2
    assert instance.refills.empty()
    instance.get("ref", "IMS_AKA")                    # 1 left = low-water mark
    assert len(auc.calls) == 1 and not instance.refills.empty()
    drain(instance)
    assert auc.calls[1]["count"] == 2                 # back to depth 3
    assert instance.pool.size(("ref", "IMS_AKA", None)) == 3


def test_refill_is_queued_once_per_subscriber():
    instance, _, _, _ = backend(pool_low_water=2)
    for _ in range(3):
        instance.get("ref", "IMS_AKA")
    assert instance.refills.qsize() == 1


def test_eps_vectors_are_pooled_per_serving_network():
    # KASME is bound to the serving network: a vector for one PLMN is
    # useless in another.
    instance, auc, _, _ = backend()
    instance.get("ref", "EPS_AKA", 1, "mnc01.mcc001.3gppnetwork.org")
    instance.get("ref", "EPS_AKA", 1, "mnc02.mcc001.3gppnetwork.org")
    assert [call["serving_network"] for call in auc.calls] == ["mnc01.mcc001.3gppnetwork.org", "mnc02.mcc001.3gppnetwork.org"]


def test_resync_bypasses_and_empties_the_pool():
    instance, auc, _, _ = backend()
    instance.get("ref", "IMS_AKA")
    instance.get("ref", "EPS_AKA", 1, "mnc01.mcc001.3gppnetwork.org")
    instance.get("other", "IMS_AKA")
    drain(instance)
    resync = ("aa" * 16, "bb" * 14)
    before = auc.serial
    vectors = instance.get("ref", "IMS_AKA", 1, None, resync)
    assert auc.calls[-1]["resync"] == resync
    assert vectors[0]["n"] > before, "the answer to a resync is a new vector, not a pooled one"
    # Vectors made with the rejected SQN are gone for every type, other
    # subscribers keep theirs.
    assert instance.pool.size(("ref", "IMS_AKA", None)) == 0
    assert instance.pool.size(("ref", "EPS_AKA", "mnc01.mcc001.3gppnetwork.org")) == 0
    assert instance.pool.size(("other", "IMS_AKA", None)) > 0


def test_refill_in_flight_during_a_resync_is_discarded():
    instance, auc, _, _ = backend()
    key = ("ref", "IMS_AKA", None)
    generation = instance.pool.generation_of("ref")
    stale = auc.fetch("ref", "IMS_AKA", 2, None, None)     # refill thread got these ...
    instance.get("ref", "IMS_AKA", 1, None, ("aa" * 16, "bb" * 14))  # ... while the UE re-synchronised
    assert instance.pool.put(key, stale, generation) is False
    assert instance.pool.size(key) == 0


def test_old_vectors_are_dropped():
    instance, auc, clock, _ = backend()
    instance.get("ref", "IMS_AKA")
    clock.time += 601
    assert instance.get("ref", "IMS_AKA") == [{"n": 4}]
    assert len(auc.calls) == 2


def test_pool_is_bounded():
    pool = VectorPool(depth=3, low_water=1, max_age=600, max_subscribers=2)
    for reference in ("a", "b", "c"):
        pool.put((reference, "IMS_AKA", None), [{"n": 1}])
    assert pool.size(("a", "IMS_AKA", None)) == 0 and pool.total() == 2


def test_failed_auc_is_not_tried_again_at_once():
    instance, auc, clock, metrics = backend(pool=False)
    auc.error = external_auc.Unavailable("down")
    with pytest.raises(external_auc.Unavailable):
        instance.get("ref", "IMS_AKA")
    with pytest.raises(external_auc.Unavailable):
        instance.get("ref", "IMS_AKA")
    assert len(auc.calls) == 1, "the serial worker must not wait for the AuC again"
    clock.time += 5.1
    auc.error = None
    assert instance.get("ref", "IMS_AKA") == [{"n": 1}]
    assert ("auc_failures_total", "inc", 1, {"cause": "UNAVAILABLE"}) in metrics


def test_unknown_subscriber_does_not_mark_the_auc_down():
    instance, auc, _, _ = backend(pool=False)
    auc.error = external_auc.UnknownSubscriber("no such reference")
    with pytest.raises(external_auc.UnknownSubscriber):
        instance.get("ref", "IMS_AKA")
    auc.error = None
    assert instance.get("other", "IMS_AKA") == [{"n": 1}]


def test_metrics():
    instance, _, _, metrics = backend()
    instance.get("ref", "IMS_AKA")
    names = {metric[0] for metric in metrics}
    assert {"auc_requests_total", "auc_latency_seconds", "auc_pool_depth"} <= names
    assert ("auc_requests_total", "inc", 1, {"av_type": "IMS_AKA", "result": "success"}) in metrics
    assert ("auc_pool_depth", "set", 2, {}) in metrics


# --- configuration ------------------------------------------------------------

def config_with(**block):
    return {"hss": {"auth_backend": block.pop("auth_backend", "local"), "external_auc": block}}


def test_disabled_is_always_local():
    config = config_with(enabled=False, auth_backend="local")
    assert external_auc.settings(config) is None
    assert external_auc.resolve_backend({"auth_backend": "external", "auc_reference": "x"}, config) == "local"
    assert external_auc.config_errors(config) == []
    assert external_auc.config_errors({"hss": {}}) == []


def test_record_setting_wins_over_the_default():
    enabled = dict(enabled=True, url="https://auc", tls_cert="c", tls_key="k", tls_ca="ca")
    local_default = config_with(**enabled)
    external_default = config_with(auth_backend="external", **enabled)
    assert external_auc.resolve_backend({"auth_backend": None}, local_default) == "local"
    assert external_auc.resolve_backend({"auth_backend": "external"}, local_default) == "external"
    assert external_auc.resolve_backend({"auth_backend": ""}, external_default) == "external"
    assert external_auc.resolve_backend({"auth_backend": "local"}, external_default) == "local"


@pytest.mark.parametrize("change,expected", [
    ({"url": "http://auc"}, "https"),
    ({"tls_ca": ""}, "tls_ca"),
    ({"on_failure": "retry"}, "on_failure"),
    ({"pool": {"enabled": True, "depth": 2, "low_water": 2}}, "low_water"),
])
def test_config_errors(change, expected):
    block = dict(enabled=True, url="https://auc", tls_cert="c", tls_key="k", tls_ca="ca")
    block.update(change)
    errors = external_auc.config_errors(config_with(**block))
    assert len(errors) == 1 and expected in errors[0]


def test_external_default_needs_the_feature():
    assert external_auc.config_errors(config_with(enabled=False, auth_backend="external"))


@pytest.mark.parametrize("plmn,name", [
    ("00f110", "mnc01.mcc001.3gppnetwork.org"),
    ("62f242", "mnc24.mcc262.3gppnetwork.org"),
    ("130014", "mnc410.mcc310.3gppnetwork.org"),
])
def test_serving_network_name_keeps_the_mnc_length(plmn, name):
    assert external_auc.serving_network_name(plmn) == name


def test_helm_environment_sets_the_options(monkeypatch):
    # The charts pass the options as environment variables; the config.yaml of
    # the image has no external_auc block.
    import pyhss_config

    for name, value in {"AUTH_BACKEND": "local", "EXTERNAL_AUC_ENABLED": "true", "EXTERNAL_AUC_URL": "https://auc:8443",
                        "EXTERNAL_AUC_TLS_CERT": "/c", "EXTERNAL_AUC_TLS_KEY": "/k", "EXTERNAL_AUC_TLS_CA": "/ca",
                        "EXTERNAL_AUC_TIMEOUT": "1.5", "EXTERNAL_AUC_ON_FAILURE": "fallback_local",
                        "EXTERNAL_AUC_POOL_ENABLED": "true", "EXTERNAL_AUC_POOL_DEPTH": "4",
                        "EXTERNAL_AUC_POOL_LOW_WATER": ""}.items():
        monkeypatch.setenv(name, value)
    current = external_auc.settings(pyhss_config._apply_env_overrides({"hss": {}}))
    assert current["url"] == "https://auc:8443" and current["timeout"] == 1.5
    assert current["on_failure"] == "fallback_local"
    assert current["pool_enabled"] is True and current["pool_depth"] == 4
    assert current["pool_low_water"] == 1, "an empty variable keeps the default"


def test_without_environment_nothing_is_added(monkeypatch):
    import pyhss_config

    monkeypatch.delenv("EXTERNAL_AUC_ENABLED", raising=False)
    monkeypatch.delenv("AUTH_BACKEND", raising=False)
    assert "external_auc" not in pyhss_config._apply_env_overrides({"hss": {}})["hss"]


def test_invalid_configuration_stops_the_start(monkeypatch):
    import pyhss_config

    monkeypatch.setattr(pyhss_config, "config", config_with(enabled=True, url="http://auc"))
    with pytest.raises(SystemExit):
        pyhss_config.validate_config()
