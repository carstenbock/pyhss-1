# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Authentication vectors from an external Authentication Centre.

Client of the "AuC Vector Service API v1" (docs/auc-vector-service-v1.yaml).
A subscriber whose AuC record has the backend "external" needs no K/OPc in
this HSS: the record holds an opaque auc_reference, and the vectors come from
the AuC over HTTPS with mutual TLS.

Three things here follow from how the HSS works:

* The Diameter worker is serial, so a request that waits for the AuC holds up
  every other request of the node (see peer_relay.py, KI-171). An optional
  per-subscriber pool keeps vectors ready and is refilled by a background
  thread; after a failure the AuC is not tried again for a short time.
* A vector must never be used twice. A request is repeated only when no
  connection could be established, never after anything was sent. Every
  request uses its own connection, so a failure after the connect cannot be
  mistaken for an idle connection closed by the server.
* Nothing is stored: a restart loses the pool, the AuC owns the SQN.
"""

import queue
import re
import threading
import time
from collections import OrderedDict
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import quote

import requests
import urllib3

BACKENDS = ("local", "external")
ON_FAILURE = ("fail", "fallback_local")
MAX_COUNT = 5

_HEX = {
    "rand": re.compile(r"^[0-9a-fA-F]{32}$"),
    "autn": re.compile(r"^[0-9a-fA-F]{32}$"),
    "xres": re.compile(r"^([0-9a-fA-F]{2}){4,16}$"),
    "kasme": re.compile(r"^[0-9a-fA-F]{64}$"),
    "ck": re.compile(r"^[0-9a-fA-F]{32}$"),
    "ik": re.compile(r"^[0-9a-fA-F]{32}$"),
}
_FIELDS = {"EPS_AKA": ("rand", "xres", "autn", "kasme"), "IMS_AKA": ("rand", "xres", "autn", "ck", "ik")}


class AucError(Exception):
    """A vector request that cannot be answered with vectors."""

    cause = "UNAVAILABLE"


class UnknownSubscriber(AucError):
    cause = "UNKNOWN_SUBSCRIBER"


class ResyncRequired(AucError):
    cause = "RESYNC_REQUIRED"


class Unavailable(AucError):
    cause = "UNAVAILABLE"


class Unsupported(AucError):
    """The request needs the subscriber key itself (SIP Digest, 2G/3G)."""

    cause = "UNSUPPORTED"


def settings(config: dict) -> Optional[dict]:
    """The hss.external_auc block with defaults, or None when it is disabled."""
    block = (config.get("hss", {}) or {}).get("external_auc") or {}
    if not block.get("enabled", False):
        return None
    pool = block.get("pool") or {}
    return {
        "url": str(block.get("url", "")).rstrip("/"),
        "tls_cert": block.get("tls_cert") or None,
        "tls_key": block.get("tls_key") or None,
        "tls_ca": block.get("tls_ca") or None,
        "timeout": float(block.get("timeout", 2.0)),
        "connect_timeout": float(block.get("connect_timeout", 0.5)),
        "on_failure": block.get("on_failure", "fail"),
        "down_hold_seconds": float(block.get("down_hold_seconds", 5.0)),
        "pool_enabled": bool(pool.get("enabled", False)),
        "pool_depth": int(pool.get("depth", 3)),
        "pool_low_water": int(pool.get("low_water", 1)),
        "pool_max_age_seconds": float(pool.get("max_age_seconds", 600)),
        "pool_max_subscribers": int(pool.get("max_subscribers", 100000)),
    }


def config_errors(config: dict) -> List[str]:
    """Problems in hss.auth_backend and hss.external_auc, as messages."""
    errors = []
    hss = config.get("hss", {}) or {}
    default = hss.get("auth_backend", "local")
    if default not in BACKENDS:
        errors.append(f"hss.auth_backend: '{default}' is not one of {', '.join(BACKENDS)}")
    current = settings(config)
    if current is None:
        if default == "external":
            errors.append("hss.auth_backend is 'external' but hss.external_auc.enabled is false")
        return errors
    if not current["url"].startswith("https://"):
        errors.append("hss.external_auc.url must be an https:// URL")
    for name in ("tls_cert", "tls_key", "tls_ca"):
        if not current[name]:
            errors.append(f"hss.external_auc.{name} is required (mutual TLS)")
    if current["on_failure"] not in ON_FAILURE:
        errors.append(f"hss.external_auc.on_failure: '{current['on_failure']}' is not one of {', '.join(ON_FAILURE)}")
    if current["timeout"] <= 0 or current["connect_timeout"] <= 0:
        errors.append("hss.external_auc.timeout and connect_timeout must be greater than 0")
    if current["pool_enabled"]:
        if not 1 <= current["pool_depth"] <= 32:
            errors.append("hss.external_auc.pool.depth must be between 1 and 32")
        if not 0 <= current["pool_low_water"] < max(current["pool_depth"], 1):
            errors.append("hss.external_auc.pool.low_water must be at least 0 and below pool.depth")
    return errors


def resolve_backend(auc_record: dict, config: dict) -> str:
    """Backend of one AuC record: its own setting, else the deployment default.
    Always "local" while hss.external_auc is disabled."""
    if settings(config) is None:
        return "local"
    backend = auc_record.get("auth_backend") or (config.get("hss", {}) or {}).get("auth_backend", "local")
    return backend if backend in BACKENDS else "local"


def serving_network_name(plmn_hex: str) -> str:
    """PLMN identity as on S6a (Visited-PLMN-Id, 3 octets hex) to the API form,
    with the MNC in as many digits as the PLMN identity has."""
    plmn = str(plmn_hex).lower()
    if not re.fullmatch(r"[0-9a-f]{6}", plmn):
        raise ValueError(f"not a PLMN identity: {plmn_hex}")
    mcc = plmn[1] + plmn[0] + plmn[3]
    mnc = plmn[5] + plmn[4] + ("" if plmn[2] == "f" else plmn[2])
    return f"mnc{mnc}.mcc{mcc}.3gppnetwork.org"


def _connect_failed(error: Exception) -> bool:
    """True when no connection was established, so nothing reached the AuC."""
    if isinstance(error, requests.exceptions.SSLError):
        return False
    if isinstance(error, requests.exceptions.ConnectTimeout):
        return True
    if isinstance(error, requests.exceptions.ConnectionError):
        reason = getattr(error.args[0], "reason", None) if error.args else None
        return isinstance(reason, urllib3.exceptions.NewConnectionError)
    return False


class ExternalAucClient:
    def __init__(self, url, tls_cert=None, tls_key=None, tls_ca=None, timeout=2.0, connect_timeout=0.5, post=None):
        self.url = url.rstrip("/")
        self.cert = (tls_cert, tls_key) if tls_cert and tls_key else None
        self.verify = tls_ca if tls_ca else True
        self.timeout = (connect_timeout, timeout)
        self.post = post or requests.post

    def fetch(self, reference, av_type, count=1, serving_network=None, resync=None) -> List[dict]:
        """Vectors as dicts of lower-case hex strings. Raises an AucError."""
        body = {"avType": av_type, "count": max(1, min(int(count), MAX_COUNT))}
        if av_type == "EPS_AKA":
            body["servingNetworkName"] = serving_network
        if resync:
            body["resynchronizationInfo"] = {"rand": resync[0], "auts": resync[1]}
        url = f"{self.url}/auc/v1/subscribers/{quote(str(reference), safe='')}/authentication-vectors"
        response = None
        for attempt in (1, 2):
            try:
                response = self.post(
                    url,
                    json=body,
                    cert=self.cert,
                    verify=self.verify,
                    timeout=self.timeout,
                    headers={"Connection": "close", "Accept": "application/json, application/problem+json"},
                )
                break
            except requests.exceptions.RequestException as error:
                # One more attempt when no connection came about; anything
                # later may have consumed vectors in the AuC.
                if attempt == 1 and _connect_failed(error):
                    continue
                raise Unavailable(f"request to the AuC failed: {type(error).__name__}: {error}") from error
        return self._vectors(response, av_type, body["count"])

    @staticmethod
    def _vectors(response, av_type, count) -> List[dict]:
        if response.status_code != 200:
            cause = None
            try:
                cause = response.json().get("cause")
            except Exception:
                pass
            detail = f"AuC answered {response.status_code} cause {cause}"
            if cause == "UNKNOWN_SUBSCRIBER" or (cause is None and response.status_code == 404):
                raise UnknownSubscriber(detail)
            if cause == "RESYNC_REQUIRED":
                raise ResyncRequired(detail)
            raise Unavailable(detail)
        try:
            data = response.json()
            vectors = data["authenticationVectors"]
            if data["avType"] != av_type or not isinstance(vectors, list) or not 1 <= len(vectors) <= count:
                raise ValueError("avType or number of vectors does not match the request")
            result = []
            for vector in vectors:
                if set(vector) != set(_FIELDS[av_type]):
                    raise ValueError("unexpected fields in a vector")
                for name in _FIELDS[av_type]:
                    if not isinstance(vector[name], str) or not _HEX[name].match(vector[name]):
                        raise ValueError(f"{name} has the wrong length or is not hexadecimal")
                result.append({name: vector[name].lower() for name in _FIELDS[av_type]})
            return result
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            # Never log the body: it holds the vectors.
            raise Unavailable(f"invalid answer from the AuC: {error}") from error


PoolKey = Tuple[str, str, Optional[str]]


class VectorPool:
    """Vectors kept ready per subscriber, in memory of this process only."""

    def __init__(self, depth, low_water, max_age, max_subscribers, now: Callable[[], float] = time.monotonic):
        self.depth, self.low_water, self.max_age, self.max_subscribers = depth, low_water, max_age, max_subscribers
        self.now = now
        self.lock = threading.Lock()
        self.vectors: "OrderedDict[PoolKey, List[Tuple[float, dict]]]" = OrderedDict()
        self.generation: Dict[str, int] = {}

    def take(self, key: PoolKey, count: int) -> List[dict]:
        """Up to count vectors, oldest first; each is handed out once."""
        with self.lock:
            entries = self.vectors.get(key)
            if not entries:
                return []
            limit = self.now() - self.max_age
            entries[:] = [entry for entry in entries if entry[0] >= limit]
            taken = [entry[1] for entry in entries[:count]]
            del entries[:count]
            if entries:
                self.vectors.move_to_end(key)
            else:
                del self.vectors[key]
            return taken

    def put(self, key: PoolKey, vectors: List[dict], generation: Optional[int] = None) -> bool:
        """Add vectors. With a generation, only when the subscriber was not
        flushed since generation_of() returned it."""
        with self.lock:
            if generation is not None and generation != self.generation.get(key[0], 0):
                return False
            if not vectors:
                return True
            stamp = self.now()
            self.vectors.setdefault(key, []).extend((stamp, vector) for vector in vectors)
            self.vectors.move_to_end(key)
            while len(self.vectors) > self.max_subscribers:
                self.vectors.popitem(last=False)
            return True

    def flush(self, reference: str) -> None:
        """Drop every vector of a subscriber, and those being fetched for it."""
        with self.lock:
            self.generation[reference] = self.generation.get(reference, 0) + 1
            for key in [key for key in self.vectors if key[0] == reference]:
                del self.vectors[key]
            # The counters only matter while a refill is in flight.
            if len(self.generation) > 4 * self.max_subscribers:
                self.generation = {reference: self.generation[reference]}

    def generation_of(self, reference: str) -> int:
        with self.lock:
            return self.generation.get(reference, 0)

    def size(self, key: PoolKey) -> int:
        with self.lock:
            return len(self.vectors.get(key, ()))

    def total(self) -> int:
        with self.lock:
            return sum(len(entries) for entries in self.vectors.values())


class ExternalAuc:
    """Vectors for one subscriber: from the pool when it has some, else from the AuC."""

    def __init__(self, current: dict, client=None, metric: Optional[Callable] = None,
                 log: Optional[Callable[[str, str], None]] = None,
                 now: Callable[[], float] = time.monotonic, start: bool = True):
        self.settings = current
        self.client = client or ExternalAucClient(
            current["url"], current["tls_cert"], current["tls_key"], current["tls_ca"],
            current["timeout"], current["connect_timeout"])
        self.metric = metric or (lambda *args, **kwargs: None)
        self.log = log or (lambda level, message: None)
        self.now = now
        self.down_until = 0.0
        self.pool = None
        self.refills: "queue.Queue[PoolKey]" = queue.Queue(maxsize=10000)
        self.pending = set()
        self.pending_lock = threading.Lock()
        self.thread = None
        if current["pool_enabled"]:
            self.pool = VectorPool(current["pool_depth"], current["pool_low_water"],
                                   current["pool_max_age_seconds"], current["pool_max_subscribers"], now)
            if start:
                self.thread = threading.Thread(target=self._run, name="external-auc-refill", daemon=True)
                self.thread.start()

    def get(self, reference, av_type, count=1, serving_network=None, resync=None) -> List[dict]:
        """Between 1 and count vectors. Raises an AucError."""
        count = max(1, min(int(count), MAX_COUNT))
        key = (str(reference), av_type, serving_network if av_type == "EPS_AKA" else None)
        if self.pool is None:
            return self._fetch(key, count, resync)
        if resync:
            # The pooled vectors were made with the SQN the UE rejected.
            self.pool.flush(key[0])
            vectors = self._fetch(key, count, resync)
        else:
            vectors = self.pool.take(key, count)
            if not vectors:
                generation = self.pool.generation_of(key[0])
                fetched = self._fetch(key, min(MAX_COUNT, max(count, self.pool.depth)), None)
                vectors = fetched[:count]
                self.pool.put(key, fetched[count:], generation)
        self._pool_changed()
        if self.pool.size(key) <= self.pool.low_water:
            self._request_refill(key)
        return vectors

    def _fetch(self, key: PoolKey, count: int, resync) -> List[dict]:
        if self.now() < self.down_until:
            self._count("skipped", key[1])
            raise Unavailable("the AuC failed a moment ago and is not tried yet")
        started = time.monotonic()
        try:
            vectors = self.client.fetch(key[0], key[1], count, key[2], resync)
        except AucError as error:
            if isinstance(error, Unavailable):
                self.down_until = self.now() + self.settings["down_hold_seconds"]
            self._count(error.cause.lower(), key[1], time.monotonic() - started)
            self.metric("auc_failures_total", "counter", "inc", 1, {"cause": error.cause},
                        "Requests to the external AuC that returned no vectors")
            raise
        self._count("success", key[1], time.monotonic() - started)
        return vectors

    def _count(self, result, av_type, seconds=None):
        self.metric("auc_requests_total", "counter", "inc", 1, {"av_type": av_type, "result": result},
                    "Requests for vectors to the external AuC")
        if seconds is not None:
            self.metric("auc_latency_seconds", "histogram", "observe", seconds, {"av_type": av_type},
                        "Duration of requests to the external AuC")

    def _pool_changed(self):
        self.metric("auc_pool_depth", "gauge", "set", self.pool.total(), {},
                    "Vectors of the external AuC held ready in this process")

    def _request_refill(self, key: PoolKey):
        with self.pending_lock:
            if key in self.pending:
                return
            self.pending.add(key)
        try:
            self.refills.put_nowait(key)
        except queue.Full:
            with self.pending_lock:
                self.pending.discard(key)

    def _run(self):
        while True:
            self.refill_once(self.refills.get())

    def refill_once(self, key: PoolKey) -> None:
        """Fill one pool entry up to the configured depth (refill thread)."""
        try:
            while True:
                missing = self.pool.depth - self.pool.size(key)
                if missing <= 0:
                    break
                generation = self.pool.generation_of(key[0])
                vectors = self._fetch(key, min(missing, MAX_COUNT), None)
                if not self.pool.put(key, vectors, generation):
                    break
            self._pool_changed()
        except AucError as error:
            self.log("warning", f"external AuC: refill for {key[0]} ({key[1]}) failed: {error}")
        except Exception as error:
            self.log("error", f"external AuC: refill for {key[0]} ({key[1]}) failed: {type(error).__name__}: {error}")
        finally:
            with self.pending_lock:
                self.pending.discard(key)
