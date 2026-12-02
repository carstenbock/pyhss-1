# Bulk deregistration job of the OAM API.
# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Rate-limited deregistration of many subscribers (volte.io ADR-0073).

One job at a time runs as a thread of the API process that started it. Its
state lives in Redis, so every API worker can report or cancel it, and a job
whose process died is recognised by its expired lock.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from typing import Callable, List, Optional, Sequence

MODES = {
    # The subscriber keeps the subscription in both modes, so the CLR asks the
    # UE to attach again (TS 29.272 7.3.152, Reattach-Required).
    "full": ("pcrf", "epc", "ims", "swx"),
    "epc": ("epc",),
}
RATE_DEFAULT = 10
RATE_MAX = 100

JOB_KEY = "bulk_deregister:job"
LOCK_KEY = "bulk_deregister:lock"
CANCEL_KEY = "bulk_deregister:cancel"
# Longer than the slowest single teardown: every Diameter node asked in turn,
# 5 s relay timeout each.
LOCK_SECONDS = 120
FAILURES_KEPT = 20


def validate(mode, rate) -> int:
    """Return the rate as int; ValueError names what is wrong with the request."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {sorted(MODES)}")
    try:
        rate = int(rate)
    except (TypeError, ValueError):
        raise ValueError("rate must be a whole number of subscribers per second")
    if not 1 <= rate <= RATE_MAX:
        raise ValueError(f"rate must be between 1 and {RATE_MAX} subscribers per second")
    return rate


def _decode(value) -> str:
    return value.decode("utf-8") if isinstance(value, bytes) else (value or "")


def status(redis) -> Optional[dict]:
    """The last job, or None when there never was one. A job still marked
    running whose lock is gone lost its process: it is reported as interrupted."""
    raw = redis.get(JOB_KEY)
    if not raw:
        return None
    job = json.loads(_decode(raw))
    if job["state"] == "running" and _decode(redis.get(LOCK_KEY)) != job["id"]:
        job["state"] = "interrupted"
    return job


def cancel(redis) -> Optional[dict]:
    """Ask the running job to stop before its next subscriber. Returns the job,
    or None when none is running."""
    job = status(redis)
    if job is None or job["state"] != "running":
        return None
    redis.set(CANCEL_KEY, job["id"], ex=LOCK_SECONDS)
    return job


def start(redis, imsis: Sequence[str], mode: str, rate: int, teardown: Callable[[str, Sequence[str]], List[str]],
          serving_mme: Optional[str] = None, node: str = "", sleep=time.sleep, clock=time.monotonic,
          run_in_thread: bool = True) -> Optional[dict]:
    """Start a job over imsis. Returns its state, or None when another job runs.

    teardown(imsi, domains) deregisters one subscriber and returns the domains
    no HSS node could send (empty when all went out).
    """
    job_id = uuid.uuid4().hex
    if not redis.set(LOCK_KEY, job_id, nx=True, ex=LOCK_SECONDS):
        return None
    job = {
        "id": job_id, "state": "running", "mode": mode, "rate": rate, "serving_mme": serving_mme or None,
        "node": node, "total": len(imsis), "processed": 0, "failed": 0, "failures": [],
        "started": int(time.time()), "updated": int(time.time()), "finished": None,
    }
    redis.set(JOB_KEY, json.dumps(job))
    args = (redis, job, list(imsis), teardown, sleep, clock)
    if run_in_thread:
        threading.Thread(target=_run, args=args, name="bulk-deregister", daemon=True).start()
    else:
        _run(*args)
    return job


def _run(redis, job: dict, imsis: List[str], teardown, sleep, clock) -> None:
    domains = MODES[job["mode"]]
    began = clock()
    state = "completed"
    try:
        for index, imsi in enumerate(imsis):
            if _decode(redis.get(CANCEL_KEY)) == job["id"]:
                state = "cancelled"
                break
            # The rate is an upper bound: a teardown that takes longer than its
            # slot is not made up for by a burst afterwards.
            wait = began + index / job["rate"] - clock()
            if wait > 0:
                sleep(wait)
            else:
                began = clock() - index / job["rate"]
            try:
                unsent = teardown(imsi, domains)
                error = f"no HSS node could send {list(unsent)}" if unsent else None
            except Exception as exc:
                error = str(exc)
            job["processed"] += 1
            if error:
                job["failed"] += 1
                if len(job["failures"]) < FAILURES_KEPT:
                    job["failures"].append({"imsi": imsi, "reason": error})
            job["updated"] = int(time.time())
            redis.set(JOB_KEY, json.dumps(job))
            redis.set(LOCK_KEY, job["id"], ex=LOCK_SECONDS)
    except Exception as exc:
        state = "failed"
        job["error"] = str(exc)
    finally:
        job["state"] = state
        job["finished"] = job["updated"] = int(time.time())
        try:
            redis.set(JOB_KEY, json.dumps(job))
            redis.delete(LOCK_KEY, CANCEL_KEY)
        except Exception:
            pass
