# Learned TAC database of the EIR.
# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
TAC (Type Allocation Code) to vendor and model, learned from what the
platform's own devices say about themselves (volte.io ADR-0074).

An observation is an IMEI (or a TAC) together with either vendor and model as
separate fields (source "entitlement": a TS.43 request names them) or a SIP
User-Agent (source "user-agent": only some vendors put the model into it).
Only the TAC is kept; the serial number of the IMEI never reaches the table.
"""

from __future__ import annotations

import re
from typing import Optional, Tuple

SOURCES = ("entitlement", "user-agent")
# A lower number wins: a device that names vendor and model is believed over
# a guess from a User-Agent.
_RANK = {source: rank for rank, source in enumerate(SOURCES)}

# User-Agent of an IMS registration to (vendor, model). Each pattern was seen
# on a real phone; a vendor that does not name the model gives model "".
_USER_AGENTS = (
    # "SM-A556B-A556BXXUIEZJ1 Samsung IMS 6.0"
    (re.compile(r"^(SM-[A-Z0-9]+)-\S+ Samsung IMS\b"), "Samsung", 1),
    # "iOS/27.2 iPhone": the model is not sent
    (re.compile(r"^iOS/\S+(?: \(\S+\))? (iPhone|iPad)\b"), "Apple", 1),
    # "Nothing_A059_C5.0-261106-1007"
    (re.compile(r"^Nothing_([A-Za-z0-9]+)_"), "Nothing", 1),
)


def tac_of(imei) -> Optional[str]:
    """The eight TAC digits of an IMEI, IMEISV or TAC in any usual notation
    ("35915056-929107-0", "urn:gsma:imei:..."); None when there are fewer."""
    value = str(imei or "")
    value = value.rsplit(":", 1)[-1] if "imei" in value.lower() else value
    digits = re.sub(r"[\s-]", "", value)
    return digits[:8] if re.fullmatch(r"\d{8,16}", digits) else None


def device_from_user_agent(user_agent) -> Tuple[str, str]:
    """(vendor, model) named by a User-Agent, ("", "") for an unknown form."""
    for pattern, vendor, group in _USER_AGENTS:
        hit = pattern.match(str(user_agent or "").strip())
        if hit:
            return vendor, hit.group(group)
    return "", ""


def normalise(observation: dict) -> Optional[dict]:
    """An observation as the table stores it, None when it teaches nothing
    (no TAC, an unknown source, neither a device name nor a User-Agent)."""
    tac = tac_of(observation.get("imei") or observation.get("tac"))
    source = observation.get("source")
    if not tac or source not in _RANK:
        return None
    user_agent = str(observation.get("user_agent") or "").strip()[:255]
    vendor = str(observation.get("vendor") or "").strip()[:100]
    model = str(observation.get("model") or "").strip()[:100]
    if source == "user-agent":
        vendor, model = device_from_user_agent(user_agent)
    if not (vendor or model or user_agent):
        return None
    return {"tac": tac, "vendor": vendor, "model": model, "source": source, "user_agent": user_agent}


def replaces(stored_source, stored_named: bool, new: dict) -> bool:
    """Whether a new observation's vendor and model replace the stored ones:
    a better source always, the same source with its latest word, a worse
    source only while the row names no device at all."""
    if not stored_named:
        return True
    named = bool(new["vendor"] or new["model"])
    return named and _RANK[new["source"]] <= _RANK.get(stored_source, len(SOURCES))
