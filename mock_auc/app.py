# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mock Authentication Centre: reference server of the AuC Vector Service API v1.

Computes Milenage vectors from a key file. For tests and as an example for
implementers of the server side (docs/auc-vector-service-v1.yaml); not for
real subscriber keys: the keys sit in a plain file and the sequence numbers
are lost on a restart.
"""

import hmac
import os
import re
import sys
import threading
from typing import List, Literal, Optional, Union

import yaml
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

sys.path.append(os.path.realpath(os.path.dirname(__file__) + "/../lib"))

from milenage import Milenage  # noqa: E402

HEX32 = r"^[A-Fa-f0-9]{32}$"
# AMF of the MAC-S computation in a re-synchronisation (TS 33.102 section 6.3.3).
RESYNC_AMF = b"\x00\x00"
IND_BITS = 5


class ResynchronizationInfo(BaseModel):
    rand: str = Field(pattern=HEX32)
    auts: str = Field(pattern=r"^[A-Fa-f0-9]{28}$")


class AuthenticationVectorRequest(BaseModel):
    avType: Literal["EPS_AKA", "IMS_AKA"]
    count: int = Field(default=1, ge=1, le=5)
    servingNetworkName: Optional[str] = Field(default=None, pattern=r"^mnc[0-9]{2,3}\.mcc[0-9]{3}\.3gppnetwork\.org$")
    resynchronizationInfo: Optional[ResynchronizationInfo] = None


class AvEpsAka(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rand: str = Field(pattern=HEX32)
    xres: str = Field(pattern=r"^([A-Fa-f0-9]{2}){4,16}$")
    autn: str = Field(pattern=HEX32)
    kasme: str = Field(pattern=r"^[A-Fa-f0-9]{64}$")


class AvImsAka(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rand: str = Field(pattern=HEX32)
    xres: str = Field(pattern=r"^([A-Fa-f0-9]{2}){4,16}$")
    autn: str = Field(pattern=HEX32)
    ck: str = Field(pattern=HEX32)
    ik: str = Field(pattern=HEX32)


class AuthenticationVectorResponse(BaseModel):
    avType: Literal["EPS_AKA", "IMS_AKA"]
    authenticationVectors: List[Union[AvEpsAka, AvImsAka]] = Field(min_length=1, max_length=5)


class ProblemDetails(BaseModel):
    type: Optional[str] = None
    title: Optional[str] = None
    status: int
    detail: Optional[str] = None
    cause: Literal["INVALID_REQUEST", "UNKNOWN_SUBSCRIBER", "RESYNC_REQUIRED", "UNAVAILABLE"]


def problem(status: int, cause: str, detail: str) -> JSONResponse:
    return JSONResponse(
        {"title": cause.replace("_", " ").capitalize(), "status": status, "detail": detail, "cause": cause},
        status_code=status,
        media_type="application/problem+json",
    )


def plmn_octets(serving_network_name: str) -> bytes:
    """PLMN identity (TS 24.008 section 10.5.1.3) from mnc<MNC>.mcc<MCC>.3gppnetwork.org."""
    mnc, mcc = re.match(r"^mnc([0-9]{2,3})\.mcc([0-9]{3})\.", serving_network_name).groups()
    third = mnc[2] if len(mnc) == 3 else "f"
    return bytes.fromhex(mcc[1] + mcc[0] + third + mcc[2] + mnc[1] + mnc[0])


class KeyStore:
    """Subscriber keys and sequence numbers, in memory."""

    def __init__(self, subscribers: dict):
        self.lock = threading.Lock()
        self.subscribers = {}
        for reference, entry in (subscribers or {}).items():
            self.subscribers[str(reference)] = {
                "ki": bytes.fromhex(entry["ki"]),
                "opc": bytes.fromhex(entry["opc"]),
                "amf": bytes.fromhex(str(entry.get("amf", "8000"))),
                "sqn": int(entry.get("sqn", 0)),
            }

    @classmethod
    def from_file(cls, path: str) -> "KeyStore":
        with open(path) as handle:
            return cls((yaml.safe_load(handle) or {}).get("subscribers"))

    @staticmethod
    def next_sqn(sqn: int) -> int:
        """SQN = SEQ || IND (TS 33.102 Annex C.1.1.1): both go up by one, so
        the vectors of one batch and of concurrent batches differ in IND and a
        USIM accepts them in any order (Annex C.2.2)."""
        seq = (sqn >> IND_BITS) + 1
        ind = ((sqn & ((1 << IND_BITS) - 1)) + 1) % (1 << IND_BITS)
        return ((seq << IND_BITS) | ind) & ((1 << 48) - 1)

    def vectors(self, reference: str, request: AuthenticationVectorRequest) -> Optional[list]:
        with self.lock:
            subscriber = self.subscribers.get(reference)
            if subscriber is None:
                return None
            ki, opc = subscriber["ki"], subscriber["opc"]
            if request.resynchronizationInfo is not None:
                rand = bytes.fromhex(request.resynchronizationInfo.rand)
                auts = bytes.fromhex(request.resynchronizationInfo.auts)
                sqn_ms, mac_s = Milenage(RESYNC_AMF).generate_resync(auts, ki, opc, rand)
                # Only an AUTS of this USIM moves the SQN (TS 33.102 section 6.3.5).
                if hmac.compare_digest(bytes(mac_s), auts[6:]):
                    subscriber["sqn"] = sqn_ms
            milenage = Milenage(subscriber["amf"])
            result = []
            for _ in range(request.count):
                subscriber["sqn"] = self.next_sqn(subscriber["sqn"])
                if request.avType == "EPS_AKA":
                    rand, xres, autn, kasme = milenage.generate_eutran_vector(
                        ki, opc, subscriber["sqn"], plmn_octets(request.servingNetworkName)
                    )
                    result.append(
                        {"rand": rand.hex(), "xres": xres.hex(), "autn": bytes(autn).hex(), "kasme": kasme.hex()}
                    )
                else:
                    rand, xres, autn, ck, ik = milenage.generate_maa_vector(ki, opc, subscriber["sqn"], b"")
                    result.append(
                        {"rand": rand.hex(), "xres": xres.hex(), "autn": bytes(autn).hex(), "ck": ck.hex(), "ik": ik.hex()}
                    )
            return result


def create_app(store: KeyStore) -> FastAPI:
    app = FastAPI(title="AuC Vector Service API", version="1.0.0", docs_url=None, redoc_url=None)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, error: RequestValidationError):
        fields = ", ".join(".".join(str(part) for part in item["loc"]) for item in error.errors())
        return problem(400, "INVALID_REQUEST", f"invalid: {fields}")

    @app.post(
        "/auc/v1/subscribers/{aucReference}/authentication-vectors",
        operation_id="generateAuthenticationVectors",
        response_model=AuthenticationVectorResponse,
        responses={
            status: {"model": ProblemDetails, "content": {"application/problem+json": {}}}
            for status in (400, 404, 409, 503)
        },
    )
    def generate_authentication_vectors(aucReference: str, body: AuthenticationVectorRequest):  # noqa: N803
        if body.avType == "EPS_AKA" and not body.servingNetworkName:
            return problem(400, "INVALID_REQUEST", "servingNetworkName is required for EPS_AKA")
        vectors = store.vectors(aucReference, body)
        if vectors is None:
            return problem(404, "UNKNOWN_SUBSCRIBER", "no credentials for this aucReference")
        return {"avType": body.avType, "authenticationVectors": vectors}

    return app
