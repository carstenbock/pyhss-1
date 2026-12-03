# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A request on a connection the service no longer lists is still answered (helm KI-388).

When a peer (the DRA) connects again while its old connection is still open,
handleActiveDiameterPeers() removes the older one from activePeers as a
duplicate. The socket stays open and the peer goes on sending requests on it.
The inbound worker read `.Metadata` from the missing entry, which raised, and
the exception dropped the whole batch: the request itself and the requests of
every other peer that happened to be in it. On hetzner-helsinki one HSS pod
lost about every sixth request for 20 minutes that way; the DRA, getting no
answer, connected again and made the next duplicate."""

import asyncio
import contextlib
import importlib
import json
import sys
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from baseModels import InboundData, Peer

top_dir = Path(Path(__file__) / "../..").resolve()
sys.path.append(str(top_dir / "services"))
diameterService = importlib.import_module("diameterService")

LISTED = ("10.244.0.40", "40622")       # the DRA's current connection
PRUNED = ("10.244.0.40", "55540")       # its older one, removed as a duplicate
NEW = ("10.244.1.204", "59577")         # a connection that has not sent its CER yet


def _peer(ip, port, metadata):
    now = diameterService.datetime.now(diameterService.get_localzone()).isoformat("T")
    return Peer(IpAddress=ip, Port=port, Hostname="cnaas-dra-1" if metadata else "", Connected=True,
                TransportProtocol="", PeerType="", LastConnectTimestamp=now, LastDisconnectTimestamp="",
                ReconnectionCount=0, Metadata=metadata)


def _request(sender, payload):
    return InboundData(SenderIp=sender[0], SenderPort=sender[1], InitialReceiveTimestamp=1, InboundHex=payload)


@pytest.fixture
def service():
    svc = diameterService.DiameterService()
    svc.logTool.logAsync = AsyncMock()
    svc.redisReaderMessaging.sendBulkMessage = AsyncMock()
    svc.benchmarking = False
    svc.activePeers = {
        "-".join(LISTED): _peer(*LISTED, metadata=json.dumps({"DiameterPeerType": "dra"})),
        "-".join(NEW): _peer(*NEW, metadata=""),
    }
    return svc


def _forwarded(service, requests):
    """Run one batch through the worker; returns the senders' ports of what reached the HSS."""
    async def run():
        service.sharedQueue = asyncio.Queue()
        for request in requests:
            service.sharedQueue.put_nowait(request)
        task = asyncio.create_task(service.inboundDataWorker(coroutineUuid="test"))
        for _ in range(20):
            await asyncio.sleep(0)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
    asyncio.run(run())
    sent = []
    for call in service.redisReaderMessaging.sendBulkMessage.await_args_list:
        sent += [json.loads(m)["SenderPort"] for m in call.kwargs["messageList"]]
    return sent


def _exceptions(service):
    return [c.kwargs["message"] for c in service.logTool.logAsync.await_args_list
            if "Exception for inboundDataWorker" in c.kwargs.get("message", "")]


def test_request_on_a_pruned_duplicate_connection_is_answered(service):
    assert _forwarded(service, [_request(PRUNED, "0100")]) == [PRUNED[1]]
    assert _exceptions(service) == []


def test_other_peers_requests_in_the_same_batch_are_not_lost(service):
    # This is what hurt: one message from the pruned connection took the
    # requests of the healthy connection with it.
    batch = [_request(LISTED, "0101"), _request(PRUNED, "0102"), _request(LISTED, "0103")]

    assert _forwarded(service, batch) == [LISTED[1], PRUNED[1], LISTED[1]]
    assert _exceptions(service) == []


def test_new_connection_is_still_validated_before_anything_is_forwarded(service):
    # A connection that has not identified itself (no CER seen) must not get
    # its data through just because validation fails.
    service.validateDiameterInbound = AsyncMock(return_value=False)

    assert _forwarded(service, [_request(NEW, "ffff"), _request(LISTED, "0104")]) == [LISTED[1]]
    service.validateDiameterInbound.assert_awaited_once()


def test_validation_that_raises_costs_only_its_own_message(service):
    service.validateDiameterInbound = AsyncMock(side_effect=KeyError("10.244.1.204-59577"))

    assert _forwarded(service, [_request(NEW, "ffff"), _request(LISTED, "0105")]) == [LISTED[1]]
