#!/usr/bin/env python3
# Copyright 2023-2024 David Kneipp <david@davidkneipp.com>
# Copyright 2025 sysmocom - s.f.m.c. GmbH <info@sysmocom.de>
# SPDX-License-Identifier: AGPL-3.0-or-later
import asyncio
import sys, os, json
import time, uuid
import signal
from datetime import datetime, UTC
import sctp, socket, struct

sys.path.append(os.path.realpath(os.path.dirname(__file__) + "/../lib"))

from messagingAsync import RedisMessagingAsync
from diameterAsync import DiameterAsync
from banners import Banners
from logtool import LogTool
from baseModels import Peer, InboundData, OutboundData
from template_cache import get_template_cache
import pydantic_core
import traceback
from pyhss_config import config


def get_localzone():
    return datetime.now(UTC).astimezone().tzinfo


class DiameterService:
    """
    PyHSS Diameter Service
    A class for handling diameter inbounds and replies on Port 3868, via TCP.
    Functions in this class are high-performance, please edit with care. Last profiled October 6th, 2023.
    """

    def __init__(self):
        self.redisUseUnixSocket = config.get('redis', {}).get('useUnixSocket', False)
        self.redisUnixSocketPath = config.get('redis', {}).get('unixSocketPath', '/var/run/redis/redis-server.sock')
        self.redisHost = config.get('redis', {}).get('host', 'localhost')
        self.redisPort = config.get('redis', {}).get('port', 6379)
        self.redisReaderMessaging = RedisMessagingAsync(host=self.redisHost, port=self.redisPort, useUnixSocket=self.redisUseUnixSocket, unixSocketPath=self.redisUnixSocketPath)
        self.redisWriterMessaging = RedisMessagingAsync(host=self.redisHost, port=self.redisPort, useUnixSocket=self.redisUseUnixSocket, unixSocketPath=self.redisUnixSocketPath)
        self.redisPeerMessaging = RedisMessagingAsync(host=self.redisHost, port=self.redisPort, useUnixSocket=self.redisUseUnixSocket, unixSocketPath=self.redisUnixSocketPath)
        self.redisPeerLogMessaging = RedisMessagingAsync(host=self.redisHost, port=self.redisPort, useUnixSocket=self.redisUseUnixSocket, unixSocketPath=self.redisUnixSocketPath)
        self.redisMetricMessaging = RedisMessagingAsync(host=self.redisHost, port=self.redisPort, useUnixSocket=self.redisUseUnixSocket, unixSocketPath=self.redisUnixSocketPath)
        self.redisDwrMessaging = RedisMessagingAsync(host=self.redisHost, port=self.redisPort, useUnixSocket=self.redisUseUnixSocket, unixSocketPath=self.redisUnixSocketPath)
        self.banners = Banners()
        self.logTool = LogTool(config=config)
        self.diameterLibrary = DiameterAsync(logTool=self.logTool)
        self.activePeers = {}
        self.enableOutboundDwr = config.get('hss', {}).get('send_dwr', False)
        self.outboundDwrInterval = int(config.get('hss', {}).get('send_dwr_interval', 5))
        self.originHost = config.get('hss', {}).get('OriginHost', 'hss01')
        self.originRealm = config.get('hss', {}).get('OriginRealm', "epc.mnc001.mcc001.3gppnetwork.org")
        self.diameterRequestTimeout = int(config.get('hss', {}).get('diameter_request_timeout', 10))
        self.benchmarking = config.get('benchmarking', {}).get('enabled', False)
        self.benchmarkingInterval = config.get('benchmarking', {}).get('reporting_interval', 3600)
        self.diameterRequests = 0
        self.diameterResponses = 0
        self.workerPoolSize = int(config.get('hss', {}).get('diameter_service_workers', 10))
        self.hostname = self.originHost
        self.useExternalSocketService = config.get('hss', {}).get('use_external_socket_service', False)
        self.diameterPeerKey = config.get('hss', {}).get('diameter_peer_key', 'diameterPeers')
        # Graceful stop (KI-171): on SIGTERM stop accepting connections, send
        # each connected peer (the DRAs) a DPR, and keep answering for this long.
        self.shutdownDrainSeconds = float(os.environ.get('HSS_SHUTDOWN_DRAIN_SECONDS',
                                                         config.get('hss', {}).get('shutdown_drain_seconds', 10)))
        self.server = None
        self.shuttingDown = False
        
        # IFC template cache configuration
        self.ifcUseDatabase = config.get('hss', {}).get('ifc_templates', {}).get('use_database', False)
        self.ifcTemplateCache = get_template_cache(logTool=self.logTool)
        self.redisCacheInvalidationMessaging = RedisMessagingAsync(host=self.redisHost, port=self.redisPort, useUnixSocket=self.redisUseUnixSocket, unixSocketPath=self.redisUnixSocketPath)
    
    async def validateDiameterInbound(self, clientAddress: str, clientPort: str, inboundData) -> bool:
        """
        Asynchronously validates a given diameter inbound, and increments the 'Number of Diameter Inbounds' metric.
        """
        try:
            packetVars, avps = await(self.diameterLibrary.decodeDiameterPacket(inboundData))
            originHost = (await(self.diameterLibrary.getAvpData(avps, 264)))[0]
            originHost = bytes.fromhex(originHost).decode("utf-8")
            peerType = await(self.diameterLibrary.getPeerType(originHost))
            self.activePeers[f"{clientAddress}-{clientPort}"].update(Hostname=originHost,
                                                                     Metadata=json.dumps({
                                                                         'DiameterPeerType': (peerType if peerType != None else 'Unknown')
                                                                    })
                                                                    )
            return True
        except Exception as e:
            await(self.logTool.logAsync(service='Diameter', level='warning', message=f"[Diameter] [validateDiameterInbound] Exception: {e}\n{traceback.format_exc()}"))
            await(self.logTool.logAsync(service='Diameter', level='warning', message=f"[Diameter] [validateDiameterInbound] AVPs: {avps}\nPacketVars: {packetVars}"))
            return False

    async def handleIfcTemplateInvalidation(self) -> bool:
        """
        Subscribes to IFC template cache invalidation channel and handles invalidation messages.
        Only runs when ifc_templates.use_database is True.
        """
        try:
            pubsub = await self.redisCacheInvalidationMessaging.subscribe('ifc_template_invalidation')
            if pubsub is None:
                await(self.logTool.logAsync(service='Diameter', level='error', message="[Diameter] [handleIfcTemplateInvalidation] Failed to subscribe to cache invalidation channel"))
                return False
            
            await(self.logTool.logAsync(service='Diameter', level='info', message="[Diameter] [handleIfcTemplateInvalidation] Subscribed to IFC template cache invalidation channel"))
            
            async for message in pubsub.listen():
                try:
                    if message['type'] == 'message':
                        data = json.loads(message['data'].decode('utf-8'))
                        action = data.get('action')
                        
                        if action == 'invalidate':
                            template_id = data.get('template_id')
                            if template_id:
                                self.ifcTemplateCache.invalidate_db_template(template_id)
                                await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [handleIfcTemplateInvalidation] Invalidated template {template_id}"))
                        elif action == 'invalidate_all':
                            count = self.ifcTemplateCache.invalidate_all()
                            await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [handleIfcTemplateInvalidation] Invalidated all templates ({count} templates)"))
                except Exception as e:
                    await(self.logTool.logAsync(service='Diameter', level='warning', message=f"[Diameter] [handleIfcTemplateInvalidation] Error processing message: {e}"))
                    continue
        except Exception as e:
            await(self.logTool.logAsync(service='Diameter', level='error', message=f"[Diameter] [handleIfcTemplateInvalidation] Exception: {traceback.format_exc()}"))
            return False

    async def handleOutboundDwr(self) -> bool:
        """
        Asynchronously sends an outbound DWR every outboundDwrInterval to each connected peer, if enabled.
        """
        while True:
            try:
                outboundDwrEncoded = await(self.diameterLibrary.Request_280(originHost=self.originHost, originRealm=self.originRealm))
                # Iterate over a snapshot: handleConnection() and handleActiveDiameterPeers() may add or
                # remove peers while this loop is awaiting sendMessage() (#310)
                for activePeerKey, activePeerValue in list(self.activePeers.items()):

                    isConnected = activePeerValue.Connected
                    peerIp = activePeerValue.IpAddress
                    peerPort = activePeerValue.Port
                    if not peerIp or not peerPort or not isConnected:
                        continue

                    outboundQueue = f"diameter-outbound-{peerIp}-{peerPort}"
                    outboundData = OutboundData(DestinationIp=peerIp,
                                                DestinationPort=peerPort,
                                                InitialReceiveTimestamp=time.time_ns(),
                                                OutboundHex=outboundDwrEncoded)
                    await(self.logTool.logAsync(service='Diameter', level='debug', message=f"[Diameter] [handleOutboundDwr] Sending Outbound DWR to: {outboundQueue}"))
                    await(self.redisDwrMessaging.sendMessage(queue=outboundQueue, message=outboundData.model_dump_json(), queueExpiry=60, usePrefix=True, prefixHostname=self.hostname, prefixServiceName='diameter'))
                await(asyncio.sleep(self.outboundDwrInterval))
                continue
            except Exception as e:
                await(self.logTool.logAsync(service='Diameter', level='warning', message=f"[Diameter] [handleOutboundDwr] Exception: {e}\n{traceback.format_exc()}"))
                await(asyncio.sleep(self.outboundDwrInterval))
                continue

    async def handleActiveDiameterPeers(self):
        """
        Prunes stale and duplicate entries from self.activePeers, and
        keeps the ActiveDiameterPeers key in Redis current.
        """

        # Flush the any pre-existing peers from Redis when this service is started.
        await(self.redisPeerMessaging.deleteQueue(queue=self.diameterPeerKey, usePrefix=True, prefixHostname=self.hostname, prefixServiceName='diameter'))

        while True:
            try:
                if not len(self.activePeers) > 0:
                    await(asyncio.sleep(1))
                    continue

                activeDiameterPeersTimeout = config.get('hss', {}).get('active_diameter_peers_timeout', 3600)

                activePeers = dict(self.activePeers)
                stalePeers = []
                diameterHosts = {}

                for key, connection in activePeers.items():
                    peerHostname = connection.Hostname
                    if peerHostname:
                        if peerHostname in diameterHosts:
                            diameterHosts[peerHostname].append(key)
                        else:
                            diameterHosts[peerHostname] = [key]

                for host in diameterHosts.values():
                    if len(host) > 1:
                        host.sort(key=lambda x: datetime.fromisoformat(activePeers[x].LastConnectTimestamp), reverse=True)
                        await(self.logTool.logAsync(service='Diameter', level='debug', message=f"[Diameter] [handleActiveDiameterPeers] Adding duplicate peers to stalePeers: {host[1:]}"))
                        stalePeers.extend(host[1:])

                for key, connection in activePeers.items():
                    isConnected = connection.Connected
                    if not isConnected: 
                        if (datetime.now(get_localzone()) - datetime.fromisoformat(connection.LastDisconnectTimestamp)).seconds > activeDiameterPeersTimeout:
                            stalePeers.append(key)
                
                if len(stalePeers) > 0:
                    await(self.logTool.logAsync(service='Diameter', level='debug', message=f"[Diameter] [handleActiveDiameterPeers] Pruning disconnected peers: {stalePeers}"))
                    try:
                        for key in stalePeers:
                            del self.activePeers[key]
                            result = await(self.redisPeerMessaging.deleteHashKey(name=self.diameterPeerKey, key=key, usePrefix=True, prefixHostname=self.hostname, prefixServiceName='diameter'))
                            await(self.logTool.logAsync(service='Diameter', level='error', message=f"{result}"))
                    except Exception as e:
                        await(self.logTool.logAsync(service='Diameter', level='warning', message=f"[Diameter] [handleActiveDiameterPeers] Error removing stale peer: {traceback.format_exc()}"))
                    await(self.logActivePeers())
                
                #Marshal the Peer objects and store in Redis. Take a new snapshot, so that peers pruned
                #above are not written back and peers that connect while awaiting setHashValue() don't
                #change the size of the dict being iterated (#310)
                for peerKey, peer in list(self.activePeers.items()):
                    await(self.redisPeerMessaging.setHashValue(name=self.diameterPeerKey, key=peerKey, value=peer.model_dump_json(), keyExpiry=86400, usePrefix=True, prefixHostname=self.hostname, prefixServiceName='diameter'))

                await(asyncio.sleep(1))
            except Exception as e:
                await(self.logTool.logAsync(service='Diameter', level='warning', message=f"[Diameter] [handleActiveDiameterPeers] Exception: {traceback.format_exc()}"))
                await(asyncio.sleep(1))
                continue

    async def logActivePeers(self):
        """
        Logs the number of active connections on a rolling basis.
        """
        try:
            activePeers = dict(self.activePeers)
            if not len(activePeers) > 0:
                activePeers = ''

            await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [logActivePeers] {len(self.activePeers)} Active Peers {activePeers}"))

            if isinstance(activePeers, dict):
                for peerKey, peerData in activePeers.items():
                    peerHost = peerData.Hostname
                    peerIsConnected = peerData.Connected
                    if peerHost and peerIsConnected:
                        if peerIsConnected:
                            await(self.redisPeerLogMessaging.sendMetric(serviceName='diameter', metricName='prom_diam_connected_state',
                                    metricType='gauge', metricAction='set',
                                    metricLabels={'host': peerHost},
                                    metricValue=1.0, metricHelp='Connection state of diameter peers',
                                    metricExpiry=60,
                                    usePrefix=True,
                                    prefixHostname=self.hostname, 
                                    prefixServiceName='metric'))
                        else:
                            await(self.redisPeerLogMessaging.sendMetric(serviceName='diameter', metricName='prom_diam_connected_state',
                                    metricType='gauge', metricAction='set',
                                    metricLabels={'host': peerHost},
                                    metricValue=0.0, metricHelp='Connection state of diameter peers',
                                    metricExpiry=60,
                                    usePrefix=True,
                                    prefixHostname=self.hostname, 
                                    prefixServiceName='metric'))
        except Exception as e:
            await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [logActivePeers] Exception: {traceback.format_exc()}"))

    async def logProcessedMessages(self):
        """
        Logs the number of processed messages on a rolling basis.
        """
        if not self.benchmarking:
            return False

        benchmarkInterval = int(self.benchmarkingInterval)

        while True:
            await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [logProcessedMessages] Processed {self.diameterRequests} inbound diameter messages in the last {self.benchmarkingInterval} second(s)"))
            await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [logProcessedMessages] Processed {self.diameterResponses} outbound in the last {self.benchmarkingInterval} second(s)"))
            await(self.redisMetricMessaging.sendMetric(serviceName='diameter', metricName='prom_diam_request_count',
                                            metricType='gauge', metricAction='inc', 
                                            metricValue=float(self.diameterRequests),
                                            metricLabels={'benchmark_interval': self.benchmarkingInterval},
                                            metricHelp='Number of Diameter Requests Received',
                                            metricExpiry=60,
                                            usePrefix=True, 
                                            prefixHostname=self.hostname,
                                            prefixServiceName='metric'))
            await(self.redisMetricMessaging.sendMetric(serviceName='diameter', metricName='prom_diam_response_count',
                                            metricType='gauge', metricAction='inc',
                                            metricLabels={'benchmark_interval': self.benchmarkingInterval},
                                            metricValue=float(self.diameterResponses), metricHelp='Number of Diameter Responses Sent',
                                            metricExpiry=60, 
                                            usePrefix=True,
                                            prefixHostname=self.hostname, 
                                            prefixServiceName='metric'))
            self.diameterRequests = 0
            self.diameterResponses = 0
            await(asyncio.sleep(benchmarkInterval))

    async def readInboundData(self, reader, clientAddress: str, clientPort: str, socketTimeout: int, coroutineUuid: str) -> bool:
        """
        Reads incoming data from a connected client. Data is sent to a shared memory-based queue, to be polled and processed by a worker coroutine.
        Each queue entry holds one complete Diameter message.
        Terminates the connection if the client disconnects, the queue fills, a Diameter header is invalid or another exception occurs.
        """
        await(self.logTool.logAsync(service='Diameter', level='debug', message=f"[Diameter] [readInboundData] [{coroutineUuid}] New connection from {clientAddress} on port {clientPort}"))
        clientConnection = f"{clientAddress}-{clientPort}"
        # TCP is a byte stream: a read can end inside a Diameter message, or hold several.
        # Keep the unconsumed bytes per connection and queue only complete messages,
        # framed by the 3-byte Message Length in the Diameter header (RFC 6733 section 3).
        streamBuffer = bytearray()
        while True:
            try:

                inboundData = await(asyncio.wait_for(reader.read(8192), timeout=socketTimeout))

                if reader.at_eof():
                    return False

                streamBuffer += inboundData
                while len(streamBuffer) >= 20:
                    messageLength = int.from_bytes(streamBuffer[1:4], 'big')
                    if streamBuffer[0] != 1 or messageLength < 20:
                        await(self.logTool.logAsync(service='Diameter', level='warning', message=f"[Diameter] [readInboundData] [{coroutineUuid}] Invalid Diameter header from {clientAddress} on port {clientPort} (version {streamBuffer[0]}, length {messageLength}), closing connection."))
                        return False
                    if len(streamBuffer) < messageLength:
                        break
                    diameterMessage = bytes(streamBuffer[:messageLength])
                    del streamBuffer[:messageLength]
                    inboundMessage = InboundData(SenderIp=clientAddress,
                                                 SenderPort=clientPort,
                                                 InitialReceiveTimestamp=time.time_ns(),
                                                 InboundHex=diameterMessage.hex())

                    self.sharedQueue.put_nowait(inboundMessage)

            except Exception as e:
                await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [readInboundData] [{coroutineUuid}] Socket Exception for {clientAddress} on port {clientPort}, closing connection.\n{e}"))
                return False

    async def inboundDataWorker(self, coroutineUuid: str) -> bool:
        """
        Collects messages from the memory queue, performs peer validation and fires them off to redis.
        Waits for the first message, then takes whatever else is already queued, so a single request is
        forwarded immediately and a burst still goes out as one batch. A fixed collection window
        (formerly 100 ms) added up to that much latency to every Diameter answer.
        """
        batchMaxSize = 100
        inboundQueueName = f"diameter-inbound"
        while True:
            try:
                messageList = []
                pendingList = [await(self.sharedQueue.get())]
                while not self.sharedQueue.empty() and len(pendingList) < batchMaxSize:
                    pendingList.append(self.sharedQueue.get_nowait())

                for inboundData in pendingList:
                    # A connection without an entry in activePeers is one that
                    # handleActiveDiameterPeers() pruned as the older duplicate of
                    # a peer that connected again. Its socket is still open and the
                    # peer keeps using it, so its requests are answered: it was
                    # validated when it was added. Reading .Metadata from the
                    # missing entry raised instead, and the exception dropped the
                    # whole batch, with the requests of every other peer in it
                    # (helm KI-388: a DRA that got no answer connected again, which
                    # made the next duplicate).
                    peer = self.activePeers.get(f'{inboundData.SenderIp}-{inboundData.SenderPort}')
                    if peer is not None and len(peer.Metadata) == 0:
                        try:
                            valid = await(self.validateDiameterInbound(inboundData.SenderIp, inboundData.SenderPort, inboundData.InboundHex))
                        except Exception as e:
                            # One message that cannot be validated must not take
                            # the rest of the batch with it.
                            await(self.logTool.logAsync(service='Diameter', level='warning', message=f"[Diameter] [inboundDataWorker] [{coroutineUuid}] Validation failed, discarding data: {e}"))
                            continue
                        if not valid:
                            await(self.logTool.logAsync(service='Diameter', level='warning', message=f"[Diameter] [inboundDataWorker] [{coroutineUuid}] Invalid Diameter Inbound, discarding data."))
                            continue
                        else:
                            await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [inboundDataWorker] [{coroutineUuid}] Validated peer: {inboundData.SenderIp} on port {inboundData.SenderPort}"))

                    await(self.logTool.logAsync(service='Diameter', level='debug', message=f"[Diameter] [inboundDataWorker] [{coroutineUuid}] Queueing to redis: {inboundData}"))
                    messageList.append(inboundData.model_dump_json())
                    if self.benchmarking:
                        self.diameterRequests += 1

                if messageList:
                    await self.redisReaderMessaging.sendBulkMessage(queue=inboundQueueName, messageList=messageList, queueExpiry=self.diameterRequestTimeout, usePrefix=True, prefixHostname=self.hostname, prefixServiceName='diameter')
                    messageList = []

            except Exception as e:
                await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [inboundDataWorker] [{coroutineUuid}] Exception for inboundDataWorker, continuing.\n{e}"))
                pass

    async def writeOutboundData(self, writer, clientAddress: str, clientPort: str, socketTimeout: int, coroutineUuid: str) -> bool:
        """
        Waits for a message to be received from Redis, then sends to the connected client.
        """
        await(self.logTool.logAsync(service='Diameter', level='debug', message=f"[Diameter] [writeOutboundData] [{coroutineUuid}] writeOutboundData with host {clientAddress} on port {clientPort}"))
        while not writer.transport.is_closing():
            try:
                await(self.logTool.logAsync(service='Diameter', level='debug', message=f"[Diameter] [writeOutboundData] [{coroutineUuid}] Waiting for messages for host {clientAddress} on port {clientPort}"))
                pendingOutboundMessage = (await(self.redisWriterMessaging.awaitMessage(key=f"diameter-outbound-{clientAddress}-{clientPort}", usePrefix=True, prefixHostname=self.hostname, prefixServiceName='diameter')))[1]
                outboundData = OutboundData.model_validate(pydantic_core.from_json(pendingOutboundMessage))
                diameterOutboundBinary = bytes.fromhex(outboundData.OutboundHex)
                await(self.logTool.logAsync(service='Diameter', level='debug', message=f"[Diameter] [writeOutboundData] [{coroutineUuid}] Sending: {diameterOutboundBinary.hex()} to to {clientAddress} on {clientPort}."))

                writer.write(diameterOutboundBinary)
                await(writer.drain())
                if self.benchmarking:
                    self.diameterResponses += 1
            except Exception as e:
                await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [writeOutboundData] [{coroutineUuid}] Connection closed for {clientAddress} on port {clientPort}, closing writer.{traceback.format_exc()}"))
                return False

    async def handleConnection(self, reader, writer):
        """
        For each new connection on port 3868, create an asynchronous reader and writer, and handle adding and updating self.activePeers.
        If a reader or writer returns false, ensure that the connection is torn down entirely.
        """
        try:
            coroutineUuid = str(uuid.uuid4())
            (clientAddress, clientPort) = writer.get_extra_info('peername')
            clientPort = str(clientPort)
            await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] New Connection from: {clientAddress} on port {clientPort}"))

            if f"{clientAddress}-{clientPort}" not in self.activePeers:
                activePeer = Peer(
                    IpAddress = clientAddress,
                    Port = clientPort,
                    Hostname = "",
                    Connected = True,
                    TransportProtocol = "",
                    PeerType = "",
                    LastConnectTimestamp = datetime.now(get_localzone()).isoformat('T'),
                    LastDisconnectTimestamp = "",
                    ReconnectionCount = 0,
                    Metadata = "",
                )

                self.activePeers[f"{clientAddress}-{clientPort}"] = activePeer
            else:
                activePeer = self.activePeers.get(f"{clientAddress}-{clientPort}", {})
                if activePeer:
                    reconnectionCount = activePeer.ReconnectionCount
                    reconnectionCount += 1
                    activePeer.ReconnectionCount = reconnectionCount

            self.activePeers[f"{clientAddress}-{clientPort}"].update(LastConnectTimestamp=datetime.now(get_localzone()).isoformat('T'),
                                                                     IpAddress=clientAddress,
                                                                     Port=clientPort,
                                                                     Connected=True)

            await(self.logActivePeers())

            # drain() then waits until everything written is sent, so each Diameter message goes out in
            # its own send(). With the default limit, messages written while the socket is not writable
            # are joined in asyncio's buffer and would leave as one SCTP message, which a peer that takes
            # one Diameter message per SCTP message cannot parse.
            writer.transport.set_write_buffer_limits(high=0)

            readTask = asyncio.create_task(self.readInboundData(reader=reader, clientAddress=clientAddress, clientPort=clientPort, socketTimeout=self.socketTimeout, coroutineUuid=coroutineUuid))
            writeTask = asyncio.create_task(self.writeOutboundData(writer=writer, clientAddress=clientAddress, clientPort=clientPort, socketTimeout=self.socketTimeout, coroutineUuid=coroutineUuid))

            completeTasks, pendingTasks =  await(asyncio.wait([readTask, writeTask], return_when=asyncio.FIRST_COMPLETED))

            for pendingTask in pendingTasks:
                try:
                    pendingTask.cancel()
                    await(asyncio.sleep(0.1))
                except asyncio.CancelledError:
                    pass
      
            writer.close()
            await(writer.wait_closed())
            # The entry may be gone: a duplicate connection is pruned while its
            # socket is still open (helm KI-388).
            closedPeer = self.activePeers.get(f"{clientAddress}-{clientPort}")
            if closedPeer is not None:
                closedPeer.update(LastDisconnectTimestamp=datetime.now(get_localzone()).isoformat('T'),
                                  Connected=False)
            
            await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [handleConnection] [{coroutineUuid}] Connection closed for {clientAddress} on port {clientPort}."))
            await(self.logActivePeers())
            return
        
        except Exception as e:
            await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [handleConnection] [{coroutineUuid}] Unhandled exception in diameterService.handleConnection: {e}"))
            return

    async def shutdown(self):
        """Leave the DRAs' routing before the pod goes (KI-171).

        Stop accepting connections, send a DPR (Disconnect-Cause REBOOTING) to
        every connected peer, so it stops sending requests here and uses the
        other HSS nodes, and keep answering the requests already in flight for
        shutdownDrainSeconds. The other containers of the pod stay up for that
        time (preStop sleep in the chart)."""
        if self.shuttingDown:
            return
        self.shuttingDown = True
        await(self.logTool.logAsync(service='Diameter', level='info', message=f"[Diameter] [shutdown] SIGTERM: closing the listener, DPR to the peers, draining for {self.shutdownDrainSeconds:.0f} s"))
        if self.server is not None:
            self.server.close()
        dpr = await(self.diameterLibrary.Request_282(originHost=self.originHost, originRealm=self.originRealm))
        for peer in list(self.activePeers.values()):
            if not peer.Connected or not peer.IpAddress or not peer.Port:
                continue
            outboundData = OutboundData(DestinationIp=peer.IpAddress, DestinationPort=peer.Port,
                                        InitialReceiveTimestamp=time.time_ns(), OutboundHex=dpr)
            await(self.redisDwrMessaging.sendMessage(queue=f"diameter-outbound-{peer.IpAddress}-{peer.Port}", message=outboundData.model_dump_json(),
                                                     queueExpiry=60, usePrefix=True, prefixHostname=self.hostname, prefixServiceName='diameter'))
        await(asyncio.sleep(self.shutdownDrainSeconds))
        await(self.logTool.logAsync(service='Diameter', level='info', message="[Diameter] [shutdown] drained, exiting"))
        os._exit(0)

    async def startServer(self, host: str=None, port: int=None, type: str=None):
        """
        Start a server with the given parameters and handle new clients with self.handleConnection.
        Also create a single instance of self.handleActiveDiameterPeers and self.logProcessedMessages.

        If self.useExternalSocketService is True, we'll only use this microservice to handle outbound DWRs and manage stored peers.
        """

        self.sharedQueue = asyncio.Queue(maxsize=1024)

        if self.enableOutboundDwr:
            handleOutboundDwrTask = asyncio.create_task(self.handleOutboundDwr())

        handleActiveDiameterPeerTask = asyncio.create_task(self.handleActiveDiameterPeers())
        
        # Start IFC template cache invalidation subscriber if database mode is enabled
        if self.ifcUseDatabase:
            handleIfcTemplateInvalidationTask = asyncio.create_task(self.handleIfcTemplateInvalidation())

        if not self.useExternalSocketService:

            for i in range(self.workerPoolSize):
                asyncio.create_task(self.inboundDataWorker(coroutineUuid=f'inboundDataWorker-{i}'))

            if host is None:
                host=str(config.get('hss', {}).get('bind_ip', '127.0.0.1')[0])
            
            if port is None:
                port=int(config.get('hss', {}).get('bind_port', 3868))
            
            if type is None:
                type=str(config.get('hss', {}).get('transport', 'TCP'))

            self.socketTimeout = int(config.get('hss', {}).get('client_socket_timeout', 300))
            
            if self.benchmarking:
                logProcessedMessagesTask = asyncio.create_task(self.logProcessedMessages())

            if type.upper() == 'TCP':
                server = await(asyncio.start_server(self.handleConnection, host, port))
            elif type.upper() == 'SCTP':
                self.sctpSocket = sctp.sctpsocket_tcp(socket.AF_INET)
                self.sctpSocket.setblocking(False)
                self.sctpSocket.events.clear()
                self.sctpSocket.bind((host, port))
                self.sctpRtoInfo = self.sctpSocket.get_rtoinfo()
                self.sctpRtoMin = config.get('hss', {}).get('sctp', {}).get('rtoMin', 500)
                self.sctpRtoMax = config.get('hss', {}).get('sctp', {}).get('rtoMax', 5000)
                self.sctpRtoInitial = config.get('hss', {}).get('sctp', {}).get('rtoInitial', 1000)
                self.sctpRtoInfo.initial = int(self.sctpRtoInitial)
                self.sctpRtoInfo.max = int(self.sctpRtoMax)
                self.sctpRtoInfo.min = int(self.sctpRtoMin)
                self.sctpSocket.set_rtoinfo(self.sctpRtoInfo)
                # Accepted associations inherit both options below from the listening socket.
                # Nagle off (RFC 3539 3.2: not used with SCTP): with it on, an answer sent while the
                # peer still delays its SACK for the previous one (200 ms on Linux) waits for that SACK.
                self.sctpSocket.set_nodelay(1)
                # Payload protocol identifier 46, Diameter in clear text (RFC 6733 2.1.1), as the default
                # of every send: asyncio writes with plain send(), which would otherwise use PPID 0.
                # struct sctp_sndrcvinfo: stream, ssn, flags, ppid (network order), context, ttl, tsn, cumtsn, assoc_id
                self.sctpSocket.setsockopt(socket.IPPROTO_SCTP, 10,  # SCTP_DEFAULT_SEND_PARAM
                                           struct.pack("=HHH2xIIIIIi", 0, 0, 0, socket.htonl(46), 0, 0, 0, 0, 0))
                self.sctpAssociatedParameters = self.sctpSocket.get_assocparams()
                sctpInitParameters = {
                    "initialRto": self.sctpRtoInfo.initial,
                    "rtoMin": self.sctpRtoInfo.min,
                    "rtoMax": self.sctpRtoInfo.max
                }
                self.sctpSocket.listen()
                await(self.logTool.logAsync(service='Diameter', level='debug', message=f"[Diameter] [startServer] SCTP Parameters: {sctpInitParameters}"))

                server = await(asyncio.start_server(self.handleConnection, sock=self.sctpSocket))
            else:
                return False
            self.server = server
            try:
                asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, lambda: asyncio.ensure_future(self.shutdown()))
            except (NotImplementedError, RuntimeError):
                pass
            servingAddresses = ', '.join(str(sock.getsockname()) for sock in server.sockets)
            await(self.logTool.logAsync(service='Diameter', level='info', message=f"{self.banners.diameterService()}\n[Diameter] Serving on {servingAddresses}"))
            async with server:
                try:
                    await(server.serve_forever())
                except asyncio.CancelledError:
                    if not self.shuttingDown:
                        raise
                # Closing the listener ends serve_forever(); the open connections
                # keep being served until shutdown() exits the process.
                while self.shuttingDown:
                    await(asyncio.sleep(3600))


def main():
    diameterService = DiameterService()
    asyncio.run(diameterService.startServer())


if __name__ == '__main__':
    main()
