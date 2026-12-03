# Copyright 2021-2025 Nick <nick@nickvsnetworking.com>
# Copyright 2023-2025 David Kneipp <david@davidkneipp.com>
# Copyright 2024-2025 Lennart Rosam <hello@takuto.de>
# Copyright 2024-2025 Alexander Couzens <lynxis@fe80.eu>
# Copyright 2025 sysmocom - s.f.m.c. GmbH <info@sysmocom.de>
# SPDX-License-Identifier: AGPL-3.0-or-later
from typing import Optional

import sqlalchemy
from sqlalchemy import Column, Integer, SmallInteger, String, MetaData, Table, Boolean, ForeignKey, select, UniqueConstraint, DateTime, BigInteger, Text, DateTime, Float
from sqlalchemy import create_engine
from sqlalchemy.sql import desc, func
from sqlalchemy.orm import sessionmaker, relationship, Session, class_mapper
from sqlalchemy.orm.attributes import History, get_history
from sqlalchemy.orm import declarative_base
import  os
import datetime, time
from datetime import timezone
import re
import binascii
import hmac
import uuid
import socket
import pprint
import S6a_crypt
import external_auc
import tac_database
from databaseSchema import DatabaseSchema
from baseModels import SubscriberInfo, LocationInfo2G
from gsup.protocol.ipa_peer import IPAPeerRole
from messaging import RedisMessaging
import json
import socket
import traceback
from ast import literal_eval
from pyhss_config import config


geored_config_changed = None

def geored_check_updated_endpoints(config):
    global geored_config_changed
    update_file = config.get('geored', {}).get('update_file', '/tmp/pyhss_geored_endpoints.txt')
    if update_file and update_file != '':
        if os.path.isfile(update_file):
            if (geored_config_changed != os.path.getmtime(update_file)):
                print(f"Geored config updated: {geored_config_changed}")
                try:
                    config.get('geored', {})['endpoints'] = yaml.safe_load(open(update_file, 'r'))
                    geored_config_changed = os.path.getmtime(update_file)
                except:
                    print(f"Error reading updated endpoints from {update_file}")
    return config.get('geored', {}).get('endpoints', [])

# Columns of the auc table that are never shown again once written: not in
# API answers, the operation log, webhooks or log files.
AUC_SECRET_COLUMNS = ('opc', 'ki', 'des', 'kid', 'psk', 'adm1')
REDACTED = 'redacted'

Base = declarative_base()

class DATABASE_SCHEMA_VERSION(Base):
    __tablename__ = "database_schema_version"
    upgrade_id = Column(Integer, primary_key=True, doc="Schema version")
    comment = Column(String(512), doc="Notes about this version upgrade")
    date = Column(DateTime(timezone=True), server_default=sqlalchemy.sql.func.now(), doc="When the upgrade was done")

class APN(Base):
    __tablename__ = 'apn'
    apn_id = Column(Integer, primary_key=True, doc='Unique ID of APN')
    apn = Column(String(50), nullable=False, doc='Short name of the APN')
    ip_version = Column(Integer, default=0, doc="IP version used - 0: ipv4, 1: ipv6 2: ipv4+6 3: ipv4 or ipv6 4:  [3GPP TS 29.272 7.3.62]")
    pgw_address = Column(String(50), doc='IP of the PGW')
    sgw_address = Column(String(50), doc='IP of the SGW')
    charging_characteristics = Column(String(4), default='0800', doc='For the encoding of this information element see 3GPP TS 32.298 [9]')
    apn_ambr_dl = Column(Integer, nullable=False, doc='Downlink Maximum Bit Rate for this APN')
    apn_ambr_ul = Column(Integer, nullable=False, doc='Uplink Maximum Bit Rate for this APN')
    qci = Column(Integer, default=9, doc='QoS Class Identifier')
    arp_priority = Column(Integer, default=4, doc='Allocation and Retention Policy - Bearer priority level (1-15)')
    arp_preemption_capability = Column(Boolean, default=False, doc='Allocation and Retention Policy - Capability to Preempt resources from other Subscribers')
    arp_preemption_vulnerability = Column(Boolean, default=True, doc='Allocation and Retention Policy - Vulnerability to have resources Preempted by other Subscribers')
    charging_rule_list = Column(String(18), doc='Comma separated list of predefined ChargingRules to be installed in CCA-I')
    nbiot = Column(Boolean, default=0, doc="Whether this APN provides NBIoT")
    nidd_scef_id = Column(String(512), default=None, doc="ID of SCEF to be used for NIDD for NB-IoT")
    nidd_scef_realm = Column(String(512), default=None, doc='Realm of the SCEF for NIDD for NB-IoT')
    nidd_mechanism = Column(Integer, default=None, doc="Mechanism used to transfer Non-IP-Data: SGi-BASED-DATA-DELIVERY (0) or SCEF-BASED-DATA-DELIVERY (1)")
    nidd_rds = Column(Integer, default=None, doc="Indicates if Reliable Data Service is enabled or disabled for this APN: DISABLED (0) or ENABLED (1)")
    nidd_preferred_data_mode = Column(Integer, default=None, doc="Preferred-Data-Mode: Data over User Plane Preferred (0) or Data over Control Plane Preferred (1)")
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("APN_OPERATION_LOG", back_populates="apn")

class AUC(Base):
    __tablename__ = 'auc'
    auc_id = Column(Integer, primary_key = True, doc='Unique ID of AuC entry')
    ki = Column(String(32), doc='SIM Key - Authentication Key - Ki (not needed with auth_backend external)')
    opc = Column(String(32), doc='SIM Key - Network Operators key OPc (not needed with auth_backend external)')
    amf = Column(String(4), doc='Authentication Management Field', nullable=False)
    sqn = Column(BigInteger, default=1, doc='Authentication sequence number, 1 when created without one (a NULL SQN failed every vector request, volte.io KI-251)')
    iccid = Column(String(20), unique=True, doc='Integrated Circuit Card Identification Number')
    imsi = Column(String(18), unique=True, doc='International Mobile Subscriber Identity')
    batch_name = Column(String(20), doc='Name of SIM Batch')
    sim_vendor = Column(String(20), doc='SIM Vendor')
    esim = Column(Boolean, default=0, doc='Card is eSIM')
    lpa = Column(String(128), doc='LPA URL for activating eSIM')
    pin1 = Column(String(20), doc='PIN1')
    pin2 = Column(String(20), doc='PIN2')
    puk1 = Column(String(20), doc='PUK1')
    puk2 = Column(String(20), doc='PUK2')
    kid = Column(String(20), doc='KID')
    psk = Column(String(128), doc='PSK')
    des = Column(String(128), doc='DES')
    adm1 = Column(String(20), doc='ADM1')
    algo = Column(String(20), default='3', doc='2G Authentication Algorithm (1 = Comp128v1, 2 = Comp128v2, 3 = Comp128v3, All Other= 3G auth with 2g keys from 3G Milenage)')
    misc1 = Column(String(128), doc='For misc data storage 1')
    misc2 = Column(String(128), doc='For misc data storage 2')
    misc3 = Column(String(128), doc='For misc data storage 3')
    misc4 = Column(String(128), doc='For misc data storage 4')
    auth_backend = Column(String(16), doc='Where the authentication vectors come from: local, external, or empty for the default of the deployment (hss.auth_backend)')
    auc_reference = Column(String(128), doc='Identifier of the credentials in the external AuC (auth_backend external)')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("AUC_OPERATION_LOG", back_populates="auc")
    
class SUBSCRIBER(Base):
    __tablename__ = 'subscriber'
    subscriber_id = Column(Integer, primary_key = True, doc='Unique ID of Subscriber entry')
    imsi = Column(String(18), unique=True, doc='International Mobile Subscriber Identity')
    enabled = Column(Boolean, default=1, doc='Subscriber enabled/disabled')
    auc_id = Column(Integer, ForeignKey('auc.auc_id'), doc='Reference to AuC ID defined with SIM Auth data', nullable=False)
    default_apn = Column(Integer, ForeignKey('apn.apn_id'), doc='APN ID to use for the default APN', nullable=False)
    apn_list = Column(String(64), doc='Comma separated list of APN IDs allowed via S6a (mobile access)', nullable=False)
    apn_list_swx = Column(String(64), doc='Comma separated list of APN IDs allowed via SWx (untrusted access via ePDG); NULL or empty = SWx access denied (DIAMETER_ERROR_USER_NO_NON_3GPP_SUBSCRIPTION)', nullable=True, default=None)
    msisdn = Column(String(18), index=True, doc='Primary Phone number of Subscriber')
    ue_ambr_dl = Column(Integer, default=999999, doc='Downlink Aggregate Maximum Bit Rate')
    ue_ambr_ul = Column(Integer, default=999999, doc='Uplink Aggregate Maximum Bit Rate')
    # ONLY_PACKET by default: the platform has no CS domain (no SGs/MSC). With
    # PACKET_AND_CIRCUIT the MME grants a combined attach and phones try CS
    # fallback for calls, which fails and detaches them (TS 23.272).
    nam = Column(Integer, default=2, doc='Network Access Mode [3GPP TS 23.008 2.1.1.2] - 0 (PACKET_AND_CIRCUIT) or 2 (ONLY_PACKET, default)')
    roaming_enabled = Column(Boolean, default=1, doc='Whether or not to enable roaming on this subscriber')
    roaming_rule_list = Column(String(512), doc='Comma separated list of roaming rules applicable to this subscriber')
    subscribed_rau_tau_timer = Column(Integer, default=300, doc='Subscribed periodic TAU/RAU timer value in seconds')
    serving_mme = Column(String(512), doc='MME serving this subscriber')
    serving_mme_timestamp = Column(DateTime, doc='Timestamp of attach to MME')
    serving_mme_realm = Column(String(512), doc='Realm of serving mme')
    serving_mme_peer = Column(String(512), doc='Diameter peer used to reach MME then ; then the HSS the Diameter peer is connected to')
    serving_msc = Column(String(512), doc='MSC serving this subscriber')
    serving_msc_timestamp = Column(DateTime, doc='Timestamp of attach to MSC')
    serving_vlr = Column(String(512), doc='VLR serving this subscriber')
    serving_vlr_timestamp = Column(DateTime, doc='Timestamp of attach to VLR')    
    serving_sgsn = Column(String(512), doc='SGSN serving this subscriber')
    serving_sgsn_timestamp = Column(DateTime, doc='Timestamp of attach to SGSN')
    last_seen_eci = Column(String(64), doc='Last ECI seen serving this subscriber')
    last_seen_enodeb_id = Column(String(64), doc='Last eNodeB seen serving this subscriber')
    last_seen_cell_id = Column(String(64), doc='Last Cell ID seen serving this subscriber')
    last_seen_tac = Column(String(64), doc='Last Tracking Area Code seen serving this subscriber')
    last_seen_mcc = Column(String(3), doc='Last MCC seen serving this subscriber')
    last_seen_mnc = Column(String(3), doc='Last MNC seen serving this subscriber')
    last_location_update_timestamp = Column(DateTime, doc='Timestamp of last CCR providing location information')

    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("SUBSCRIBER_OPERATION_LOG", back_populates="subscriber")

class SUBSCRIBER_ROUTING(Base):
    __tablename__ = 'subscriber_routing'
    __table_args__ = (
        # this can be db.PrimaryKeyConstraint if you want it to be a primary key
        UniqueConstraint('subscriber_id', 'apn_id'),
    )
    subscriber_routing_id = Column(Integer, primary_key=True, doc='Unique ID of Subscriber Routing item')
    subscriber_id = Column(Integer, ForeignKey('subscriber.subscriber_id', ondelete='CASCADE'), doc='subscriber_id of the served subscriber')
    apn_id = Column(Integer, ForeignKey('apn.apn_id', ondelete='CASCADE'), doc='apn_id of the target apn')
    ip_version = Column(Integer, default=0, doc="IP version used - 0: ipv4, 1: ipv6 2: ipv4+6 3: ipv4 or ipv6 [3GPP TS 29.272 7.3.62]")
    ip_address = Column(String(254), doc='IP of the UE')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("SUBSCRIBER_ROUTING_OPERATION_LOG", back_populates="subscriber_routing")

class SERVING_APN(Base):
    __tablename__ = 'serving_apn'
    serving_apn_id = Column(Integer, primary_key=True, doc='Unique ID of SERVING_APN')
    subscriber_id = Column(Integer, ForeignKey('subscriber.subscriber_id', ondelete='CASCADE'), doc='subscriber_id of the served subscriber')
    apn = Column(Integer, ForeignKey('apn.apn_id', ondelete='CASCADE'), doc='apn_id of the APN served')
    pcrf_session_id = Column(String(100), doc='Session ID from the PCRF')
    subscriber_routing = Column(String(100), doc='IP Address allocated to the UE')
    ip_version = Column(Integer, default=0, doc=APN.ip_version.doc)
    serving_pgw = Column(String(512), doc='PGW serving this subscriber')
    serving_pgw_timestamp = Column(DateTime, doc='Timestamp of attach to PGW')
    serving_pgw_realm = Column(String(512), doc='Realm of serving PGW')
    serving_pgw_peer = Column(String(512), doc='Diameter peer used to reach PGW')
    af_subscriptions = Column(String(1024), doc='Information about AF subscriptions for this session')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("SERVING_APN_OPERATION_LOG", back_populates="serving_apn")

# Legacy support for sh_profile. sh_profile is deprecated as of v1.0.1.
class IMS_SUBSCRIBER(Base):
    __tablename__ = 'ims_subscriber'
    ims_subscriber_id = Column(Integer, primary_key = True, doc='Unique ID of IMS_Subscriber entry')
    msisdn = Column(String(18), unique=True, doc=SUBSCRIBER.msisdn.doc)
    msisdn_list = Column(String(1200), doc='Comma Separated list of additional MSISDNs for Subscriber')
    imsi = Column(String(18), unique=False, index=True, doc=SUBSCRIBER.imsi.doc)
    ifc_path = Column(String(512), doc='Path to template file for the Initial Filter Criteria (deprecated, use ifc_template_id)')
    ifc_template_id = Column(Integer, ForeignKey('ifc_template.ifc_template_id'), doc='Reference to IFC Template in database')
    pcscf = Column(String(512), doc='Proxy-CSCF serving this subscriber')
    pcscf_realm = Column(String(512), doc='Realm of PCSCF')
    pcscf_active_session = Column(String(512), index=True, doc='Session Id for the PCSCF when in a call')
    pcscf_timestamp = Column(DateTime, doc='Timestamp of last ue attach to PCSCF')
    pcscf_peer = Column(String(512), doc='Diameter peer used to reach PCSCF')
    # Conditional column definition based on the database type
    if 'mysql' in str(config['database']['db_type']).lower():
        xcap_profile = Column(Text(12000), doc='XCAP Subscriber Profile')
        sh_profile = Column(Text(12000), doc='Deprecated - XCAP Subscriber Profile')
    else:
        xcap_profile = Column(Text, doc='XCAP Subscriber Profile')
        sh_profile = Column(Text, doc='Deprecated - XCAP Subscriber Profile')
    scscf = Column(String(512), doc='Serving-CSCF serving this subscriber')
    scscf_timestamp = Column(DateTime, doc='Timestamp of last ue attach to SCSCF')
    scscf_realm = Column(String(512), doc='Realm of SCSCF')
    scscf_peer = Column(String(512), doc='Diameter peer used to reach SCSCF')
    scscf_state = Column(SmallInteger, doc='Cx registration state (TS 29.228): 0=Not Registered, 1=Registered, 2=Unregistered (S-CSCF assigned for unregistered services). NULL with scscf set means Registered', nullable=True)
    scscf_restoration_info = Column(Text, doc='S-CSCF Restoration Information (TS 23.380, TS 29.228 7.21): payload of the SCSCF-Restoration-Info AVP the S-CSCF stored, hex encoded. Only kept while Registered', nullable=True)
    sh_template_path = Column(String(512), doc='Path to template file for the Sh Profile')
    stn_sr = Column(String(64), doc='Session Transfer Number for SRVCC (TS 23.003)', nullable=True)
    ue_srvcc_capability = Column(Integer, doc='UE SRVCC Capability (TS 29.328 7.6.17): 0=not-supported, 1=supported', nullable=True)
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("IMS_SUBSCRIBER_OPERATION_LOG", back_populates="ims_subscriber")

# Cx registration states of an IMS subscriber (TS 29.228 section 6.1.2).
IMS_NOT_REGISTERED = 0
IMS_REGISTERED = 1
IMS_UNREGISTERED = 2

# Update_Serving_CSCF(): leave the stored S-CSCF restoration information as it is.
RESTORATION_INFO_KEEP = object()

def ims_registration_state(ims_subscriber) -> int:
    """Cx registration state of an IMS subscriber row (dict).

    The S-CSCF name decides between "Not Registered" and the two states that
    have one; scscf_state only tells those two apart. A row written before the
    column existed, or by a node that does not know it, has no state: with an
    S-CSCF it is Registered, which is what such a node means by storing one."""
    if not ims_subscriber.get('scscf'):
        return IMS_NOT_REGISTERED
    if ims_subscriber.get('scscf_state') == IMS_UNREGISTERED:
        return IMS_UNREGISTERED
    return IMS_REGISTERED

class ROAMING_NETWORK(Base):
    __tablename__ = 'roaming_network'
    roaming_network_id = Column(Integer, primary_key = True, doc='Unique ID of ROAMING_NETWORK entry')
    name = Column(String(512), doc='Name of the roaming network')
    preference = Column(Integer, default=1, doc='Preference of the network. Lower numbers are chosen first.')
    mcc = Column(String(100), doc='MCC to apply the roaming rule for')
    mnc = Column(String(100), doc='3 digit MNC to apply the roaming rule for')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("ROAMING_NETWORK_OPERATION_LOG", back_populates="roaming_network")

class EMERGENCY_SUBSCRIBER(Base):
    __tablename__ = 'emergency_subscriber'
    emergency_subscriber_id = Column(Integer, primary_key = True, doc='Unique ID of EMERGENCY_SUBSCRIBER entry')
    imsi = Column(String(18), doc='International Mobile Subscriber Identity')
    serving_pgw = Column(String(512), doc='PGW serving this subscriber')
    serving_pgw_timestamp = Column(String(512), doc='Timestamp of Gx CCR')
    serving_pcscf = Column(String(512), doc='PCSCF serving this subscriber')
    serving_pcscf_timestamp = Column(String(512), doc='Timestamp of Rx Media AAR')
    gx_origin_realm = Column(String(512), doc='Origin Realm of the Gx CCR')
    gx_origin_host = Column(String(512), doc='Origin host of the Gx CCR')
    rat_type = Column(String(512), doc='Radio access technology type that the emergency subscriber has used')
    ip = Column(String(512), doc='IP of the emergency subscriber')
    access_network_gateway_address = Column(String(512), doc='ANGW emergency that the subscriber has used')
    access_network_charging_address = Column(String(512), doc='AN Charging Address that the emergency subscriber has used')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("EMERGENCY_SUBSCRIBER_OPERATION_LOG", back_populates="emergency_subscriber")

class ROAMING_RULE(Base):
    __tablename__ = 'roaming_rule'
    roaming_rule_id = Column(Integer, primary_key = True, doc='Unique ID of ROAMING_RULE entry')
    roaming_network_id = Column(Integer, ForeignKey('roaming_network.roaming_network_id', ondelete='CASCADE'), doc='ID of the roaming network to apply the rule for')
    allow = Column(Boolean, default=1, doc='Whether to allow outbound roaming on the network')
    enabled = Column(Boolean, default=1, doc='Whether the rule is enabled')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("ROAMING_RULE_OPERATION_LOG", back_populates="roaming_rule")

class CHARGING_RULE(Base):
    __tablename__ = 'charging_rule'
    charging_rule_id = Column(Integer, primary_key = True, doc='Unique ID of CHARGING_RULE entry')
    rule_name = Column(String(20), doc='Name of rule pushed to PGW (Short, no special chars)')
    
    qci = Column(Integer, default=9, doc=APN.qci.doc)
    arp_priority = Column(Integer, default=4, doc=APN.arp_priority.doc)
    arp_preemption_capability = Column(Boolean, default=False, doc=APN.arp_preemption_capability.doc)
    arp_preemption_vulnerability = Column(Boolean, default=True, doc=APN.arp_preemption_vulnerability.doc)    

    mbr_dl = Column(Integer, nullable=False, doc='Maximum Downlink Bitrate for traffic matching this rule')
    mbr_ul = Column(Integer, nullable=False, doc='Maximum Uplink Bitrate for traffic matching this rule')
    gbr_dl = Column(Integer, nullable=False, doc='Guaranteed Downlink Bitrate for traffic matching this rule')
    gbr_ul = Column(Integer, nullable=False, doc='Guaranteed Uplink Bitrate for traffic matching this rule')    
    tft_group_id = Column(Integer, doc='Will match any TFTs using this TFT Group to form the TFT list used in the Charging Rule')
    precedence = Column(Integer, doc='Precedence of this rule, allows rule to override or be overridden by a higher priority rule')
    rating_group = Column(Integer, doc='Rating Group in OCS / OFCS that traffic matching this rule will be charged under')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("CHARGING_RULE_OPERATION_LOG", back_populates="charging_rule")
    
class TFT(Base):
    __tablename__ = 'tft'
    tft_id = Column(Integer, primary_key = True, doc='Unique ID of CHARGING_RULE entry')
    tft_group_id = Column(Integer, nullable=False, doc=CHARGING_RULE.tft_group_id.doc)
    tft_string = Column(String(100), nullable=False, doc='IPFilterRules as defined in [RFC 6733] taking the format: action dir proto from src to dst')
    direction = Column(Integer, nullable=False, doc='Traffic Direction: 0- Unspecified, 1 - Downlink, 2 - Uplink, 3 - Bidirectional')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("TFT_OPERATION_LOG", back_populates="tft")

class EIR(Base):
    __tablename__ = 'eir'
    eir_id = Column(Integer, primary_key = True, doc='Unique ID of EIR entry')
    imei = Column(String(60), doc='Exact IMEI or Regex to match IMEI (Depending on regex_mode value)')
    imsi = Column(String(60), doc='Exact IMSI or Regex to match IMSI (Depending on regex_mode value)')
    regex_mode = Column(Integer, default=1, doc='0 - Exact Match mode, 1 - Regex Mode')
    match_response_code = Column(Integer, doc='0 - Whitelist, 1 - Blacklist, 2 - Greylist')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("EIR_OPERATION_LOG", back_populates="eir")

class IMSI_IMEI_HISTORY(Base):
    __tablename__ = 'eir_history'
    imsi_imei_history_id = Column(Integer, primary_key = True, doc='Unique ID of IMSI_IMEI_HISTORY entry')
    imsi_imei = Column(String(60), unique=True, doc='Combined IMSI + IMEI value')
    match_response_code = Column(Integer, doc='Response code that was returned')
    imsi_imei_timestamp = Column(DateTime, doc='Timestamp of last match')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("IMSI_IMEI_HISTORY_OPERATION_LOG", back_populates="eir_history")

class EIR_TAC(Base):
    # Learned TAC database (volte.io ADR-0074): what the platform's own devices
    # said about themselves. No IMEI serial number and no subscriber identity.
    __tablename__ = 'eir_tac'
    eir_tac_id = Column(Integer, primary_key = True, doc='Unique ID of EIR_TAC entry')
    tac = Column(String(8), unique=True, nullable=False, doc='Type Allocation Code, the first 8 digits of the IMEI')
    vendor = Column(String(100), doc='Vendor of the device')
    model = Column(String(100), doc='Model of the device')
    source = Column(String(16), doc='Where vendor and model come from: entitlement (named by the device) or user-agent (derived)')
    user_agent = Column(String(255), doc='Last SIP User-Agent seen with this TAC')
    first_seen_timestamp = Column(DateTime, doc='Timestamp of the first observation')
    last_seen_timestamp = Column(DateTime, doc='Timestamp of the last observation')
    observations = Column(Integer, default=0, doc='Number of observations')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')

class SUBSCRIBER_ATTRIBUTES(Base):
    __tablename__ = 'subscriber_attributes'
    subscriber_attributes_id = Column(Integer, primary_key = True, doc='Unique ID of Attribute')
    subscriber_id = Column(Integer, ForeignKey('subscriber.subscriber_id', ondelete='CASCADE'), doc='Reference to Subscriber ID defined within Subscriber Section', nullable=False)
    key = Column(String(60), doc='Arbitrary key')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    value = Column(String(12000), doc='Arbitrary value')
    operation_logs = relationship("SUBSCRIBER_ATTRIBUTES_OPERATION_LOG", back_populates="subscriber_attributes")

class IFC_TEMPLATE(Base):
    __tablename__ = 'ifc_template'
    ifc_template_id = Column(Integer, primary_key=True, doc='Unique ID of IFC Template')
    name = Column(String(256), unique=True, nullable=False, doc='Unique name for the template')
    description = Column(String(1024), doc='Optional description of the template')
    # Use Text for large template content - conditional based on database type
    if 'mysql' in str(config['database']['db_type']).lower():
        template_content = Column(Text(65535), nullable=False, doc='Jinja2 XML template content')
    else:
        template_content = Column(Text, nullable=False, doc='Jinja2 XML template content')
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc), doc='Timestamp of last modification')
    operation_logs = relationship("IFC_TEMPLATE_OPERATION_LOG", back_populates="ifc_template")

class OPERATION_LOG_BASE(Base):
    __tablename__ = 'operation_log'
    id = Column(Integer, primary_key=True)
    item_id = Column(Integer, nullable=False)
    operation_id = Column(String(36), nullable=False)
    operation = Column(String(10))
    changes = Column(Text)
    last_modified = Column(String(100), default=datetime.datetime.now(tz=timezone.utc))
    timestamp = Column(DateTime, default=func.now())
    table_name = Column('table_name', String(255))
    __mapper_args__ = {'polymorphic_on': table_name}

class APN_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'apn'}
    apn = relationship("APN", back_populates="operation_logs")
    apn_id = Column(Integer, ForeignKey('apn.apn_id'))

class SUBSCRIBER_ROUTING_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'subscriber_routing'}
    subscriber_routing = relationship("SUBSCRIBER_ROUTING", back_populates="operation_logs")
    subscriber_routing_id = Column(Integer, ForeignKey('subscriber_routing.subscriber_routing_id'))

class SERVING_APN_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'serving_apn'}
    serving_apn = relationship("SERVING_APN", back_populates="operation_logs")
    serving_apn_id = Column(Integer, ForeignKey('serving_apn.serving_apn_id'))

class AUC_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'auc'}
    auc = relationship("AUC", back_populates="operation_logs")
    auc_id = Column(Integer, ForeignKey('auc.auc_id'))

class SUBSCRIBER_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'subscriber'}
    subscriber = relationship("SUBSCRIBER", back_populates="operation_logs")
    subscriber_id = Column(Integer, ForeignKey('subscriber.subscriber_id'))

class IMS_SUBSCRIBER_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'ims_subscriber'}
    ims_subscriber = relationship("IMS_SUBSCRIBER", back_populates="operation_logs")
    ims_subscriber_id = Column(Integer, ForeignKey('ims_subscriber.ims_subscriber_id'))

class ROAMING_RULE_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'roaming_rule'}
    roaming_rule = relationship("ROAMING_RULE", back_populates="operation_logs")
    roaming_rule_id = Column(Integer, ForeignKey('roaming_rule.roaming_rule_id'))

class ROAMING_NETWORK_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'roaming_network'}
    roaming_network = relationship("ROAMING_NETWORK", back_populates="operation_logs")
    roaming_network_id = Column(Integer, ForeignKey('roaming_network.roaming_network_id'))

class EMERGENCY_SUBSCRIBER_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'emergency_subscriber'}
    emergency_subscriber = relationship("EMERGENCY_SUBSCRIBER", back_populates="operation_logs")
    emergency_subscriber_id = Column(Integer, ForeignKey('emergency_subscriber.emergency_subscriber_id'))

class CHARGING_RULE_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'charging_rule'}
    charging_rule = relationship("CHARGING_RULE", back_populates="operation_logs")
    charging_rule_id = Column(Integer, ForeignKey('charging_rule.charging_rule_id'))

class TFT_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'tft'}
    tft = relationship("TFT", back_populates="operation_logs")
    tft_id = Column(Integer, ForeignKey('tft.tft_id'))

class EIR_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'eir'}
    eir = relationship("EIR", back_populates="operation_logs")
    eir_id = Column(Integer, ForeignKey('eir.eir_id'))

class IMSI_IMEI_HISTORY_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'eir_history'}
    eir_history = relationship("IMSI_IMEI_HISTORY", back_populates="operation_logs")
    imsi_imei_history_id = Column(Integer, ForeignKey('eir_history.imsi_imei_history_id'))

class SUBSCRIBER_ATTRIBUTES_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'subscriber_attributes'}
    subscriber_attributes = relationship("SUBSCRIBER_ATTRIBUTES", back_populates="operation_logs")
    subscriber_attributes_id = Column(Integer, ForeignKey('subscriber_attributes.subscriber_attributes_id'))

class IFC_TEMPLATE_OPERATION_LOG(OPERATION_LOG_BASE):
    __mapper_args__ = {'polymorphic_identity': 'ifc_template'}
    ifc_template = relationship("IFC_TEMPLATE", back_populates="operation_logs")
    ifc_template_id = Column(Integer, ForeignKey('ifc_template.ifc_template_id'))


class Database:

    def __init__(self, logTool, redisMessaging=None, main_service: bool = False):

        self.redisUseUnixSocket = config.get('redis', {}).get('useUnixSocket', False)
        self.redisUnixSocketPath = config.get('redis', {}).get('unixSocketPath', '/var/run/redis/redis-server.sock')
        self.redisHost = config.get('redis', {}).get('host', 'localhost')
        self.redisPort = config.get('redis', {}).get('port', 6379)
        self.tacDatabasePath = config.get('eir', {}).get('tac_database_csv', None)
        self.imsiImeiLogging = config.get('eir', {}).get('imsi_imei_logging', True)
        self.simSwapNotificationEnabled = config.get('eir', {}).get('simSwapNotification', False)
        self.georedEnabled = config.get('geored', {}).get('enabled', True)
        self.eirNoMatchResponse = int(config.get('eir', {}).get('no_match_response', 2))
        self.eirStoreOffnetImsi = config.get('eir', {}).get('store_offnet_imsi', False)

        self.logTool = logTool
        if redisMessaging:
            self.redisMessaging = redisMessaging
        else:
            self.redisMessaging = RedisMessaging(host=self.redisHost, port=self.redisPort, useUnixSocket=self.redisUseUnixSocket, unixSocketPath=self.redisUnixSocketPath)

        db_type = str(config['database']['db_type'])

        if db_type == 'postgresql':
            db_string = 'postgresql+psycopg2://' + str(config['database']['username']) + ':' + str(config['database']['password']) + '@' + str(config['database']['server']) + '/' + str(config['database']['database'])
        elif db_type == 'mysql':
            db_string = 'mysql://' + str(config['database']['username']) + ':' + str(config['database']['password']) + '@' + str(config['database']['server']) + '/' + str(config['database']['database'] + "?autocommit=true")
        elif db_type == 'sqlite':
            db_string = "sqlite:///" + str(config['database']['database'])
        else:
            raise RuntimeError(f'Invalid database.db_type set "{db_type}"')

        self.hostname = socket.gethostname()        
        
        self.engine = create_engine(
            db_string, 
            echo = config['logging'].get('sqlalchemy_sql_echo', False), 
            pool_recycle=config['logging'].get('sqlalchemy_pool_recycle', 5),
            pool_size=config['logging'].get('sqlalchemy_pool_size', 30),
            max_overflow=config['logging'].get('sqlalchemy_max_overflow', 0))

        DatabaseSchema(self.logTool, Base, self.engine, main_service)

        #Load IMEI TAC database into Redis if enabled
        if self.tacDatabasePath:
            self.load_IMEI_database_into_Redis()
            self.tacData = json.loads(self.redisMessaging.getValue(key="tacDatabase", usePrefix=True, prefixHostname=self.hostname, prefixServiceName='database'))
        else:
            self.logTool.log(service='Database', level='info', message="Not loading EIR IMEI TAC Database as Redis not enabled or TAC CSV Database not set in config", redisClient=self.redisMessaging)
            self.tacData = {}

    def load_IMEI_database_into_Redis(self):
        try:
            self.logTool.log(service='Database', level='info', message=f"Reading IMEI TAC database CSV from: {self.tacDatabasePath}", redisClient=self.redisMessaging)
            csvfile = open(self.tacDatabasePath)
            self.logTool.log(service='Database', level='info', message="This may take a few seconds to buffer into Redis.", redisClient=self.redisMessaging)
        except:
            self.logTool.log(service='Database', level='error', message="Failed to read CSV file of IMEI TAC database.", redisClient=self.redisMessaging)
            return
        try:
            self.logTool.log(service='Database', level='info', message="Checking to see if entries are already present.", redisClient=self.redisMessaging)
            redisTacDatabase = self.redisMessaging.getValue(key="tacDatabase", usePrefix=True, prefixHostname=self.hostname, prefixServiceName='database')
            if redisTacDatabase is not None:
                if len(redisTacDatabase) > 0:
                    self.logTool.log(service='Database', level='info', message="IMEI TAC Database already loaded into Redis - Skipping reading from file.", redisClient=self.redisMessaging)
                    return

            self.logTool.log(service='Database', level='info', message="TAC Database not present in Redis, proceeding to load.", redisClient=self.redisMessaging)
            count = 0
            tacList = {"tacList": []}
            for line in csvfile:
                # Remove unsafe characters from the CSV file
                line = line.replace('"', '')
                line = line.replace("'", '')
                line = line.replace("\\", '')
                line = line.rstrip()
                result = line.split(',')
                tacPrefix = result[0]
                name = result[1].lstrip()
                model = result[2].lstrip()
                count += 1
                tacList['tacList'].append({str(tacPrefix): {'name': name, 'model': model}})

            self.redisMessaging.setValue(key="tacDatabase", value=json.dumps(tacList), usePrefix=True, prefixHostname=self.hostname, prefixServiceName='database')
            self.tacData = tacList
            self.logTool.log(service='Database', level='info', message=f"Loaded {count} IMEI TAC entries into Redis", redisClient=self.redisMessaging)
        except Exception as E:
            self.logTool.log(service='Database', level='error', message=f"Failed to load IMEI Database into Redis due to error: {traceback.format_exc()}", redisClient=self.redisMessaging)
            return

    def safe_rollback(self, session):
        try:
            if session.is_active:
                session.rollback()
        except Exception as E:
            self.logTool.log(service='Database', level='error', message=f"Failed to rollback session, error: {E}", redisClient=self.redisMessaging)

    def safe_close(self, session):
        try:
            if session.is_active:
                session.close()
        except Exception as E:
            self.logTool.log(service='Database', level='error', message=f"Failed to run safe_close on session, error: {E}", redisClient=self.redisMessaging)

    def sqlalchemy_type_to_json_schema_type(self, sqlalchemy_type):
        """
        Map SQLAlchemy types to JSON Schema types.
        """
        if isinstance(sqlalchemy_type, Integer):
            return "integer"
        elif isinstance(sqlalchemy_type, String):
            return "string"
        elif isinstance(sqlalchemy_type, Boolean):
            return "boolean"
        elif isinstance(sqlalchemy_type, DateTime):
            return "string"
        elif isinstance(sqlalchemy_type, Float):
            return "number"
        else:
            return "string"  # Default to string for unsupported types.

    def generate_json_schema(self, model_class, required=None):
        properties = {}
        required = required or []

        for column in model_class.__table__.columns:
            prop_type = self.sqlalchemy_type_to_json_schema_type(column.type)
            prop_dict = {
                "type": prop_type,
                "description": column.doc
            }
            if prop_type == "string":
                if hasattr(column.type, 'length'):
                    prop_dict["maxLength"] = column.type.length
            if isinstance(column.type, DateTime):
                prop_dict["format"] = "date-time"
            if not column.nullable:
                required.append(column.name)
            properties[column.name] = prop_dict

        return {"type": "object", "title" : str(model_class.__name__), "properties": properties, "required": required}

    def update_old_record(self, session, operation_log):
        oldest_log = session.query(OPERATION_LOG_BASE).order_by(OPERATION_LOG_BASE.timestamp.asc()).first()
        if oldest_log is not None:
            for attr in class_mapper(oldest_log.__class__).column_attrs:
                if attr.key != 'id' and hasattr(operation_log, attr.key):
                    setattr(oldest_log, attr.key, getattr(operation_log, attr.key))
            oldest_log.timestamp = datetime.datetime.now(tz=timezone.utc)
            session.flush()
        else:
            raise ValueError("Unable to find record to update")

    def log_change(self, session, item_id, operation, changes, table_name, operation_id, generated_id=None):
        # We don't want to log rollback operations
        if session.info.get("operation") == 'ROLLBACK':
            return
        max_records = 1000
        count = session.query(OPERATION_LOG_BASE).count()

        # Combine all changes into a single string with their types
        # Keys of the auc table are not written to the log; a rollback cannot restore them.
        changes_string = '\r\n\r\n'.join(
            f"{column_name}: [{REDACTED}] *** ----> [{REDACTED}] ***" if table_name == 'auc' and column_name in AUC_SECRET_COLUMNS
            else f"{column_name}: [{type(old_value).__name__}] {old_value} ----> [{type(new_value).__name__}] {new_value}"
            for column_name, old_value, new_value in changes)

        # Do not use the nasty "or" expression, item_id may be 0
        if item_id is None:
            item_id = generated_id
        
        change = OPERATION_LOG_BASE(
            item_id=item_id,
            operation_id=operation_id,
            operation=operation,
            last_modified=datetime.datetime.now(tz=timezone.utc),
            changes=changes_string,
            table_name=table_name
        )

        if count >= max_records:
            self.update_old_record(session, change)
        else:
            try:
                session.add(change)
                session.flush()
            except Exception as E:
                self.logTool.log(service='Database', level='error', message="Failed to commit changelog, error: " + str(E), redisClient=self.redisMessaging)
                self.safe_rollback(session)
                self.safe_close(session)
                raise ValueError(E)
        return operation_id


    def log_changes_before_commit(self, session):

        operation_id = session.info.get("operation_id", None) or str(uuid.uuid4())
        if session.info.get("operation") == 'ROLLBACK':
            return

        changelog_pending = any(isinstance(obj, OPERATION_LOG_BASE) for obj in session.new)
        if changelog_pending:
            return  # Skip if there are pending OPERATION_LOG_BASE objects

        for state, operation in [
            (session.new, 'INSERT'),
            (session.dirty, 'UPDATE'),
            (session.deleted, 'DELETE')
        ]:
            for obj in state:
                if isinstance(obj, OPERATION_LOG_BASE):
                    continue  # Skip change log entries

                #Avoid logging rollback operations
                if operation == 'ROLLBACK':
                    return

                # Flush the session to generate primary key for new objects
                if operation == 'INSERT':
                    session.flush()

                # Retrieve the attribute after session flush
                item_id = getattr(obj, list(obj.__table__.primary_key.columns.keys())[0])
                generated_id = None
                
                if operation == 'UPDATE':
                    changes = []
                    for attr in class_mapper(obj.__class__).column_attrs:
                        hist = get_history(obj, attr.key)
                        secret = obj.__table__.name == 'auc' and attr.key in AUC_SECRET_COLUMNS
                        if not secret:
                            self.logTool.log(service='Database', level='debug', message=f"History {hist}", redisClient=self.redisMessaging)
                        if hist.has_changes() and hist.added and hist.deleted:
                            old_value, new_value = hist.deleted[0], hist.added[0]
                            if not secret:
                                self.logTool.log(service='Database', level='debug', message=f"Old Value {old_value}", redisClient=self.redisMessaging)
                                self.logTool.log(service='Database', level='debug', message=f"New Value {new_value}", redisClient=self.redisMessaging)
                            changes.append((attr.key, old_value, new_value))
                            continue

                    if not changes:
                        continue

                    operation_id = self.log_change(session, item_id, operation, changes, obj.__table__.name, operation_id)

                elif operation in ['INSERT', 'DELETE']:
                    changes = []
                    for column in obj.__table__.columns:
                        column_name = column.name
                        value = getattr(obj, column_name)
                        if operation == 'INSERT':
                            old_value, new_value = None, value
                            if item_id is None:
                                generated_id = getattr(obj, list(obj.__table__.primary_key.columns.keys())[0])
                        elif operation == 'DELETE':
                            old_value, new_value = value, None
                        changes.append((column_name, old_value, new_value))
                    operation_id = self.log_change(session, item_id, operation, changes, obj.__table__.name, operation_id, generated_id)

    def get_class_by_tablename(self, base, tablename):
        """
        Returns a class object based on the given tablename.

        :param base: Base class of SQLAlchemy models
        :param tablename: Name of the table to retrieve the class for
        :return: Class object or None if not found
        """
        for mapper in base.registry.mappers:
            cls = mapper.class_
            if hasattr(cls, '__tablename__') and cls.__tablename__ == tablename:
                return cls
        return None

    def str_to_type(self, type_str, value_str):
        if type_str == 'int':
            return int(value_str)
        elif type_str == 'float':
            return float(value_str)
        elif type_str == 'str':
            return value_str
        elif type_str == 'bool':
            return value_str == 'True'
        elif type_str == 'NoneType':
            return None
        else:
            raise ValueError(f'Cannot convert to type: {type_str}')


    def rollback_last_change(self, existingSession=None):
        if not existingSession:
            Session = sessionmaker(bind=self.engine)
            session = Session()
        else:
            session = existingSession

        try:
            # Get the most recent operation
            last_operation = session.query(OPERATION_LOG_BASE).order_by(desc(OPERATION_LOG_BASE.timestamp)).first()

            if last_operation is None:
                return "No operations to roll back."

            rollback_messages = []
            operation_id = str(uuid.uuid4())

            target_class = self.get_class_by_tablename(Base, last_operation.table_name)
            if not target_class:
                return f"Error: Could not find table {last_operation.table_name}"

            primary_key_col = target_class.__mapper__.primary_key[0].key
            filter_by_kwargs = {primary_key_col: last_operation.item_id}
            target_item = session.query(target_class).filter_by(**filter_by_kwargs).one_or_none()

            if last_operation.operation == 'UPDATE':
                if not target_item:
                    return f"Error: Could not find item with ID {last_operation.item_id} in {last_operation.table_name.upper()} table"

                # Split the changes string into separate changes
                changes = last_operation.changes.split('\r\n\r\n')
                for change in changes:
                    column_name, old_new_values = change.split(": ", 1)
                    old_value_str, new_value_str = old_new_values.split(" ----> ", 1)

                    # Extract type and value
                    old_type_str, old_value_repr = old_value_str[1:-1].split("] ", 1)
                    if old_type_str == REDACTED:
                        # Keys are not in the log: the current value stays.
                        continue
                    old_value = self.str_to_type(old_type_str, old_value_repr)

                    # Revert the change
                    setattr(target_item, column_name, old_value)

                rollback_message = (
                    f"Rolled back '{last_operation.operation}' operation on {last_operation.table_name.upper()} table (ID: {last_operation.item_id}): Reverted changes"
                )

            elif last_operation.operation == 'INSERT':
                if target_item:
                    session.delete(target_item)

                rollback_message = (
                    f"Rolled back '{last_operation.operation}' operation on {last_operation.table_name.upper()} table (ID: {last_operation.item_id}): Deleted item"
                )

            elif last_operation.operation == 'DELETE':
                # Aggregate old values of all columns into a single dictionary
                old_values_dict = {}
                # Split the changes string into separate changes
                changes = last_operation.changes.split('\r\n\r\n')
                for change in changes:
                    column_name, old_new_values = change.split(": ", 1)
                    old_value_str, new_value_str = old_new_values.split(" ----> ", 1)

                    # Extract type and value
                    old_type_str, old_value_repr = old_value_str[1:].split("] ", 1)
                    if old_type_str == REDACTED:
                        return (f"Error: Cannot roll back the deletion of item {last_operation.item_id} in "
                                f"{last_operation.table_name.upper()} table: its keys are not kept in the operation log. Create it again.")
                    old_value = self.str_to_type(old_type_str, old_value_repr)

                    old_values_dict[column_name] = old_value

                if not target_item:
                    try:
                        # Create the target item using the aggregated old values
                        target_item = target_class(**old_values_dict)
                        session.add(target_item)
                    except Exception as e:
                        return f"Error: Failed to recreate item with ID {last_operation.item_id} in {last_operation.table_name.upper()} table - {str(e)}"

                rollback_message = (
                    f"Rolled back '{last_operation.operation}' operation on {last_operation.table_name.upper()} table (ID: {last_operation.item_id}): Re-inserted item"
                )

            else:
                return f"Error: Unknown operation {last_operation.operation}"

            try:
                session.commit()
                self.safe_close(session)
            except Exception as E:
                self.logTool.log(service='Database', level='error', message="rollback_last_change error: " + str(E), redisClient=self.redisMessaging)
                self.safe_rollback(session)
                self.safe_close(session)
                raise ValueError(E)

            return f"Rolled back operation with operation_id: {operation_id}\n" + "\n".join(rollback_messages)

        except Exception as E:
            self.logTool.log(service='Database', level='error', message="rollback_last_change error: " + str(E), redisClient=self.redisMessaging)
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)

    def rollback_change_by_operation_id(self, operation_id, existingSession=None):
        if not existingSession:
            Session = sessionmaker(bind=self.engine)
            session = Session()
        else:
            session = existingSession

        try:
            # Get the most recent operation
            last_operation = session.query(OPERATION_LOG_BASE).filter(OPERATION_LOG_BASE.operation_id == operation_id).order_by(desc(OPERATION_LOG_BASE.timestamp)).first()

            if last_operation is None:
                return "No operation to roll back."

            rollback_messages = []
            operation_id = str(uuid.uuid4())

            target_class = self.get_class_by_tablename(Base, last_operation.table_name)
            if not target_class:
                return f"Error: Could not find table {last_operation.table_name}"

            primary_key_col = target_class.__mapper__.primary_key[0].key
            filter_by_kwargs = {primary_key_col: last_operation.item_id}
            target_item = session.query(target_class).filter_by(**filter_by_kwargs).one_or_none()

            if last_operation.operation == 'UPDATE':
                if not target_item:
                    return f"Error: Could not find item with ID {last_operation.item_id} in {last_operation.table_name.upper()} table"

                # Split the changes string into separate changes
                changes = last_operation.changes.split('\r\n\r\n')
                for change in changes:
                    column_name, old_new_values = change.split(": ", 1)
                    old_value_str, new_value_str = old_new_values.split(" ----> ", 1)

                    # Extract type and value
                    old_type_str, old_value_repr = old_value_str[1:-1].split("] ", 1)
                    if old_type_str == REDACTED:
                        # Keys are not in the log: the current value stays.
                        continue
                    old_value = self.str_to_type(old_type_str, old_value_repr)

                    # Revert the change
                    setattr(target_item, column_name, old_value)

                rollback_message = (
                    f"Rolled back '{last_operation.operation}' operation on {last_operation.table_name.upper()} table (ID: {last_operation.item_id}): Reverted changes"
                )

            elif last_operation.operation == 'INSERT':
                if target_item:
                    session.delete(target_item)

                rollback_message = (
                    f"Rolled back '{last_operation.operation}' operation on {last_operation.table_name.upper()} table (ID: {last_operation.item_id}): Deleted item"
                )

            elif last_operation.operation == 'DELETE':
                # Aggregate old values of all columns into a single dictionary
                old_values_dict = {}
                # Split the changes string into separate changes
                changes = last_operation.changes.split('\r\n\r\n')
                for change in changes:
                    column_name, old_new_values = change.split(": ", 1)
                    old_value_str, new_value_str = old_new_values.split(" ----> ", 1)

                    # Extract type and value
                    old_type_str, old_value_repr = old_value_str[1:].split("] ", 1)
                    if old_type_str == REDACTED:
                        return (f"Error: Cannot roll back the deletion of item {last_operation.item_id} in "
                                f"{last_operation.table_name.upper()} table: its keys are not kept in the operation log. Create it again.")
                    old_value = self.str_to_type(old_type_str, old_value_repr)

                    old_values_dict[column_name] = old_value

                if not target_item:
                    try:
                        # Create the target item using the aggregated old values
                        target_item = target_class(**old_values_dict)
                        session.add(target_item)
                    except Exception as e:
                        return f"Error: Failed to recreate item with ID {last_operation.item_id} in {last_operation.table_name.upper()} table - {str(e)}"

                rollback_message = (
                    f"Rolled back '{last_operation.operation}' operation on {last_operation.table_name.upper()} table (ID: {last_operation.item_id}): Re-inserted item"
                )

            else:
                return f"Error: Unknown operation {last_operation.operation}"

            try:
                session.commit()
                self.safe_close(session)
            except Exception as E:
                self.logTool.log(service='Database', level='error', message="rollback_last_change error: " + str(E), redisClient=self.redisMessaging)
                self.safe_rollback(session)
                self.safe_close(session)
                raise ValueError(E)

            return f"Rolled back operation with operation_id: {operation_id}\n" + "\n".join(rollback_messages)

        except Exception as E:
            self.logTool.log(service='Database', level='error', message="rollback_last_change error: " + str(E), redisClient=self.redisMessaging)
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)

    def get_all_operation_logs(self, page=0, page_size=100, existingSession=None):
        if not existingSession:
            Session = sessionmaker(bind=self.engine)
            session = Session()
        else:
            session = existingSession

        try:
            # Get all distinct operation_ids ordered by max timestamp (descending order)
            operation_ids = session.query(OPERATION_LOG_BASE.operation_id).group_by(OPERATION_LOG_BASE.operation_id).order_by(desc(func.max(OPERATION_LOG_BASE.timestamp)))

            operation_ids = operation_ids.limit(page_size).offset(page * page_size)

            operation_ids = operation_ids.all()

            all_operations = []

            for operation_id in operation_ids:
                operation_log = session.query(OPERATION_LOG_BASE).filter(OPERATION_LOG_BASE.operation_id == operation_id[0]).order_by(OPERATION_LOG_BASE.id.asc()).first()

                if operation_log is not None:
                    # Convert the object to dictionary
                    obj_dict = operation_log.__dict__
                    obj_dict.pop('_sa_instance_state')
                    sanitized_obj_dict = self.Sanitize_Datetime(obj_dict)
                    all_operations.append(sanitized_obj_dict)

            self.safe_close(session)
            return all_operations
        except Exception as E:
            self.logTool.log(service='Database', level='error', message=f"get_all_operation_logs error: {E}", redisClient=self.redisMessaging)
            self.logTool.log(service='Database', level='error', message=E, redisClient=self.redisMessaging)
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)

    def get_all_operation_logs_by_table(self, table_name, page=0, page_size=100, existingSession=None):
        if not existingSession:
            Session = sessionmaker(bind=self.engine)
            session = Session()
        else:
            session = existingSession

        try:
            # Get all distinct operation_ids ordered by max timestamp (descending order)
            operation_ids = session.query(OPERATION_LOG_BASE.operation_id).filter(OPERATION_LOG_BASE.table_name == table_name).group_by(OPERATION_LOG_BASE.operation_id).order_by(desc(func.max(OPERATION_LOG_BASE.timestamp)))

            operation_ids = operation_ids.limit(page_size).offset(page * page_size)

            operation_ids = operation_ids.all()

            all_operations = []

            for operation_id in operation_ids:
                operation_log = session.query(OPERATION_LOG_BASE).filter(OPERATION_LOG_BASE.operation_id == operation_id[0]).order_by(OPERATION_LOG_BASE.id.asc()).first()

                if operation_log is not None:
                    # Convert the object to dictionary
                    obj_dict = operation_log.__dict__
                    obj_dict.pop('_sa_instance_state')
                    sanitized_obj_dict = self.Sanitize_Datetime(obj_dict)
                    all_operations.append(sanitized_obj_dict)

            self.safe_close(session)
            return all_operations
        except Exception as E:
            self.logTool.log(service='Database', level='error', message=f"get_all_operation_logs_by_table error: {E}", redisClient=self.redisMessaging)
            self.logTool.log(service='Database', level='error', message=E, redisClient=self.redisMessaging)
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)

    def get_last_operation_log(self, existingSession=None):
        if not existingSession:
            Session = sessionmaker(bind=self.engine)
            session = Session()
        else:
            session = existingSession

        try:
            # Get the top 100 records ordered by timestamp (descending order)
            top_100_records = session.query(OPERATION_LOG_BASE).order_by(desc(OPERATION_LOG_BASE.timestamp)).limit(100)

            # Get the most recent operation_id
            most_recent_operation_log = top_100_records.first()

            # Convert the object to dictionary
            if most_recent_operation_log is not None:
                obj_dict = most_recent_operation_log.__dict__
                obj_dict.pop('_sa_instance_state')
                sanitized_obj_dict = self.Sanitize_Datetime(obj_dict)
                return sanitized_obj_dict

            self.safe_close(session)
            return None
        except Exception as E:
            self.logTool.log(service='Database', level='error', message=f"get_last_operation_log error: {E}", redisClient=self.redisMessaging)
            self.logTool.log(service='Database', level='error', message=E, redisClient=self.redisMessaging)
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)

    def handleGeored(self, jsonData, operation: str="PATCH", asymmetric: bool=False, asymmetricUrls: list=[]) -> bool:
        """
        Validate the request, check configuration and queue the geored message.
        Asymmetric geored is supported (where one or more specific or foreign geored endpoints are specified).
        """
        try:
            operation = operation.upper()
            if operation not in ['PUT', 'PATCH', 'DELETE']:
                self.logTool.log(service='Database', level='warning', message="Failed to send Geored message invalid operation type, received: " + str(operation), redisClient=self.redisMessaging)
                return
            georedDict = {}
            if config.get('geored', {}).get('enabled', False):
                geored_endpoints = geored_check_updated_endpoints(config)
                if geored_endpoints is not None:
                    if len(geored_endpoints) > 0:
                        georedDict['body'] = jsonData
                        georedDict['operation'] = operation
                        georedDict['timestamp'] = time.time_ns()
                        self.redisMessaging.sendMessage(queue=f'geored', message=json.dumps(georedDict), queueExpiry=120, usePrefix=True, prefixHostname=self.hostname, prefixServiceName='geored')
                if asymmetric:
                    if len(asymmetricUrls) > 0:
                        georedDict['body'] = jsonData
                        georedDict['operation'] = operation
                        georedDict['timestamp'] = time.time_ns()
                        georedDict['urls'] = asymmetricUrls
                        self.redisMessaging.sendMessage(queue=f'asymmetric-geored', message=json.dumps(georedDict), queueExpiry=120, usePrefix=True, prefixHostname=self.hostname, prefixServiceName='geored')
            return True

        except Exception as E:
            self.logTool.log(service='Database', level='warning', message="Failed to send Geored message due to error: " + str(E), redisClient=self.redisMessaging)
            return False

    def handleWebhook(self, objectData, operation: str="PATCH"):
        webhooksEnabled = config.get('webhooks', {}).get('enabled', False)
        endpointList = config.get('webhooks', {}).get('endpoints', [])
        webhook = {}

        if not webhooksEnabled:
            return False
        
        if endpointList is None:
            return False
        
        if not len (endpointList) > 0:
            self.logTool.log(service='Database', level='error', message="Webhooks enabled, but endpoints are missing.", redisClient=self.redisMessaging)
            return False

        webhookHeaders = {'Content-Type': 'application/json', 'Referer': socket.gethostname()}

        if any(name in objectData for name in AUC_SECRET_COLUMNS):
            objectData = self.Sanitize_Keys(dict(objectData))
        webhook['body'] = self.Sanitize_Datetime(objectData)
        webhook['headers'] = webhookHeaders
        webhook['operation'] = operation
        webhook['timestamp'] = time.time_ns()
        self.redisMessaging.sendMessage(queue=f'webhook', message=json.dumps(webhook), queueExpiry=120, usePrefix=True, prefixHostname=self.hostname, prefixServiceName='webhook')
        return True

    def Sanitize_Datetime(self, result):
        for keys in result:
            if "timestamp" in keys:
                if result[keys] == None:
                    continue
                else:
                    self.logTool.log(service='Database', level='debug', message="Key " + str(keys) + " is type DateTime with value: " + str(result[keys]) + " - Formatting to String", redisClient=self.redisMessaging)
                    try:
                        result[keys] = result[keys].strftime('%Y-%m-%dT%H:%M:%SZ')
                    except Exception as e:
                        result[keys] = str(result[keys])
        return result

    def Sanitize_Keys(self, result):
        names_to_strip = AUC_SECRET_COLUMNS
        for name_to_strip in names_to_strip:
            try:
                result.pop(name_to_strip)
            except:
                pass
        return result 

    def GetObj(self, obj_type, obj_id=None, page=None, page_size=None):
        self.logTool.log(service='Database', level='debug', message="Called GetObj for type " + str(obj_type), redisClient=self.redisMessaging)

        Session = sessionmaker(bind=self.engine)
        session = Session()

        try:
            if obj_id is not None:
                result = session.get(obj_type, obj_id)
                if result is None:
                    raise ValueError(f"No {obj_type} found with id {obj_id}")

                result = result.__dict__
                result.pop('_sa_instance_state')
                result = self.Sanitize_Datetime(result)
            elif page is not None and page_size is not None:
                if page < 1 or page_size < 1:
                    raise ValueError("page and page_size should be positive integers")

                offset = (page - 1) * page_size
                results = (
                    session.query(obj_type)
                    .order_by(obj_type.id)  # Assuming obj_type has an attribute 'id'
                    .offset(offset)
                    .limit(page_size)
                    .all()
                )

                result = []
                for item in results:
                    item_dict = item.__dict__
                    item_dict.pop('_sa_instance_state')
                    result.append(self.Sanitize_Datetime(item_dict))
            else:
                raise ValueError("Provide either obj_id or both page and page_size")

        except Exception as E:
            self.logTool.log(service='Database', level='error', message="Failed to query, error: " + str(E), redisClient=self.redisMessaging)
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)

        self.safe_close(session)
        return result

    def GetAll(self, obj_type):
        self.logTool.log(service='Database', level='debug', message="Called GetAll for type " + str(obj_type), redisClient=self.redisMessaging)

        Session = sessionmaker(bind = self.engine)
        session = Session()
        final_result_list = []

        try:
            result = session.query(obj_type)
        except Exception as E:
            self.logTool.log(service='Database', level='error', message="Failed to query, error: " + str(E), redisClient=self.redisMessaging)
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)    
        
        for record in result:
            record = record.__dict__
            record.pop('_sa_instance_state')
            record = self.Sanitize_Datetime(record)
            final_result_list.append(record)

        self.safe_close(session)
        return final_result_list

    def getAllPaginated(self, obj_type, page=0, page_size=0, existingSession=None):
        self.logTool.log(service='Database', level='debug', message="Called getAllPaginated for type " + str(obj_type), redisClient=self.redisMessaging)

        if not existingSession:
            Session = sessionmaker(bind=self.engine)
            session = Session()
        else:
            session = existingSession

        final_result_list = []

        try:
            # Query object type
            result = session.query(obj_type)

            # Apply pagination
            if page_size != 0:
                result = result.limit(page_size).offset(page * page_size)
            
            result = result.all()

            for record in result:
                record = record.__dict__
                record.pop('_sa_instance_state')
                record = self.Sanitize_Datetime(record)
                final_result_list.append(record)
                
            self.safe_close(session)
            return final_result_list

        except Exception as E:
            self.logTool.log(service='Database', level='error', message="Failed to query, error: " + str(E), redisClient=self.redisMessaging)
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)


    def GetAllByTable(self, obj_type, table):
        self.logTool.log(service='Database', level='debug', message=f"Called GetAll for type {str(obj_type)} and table {table}", redisClient=self.redisMessaging)

        Session = sessionmaker(bind = self.engine)
        session = Session()
        final_result_list = []

        try:
            result = session.query(obj_type).filter_by(table_name=str(table))
        except Exception as E:
            self.logTool.log(service='Database', level='error', message="Failed to query, error: " + str(E), redisClient=self.redisMessaging)
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)    
        
        for record in result:
            record = record.__dict__
            record.pop('_sa_instance_state')
            record = self.Sanitize_Datetime(record)
            final_result_list.append(record)

        self.safe_close(session)
        return final_result_list

    def UpdateObj(self, obj_type, json_data, obj_id, disable_logging=False, operation_id=None):
        self.logTool.log(service='Database', level='debug', message=f"Called UpdateObj() for type {obj_type} id {obj_id} with JSON data: {self.Sanitize_Keys(dict(json_data))} and operation_id: {operation_id}", redisClient=self.redisMessaging)
        Session = sessionmaker(bind=self.engine)
        session = Session()
        obj_type_str = str(obj_type.__table__.name).upper()
        self.logTool.log(service='Database', level='debug', message=f"obj_type_str is {obj_type_str}", redisClient=self.redisMessaging)
        filter_input = eval(obj_type_str + "." + obj_type_str.lower() + "_id==obj_id")
        try:
            obj = session.query(obj_type).filter(filter_input).one()
            for key, value in json_data.items():
                if hasattr(obj, key):
                    setattr(obj, key, value)
                    setattr(obj, "last_modified", datetime.datetime.now(tz=datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S') + 'Z')
        except Exception as E:
            self.logTool.log(service='Database', level='error', message=f"Failed to query or update object, error: {E}", redisClient=self.redisMessaging)
            raise ValueError(E)
        try:
                session.info["operation_id"] = operation_id  # Pass the operation id
                try:
                    if not disable_logging:
                        self.log_changes_before_commit(session)
                    objectData = self.GetObj(obj_type, obj_id)
                    session.commit()
                    self.handleWebhook(objectData, 'PATCH')
                except Exception as E:
                    self.logTool.log(service='Database', level='error', message=f"Failed to commit session, error: {E}", redisClient=self.redisMessaging)
                    self.safe_rollback(session)
                    raise ValueError(E)
        except Exception as E:
            self.logTool.log(service='Database', level='error', message=f"Exception in UpdateObj, error: {E}", redisClient=self.redisMessaging)
            raise ValueError(E)
        finally:
            self.safe_close(session)

        return self.GetObj(obj_type, obj_id)

    def DeleteObj(self, obj_type, obj_id, disable_logging=False, operation_id=None):
        self.logTool.log(service='Database', level='debug', message=f"Called DeleteObj for type {obj_type} with id {obj_id}", redisClient=self.redisMessaging)

        Session = sessionmaker(bind=self.engine)
        session = Session()

        try:
            res = session.get(obj_type, obj_id)
            if res is None:
                raise ValueError("The specified row does not exist")
            objectData = self.GetObj(obj_type, obj_id)
            session.delete(res)
            session.info["operation_id"] = operation_id  # Pass the operation id
            try:
                if not disable_logging:
                    self.log_changes_before_commit(session)
                session.commit()
                self.handleWebhook(objectData, 'DELETE')
            except Exception as E:
                self.logTool.log(service='Database', level='error', message=f"Failed to commit session, error: {E}", redisClient=self.redisMessaging)
                self.safe_rollback(session)
                raise ValueError(E)

        except Exception as E:
            self.logTool.log(service='Database', level='error', message=f"Exception in DeleteObj, error: {E}", redisClient=self.redisMessaging)
            raise ValueError(E)
        finally:
            self.safe_close(session)

        return {'Result': 'OK'}


    def CreateObj(self, obj_type, json_data, disable_logging=False, operation_id=None):
        self.logTool.log(service='Database', level='debug', message="Called CreateObj to create " + str(obj_type) + " with value: " + str(self.Sanitize_Keys(dict(json_data))), redisClient=self.redisMessaging)
        last_modified_value = datetime.datetime.now(tz=datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S') + 'Z'
        json_data["last_modified"] = last_modified_value  # set last_modified value in json_data
        newObj = obj_type(**json_data)
        Session = sessionmaker(bind=self.engine)
        session = Session()

        session.add(newObj)
        try:
            session.info["operation_id"] = operation_id  # Pass the operation id
            try:
                if not disable_logging:
                    self.log_changes_before_commit(session)
                session.commit()
            except Exception as E:
                self.logTool.log(service='Database', level='error', message=f"Failed to commit session, error: {E}", redisClient=self.redisMessaging)
                self.safe_rollback(session)
                raise ValueError(E)
            session.refresh(newObj)
            result = newObj.__dict__
            result.pop('_sa_instance_state')
            self.handleWebhook(result, 'PUT')
            return result
        except Exception as E:
            self.logTool.log(service='Database', level='error', message=f"Exception in CreateObj, error: {E}", redisClient=self.redisMessaging)
            raise ValueError(E)
        finally:
            self.safe_close(session)

    def Generate_JSON_Model_for_Flask(self, obj_type):
        self.logTool.log(service='Database', level='debug', message="Generating JSON model for Flask for object type: " + str(obj_type), redisClient=self.redisMessaging)

        dictty = dict(self.generate_json_schema(obj_type))
        # pprint.pprint(dictty)


        #dictty['properties'] = dict(dictty['properties'])

        # Exclude 'table_name' column from the properties
        if 'properties' in dictty:
            dictty['properties'].pop('discriminator', None)
            dictty['properties'].pop('last_modified', None)
            

        # Set the ID Object to not required
        obj_type_str = str(dictty['title']).lower()
        dictty['required'].remove(obj_type_str + '_id')

        return dictty

    def Get_AuC(self, **kwargs):
        #Get AuC data by IMSI or ICCID

        Session = sessionmaker(bind = self.engine)
        session = Session()

        if 'iccid' in kwargs:
            self.logTool.log(service='Database', level='debug', message="Get_AuC for iccid " + str(kwargs['iccid']), redisClient=self.redisMessaging)
            try:
                result = session.query(AUC).filter_by(iccid=str(kwargs['iccid'])).one()
            except Exception as E:
                self.safe_close(session)
                raise ValueError(E)
        elif 'imsi' in kwargs:
            self.logTool.log(service='Database', level='debug', message="Get_AuC for imsi " + str(kwargs['imsi']), redisClient=self.redisMessaging)
            try:
                result = session.query(AUC).filter_by(imsi=str(kwargs['imsi'])).one()
            except Exception as E:
                self.safe_close(session)
                raise ValueError(E)

        result = result.__dict__
        result = self.Sanitize_Datetime(result)
        result.pop('_sa_instance_state')

        self.logTool.log(service='Database', level='debug', message="Got back result: " + str(self.Sanitize_Keys(dict(result))), redisClient=self.redisMessaging)
        self.safe_close(session)
        return result

    def msisdn_variants(self, msisdn) -> list:
        #Returns the forms an MSISDN may be stored as, so a lookup matches whether or not
        #the subscriber was provisioned with a leading + (E.164) prefix.
        msisdn = str(msisdn).strip()
        variants = [msisdn]
        if msisdn.startswith('+'):
            variants.append(msisdn.lstrip('+'))
        else:
            variants.append('+' + msisdn)
        return list(dict.fromkeys(variants))

    def Get_IMS_Subscriber(self, **kwargs):
        #Get subscriber by IMSI or MSISDN
        Session = sessionmaker(bind = self.engine)
        session = Session()
        if 'msisdn' in kwargs:
            msisdnVariants = self.msisdn_variants(kwargs['msisdn'])
            self.logTool.log(service='Database', level='debug', message="Get_IMS_Subscriber for msisdn " + str(kwargs['msisdn']) + " (matching any of " + str(msisdnVariants) + ")", redisClient=self.redisMessaging)
            try:
                result = session.query(IMS_SUBSCRIBER).filter(IMS_SUBSCRIBER.msisdn.in_(msisdnVariants)).one()
            except Exception as E:
                self.safe_close(session)
                raise ValueError(E)
        elif 'imsi' in kwargs:
            self.logTool.log(service='Database', level='debug', message="Get_IMS_Subscriber for imsi " + str(kwargs['imsi']), redisClient=self.redisMessaging)
            try:
                result = session.query(IMS_SUBSCRIBER).filter_by(imsi=str(kwargs['imsi'])).one()
            except Exception as E:
                self.safe_close(session)
                raise ValueError(E)
        self.logTool.log(service='Database', level='debug', message="Converting result to dict", redisClient=self.redisMessaging)
        result = result.__dict__
        try:
            result.pop('_sa_instance_state')
        except:
            pass
        result = self.Sanitize_Datetime(result)
        self.logTool.log(service='Database', level='debug', message="Returning IMS Subscriber Data: " + str(result), redisClient=self.redisMessaging)
        self.safe_close(session)
        return result

    def Get_Subscriber(self, **kwargs):
        #Get subscriber by IMSI or MSISDN

        Session = sessionmaker(bind = self.engine)
        session = Session()

        if 'subscriber_id' in kwargs:
            self.logTool.log(service='Database', level='debug', message="Get_Subscriber for id " + str(kwargs['subscriber_id']), redisClient=self.redisMessaging)
            try:
                result = session.query(SUBSCRIBER).filter_by(subscriber_id=int(kwargs['subscriber_id'])).one()
            except Exception as E:
                self.safe_close(session)
                raise ValueError(E)
        elif 'msisdn' in kwargs:
            msisdnVariants = self.msisdn_variants(kwargs['msisdn'])
            self.logTool.log(service='Database', level='debug', message="Get_Subscriber for msisdn " + str(kwargs['msisdn']) + " (matching any of " + str(msisdnVariants) + ")", redisClient=self.redisMessaging)
            try:
                result = session.query(SUBSCRIBER).filter(SUBSCRIBER.msisdn.in_(msisdnVariants)).one()
            except Exception as E:
                self.safe_close(session)
                raise ValueError(E)
        elif 'imsi' in kwargs:
            self.logTool.log(service='Database', level='debug', message="Get_Subscriber for imsi " + str(kwargs['imsi']), redisClient=self.redisMessaging)
            try:
                result = session.query(SUBSCRIBER).filter_by(imsi=str(kwargs['imsi'])).one()
            except Exception as E:
                self.safe_close(session)
                raise ValueError(E)

        result = result.__dict__
        result = self.Sanitize_Datetime(result)
        result.pop('_sa_instance_state')
        
        if 'get_attributes' in kwargs:
            if kwargs['get_attributes'] == True:
                attributes = self.Get_Subscriber_Attributes(result['subscriber_id'])
                result['attributes'] = attributes

        self.logTool.log(service='Database', level='debug', message="Got back result: " + str(result), redisClient=self.redisMessaging)
        self.safe_close(session)
        return result

    def Get_Subscribers_By_Pcscf(self, pcscf: str):
        Session = sessionmaker(bind = self.engine)
        session = Session()
        self.logTool.log(service='Database', level='debug', message=f"[database.py] [Get_Subscribers_By_Pcscf] Get_Subscribers_By_Pcscf for PCSCF: {pcscf}", redisClient=self.redisMessaging)
        try:
            result = session.query(IMS_SUBSCRIBER).filter_by(pcscf=pcscf).all()
        except Exception as E:
            self.safe_close(session)
            raise ValueError(E)
        returnList = []
        for item in result:
            try:
                returnList.append(item.__dict__)
            except Exception as e:
                self.logTool.log(service='Database', level='warning', message=f"[database.py] [Get_Subscribers_By_Pcscf] Error getting ims_subscriber: {traceback.format_exc()}", redisClient=self.redisMessaging)
                pass
        for item in returnList:
            try:
                item.pop('_sa_instance_state')
            except Exception as e:
                pass
        self.safe_close(session)
        return returnList

    def Get_SUBSCRIBER_ROUTING(self, subscriber_id, apn_id):
        Session = sessionmaker(bind = self.engine)
        session = Session()

        self.logTool.log(service='Database', level='debug', message="Get_SUBSCRIBER_ROUTING for subscriber_id " + str(subscriber_id) + " and apn_id " + str(apn_id), redisClient=self.redisMessaging)
        try:
            result = session.query(SUBSCRIBER_ROUTING).filter_by(subscriber_id=subscriber_id, apn_id=apn_id).one()
        except Exception as E:
            self.safe_close(session)
            raise ValueError(E)

        result = result.__dict__
        result = self.Sanitize_Datetime(result)
        result.pop('_sa_instance_state')

        self.logTool.log(service='Database', level='debug', message="Got back result: " + str(result), redisClient=self.redisMessaging)
        self.safe_close(session)
        return result

    def Get_Subscriber_Attributes(self, subscriber_id):
        #Get subscriber attributes

        Session = sessionmaker(bind = self.engine)
        session = Session()

        self.logTool.log(service='Database', level='debug', message="Get_Subscriber_Attributes for subscriber_id " + str(subscriber_id), redisClient=self.redisMessaging)
        try:
            result = session.query(SUBSCRIBER_ATTRIBUTES).filter_by(subscriber_id=subscriber_id)
        except Exception as E:
            self.safe_close(session)
            raise ValueError(E)
        final_res = []
        for record in result:
            result = record.__dict__
            result = self.Sanitize_Datetime(result)
            result.pop('_sa_instance_state')
            final_res.append(result)
        self.logTool.log(service='Database', level='debug', message="Got back result: " + str(final_res), redisClient=self.redisMessaging)
        self.safe_close(session)
        return final_res


    def Get_Served_Subscribers(self, get_local_users_only=False):
        self.logTool.log(service='Database', level='debug', message="Getting all subscribers served by this HSS", redisClient=self.redisMessaging)

        Session = sessionmaker(bind = self.engine)
        session = Session()

        Served_Subs = {}
        try:
            results = session.query(SUBSCRIBER).filter(SUBSCRIBER.serving_mme.isnot(None))
            for result in results:
                result = result.__dict__
                self.logTool.log(service='Database', level='debug', message="Result: " + str(result) + " type: " + str(type(result)), redisClient=self.redisMessaging)
                result = self.Sanitize_Datetime(result)
                result.pop('_sa_instance_state')

                if get_local_users_only == True:
                    self.logTool.log(service='Database', level='debug', message="Filtering to locally served IMS Subs only", redisClient=self.redisMessaging)
                    try:
                        serving_hss = result['serving_mme_peer'].split(';')[1]
                        self.logTool.log(service='Database', level='debug', message="Serving HSS: " + str(serving_hss) + " and this is: " + str(config['hss']['OriginHost']), redisClient=self.redisMessaging)
                        if serving_hss == config['hss']['OriginHost']:
                            self.logTool.log(service='Database', level='debug', message="Serving HSS matches local HSS", redisClient=self.redisMessaging)
                            Served_Subs[result['imsi']] = {}
                            Served_Subs[result['imsi']] = result
                            #self.logTool.log(service='Database', level='debug', message="Processed result", redisClient=self.redisMessaging)
                            continue
                        else:
                            self.logTool.log(service='Database', level='debug', message="Sub is served by remote HSS: " + str(serving_hss), redisClient=self.redisMessaging)
                    except Exception as E:
                        self.logTool.log(service='Database', level='debug', message="Error in filtering Get_Served_Subscribers to local peer only: " + str(E), redisClient=self.redisMessaging)
                        continue
                else:
                    Served_Subs[result['imsi']] = result
                    self.logTool.log(service='Database', level='debug', message="Processed result", redisClient=self.redisMessaging)


        except Exception as E:
            self.safe_close(session)
            raise ValueError(E)
        self.logTool.log(service='Database', level='debug', message="Final Served_Subs: " + str(Served_Subs), redisClient=self.redisMessaging)
        self.safe_close(session)
        return Served_Subs


    def Get_Served_IMS_Subscribers(self, get_local_users_only=False):
        self.logTool.log(service='Database', level='debug', message="Getting all subscribers served by this IMS-HSS", redisClient=self.redisMessaging)
        Session = sessionmaker(bind=self.engine)
        session = Session()

        Served_Subs = {}
        try:
            
            results = session.query(IMS_SUBSCRIBER).filter(
                IMS_SUBSCRIBER.scscf.isnot(None))
            for result in results:
                result = result.__dict__
                self.logTool.log(service='Database', level='debug', message="Result: " + str(result) + " type: " + str(type(result)), redisClient=self.redisMessaging)
                result = self.Sanitize_Datetime(result)
                result.pop('_sa_instance_state')
                if get_local_users_only == True:
                    self.logTool.log(service='Database', level='debug', message="Filtering Get_Served_IMS_Subscribers to locally served IMS Subs only", redisClient=self.redisMessaging)
                    try:
                        serving_ims_hss = result['scscf_peer'].split(';')[1]
                        self.logTool.log(service='Database', level='debug', message="Serving IMS-HSS: " + str(serving_ims_hss) + " and this is: " + str(config['hss']['OriginHost']), redisClient=self.redisMessaging)
                        if serving_ims_hss == config['hss']['OriginHost']:
                            self.logTool.log(service='Database', level='debug', message="Serving IMS-HSS matches local HSS for " + str(result['imsi']), redisClient=self.redisMessaging)
                            Served_Subs[result['imsi']] = {}
                            Served_Subs[result['imsi']] = result
                            self.logTool.log(service='Database', level='debug', message="Processed result", redisClient=self.redisMessaging)
                            continue
                        else:
                            self.logTool.log(service='Database', level='debug', message="Sub is served by remote IMS-HSS: " + str(serving_ims_hss), redisClient=self.redisMessaging)
                    except Exception as E:
                        self.logTool.log(service='Database', level='debug', message="Error in filtering to local peer only: " + str(E), redisClient=self.redisMessaging)
                        continue
                else:
                    Served_Subs[result['imsi']] = result
                    self.logTool.log(service='Database', level='debug', message="Processed result", redisClient=self.redisMessaging)

        except Exception as E:
            self.safe_close(session)
            raise ValueError(E)
        self.logTool.log(service='Database', level='debug', message="Final Served_Subs: " + str(Served_Subs), redisClient=self.redisMessaging)
        self.safe_close(session)
        return Served_Subs


    def Count_Served_IMS_Subscribers(self):
        """Number of IMS-registered subscribers, without loading the rows. A
        subscriber that only has an S-CSCF assigned for unregistered services
        (Cx state Unregistered) is not registered."""
        Session = sessionmaker(bind=self.engine)
        session = Session()
        try:
            return session.query(func.count(IMS_SUBSCRIBER.ims_subscriber_id)).filter(
                IMS_SUBSCRIBER.scscf.isnot(None),
                sqlalchemy.or_(IMS_SUBSCRIBER.scscf_state.is_(None),
                               IMS_SUBSCRIBER.scscf_state != IMS_UNREGISTERED)).scalar()
        except Exception as E:
            raise ValueError(E)
        finally:
            self.safe_close(session)

    def Count_Unregistered_IMS_Subscribers(self):
        """Number of IMS subscribers in Cx state Unregistered: not registered,
        with an S-CSCF assigned for their unregistered services."""
        Session = sessionmaker(bind=self.engine)
        session = Session()
        try:
            return session.query(func.count(IMS_SUBSCRIBER.ims_subscriber_id)).filter(
                IMS_SUBSCRIBER.scscf.isnot(None),
                IMS_SUBSCRIBER.scscf_state == IMS_UNREGISTERED).scalar()
        except Exception as E:
            raise ValueError(E)
        finally:
            self.safe_close(session)

    @staticmethod
    def identity_range(start, count):
        """First and last identity of ``count`` consecutive, equally long, digit-only
        identities (IMSI or MSISDN) beginning at ``start``."""
        start = str(start)
        if not start.isdigit():
            raise ValueError(f"identity must be digits only, got '{start}'")
        if int(count) < 1:
            raise ValueError("count must be at least 1")
        last = str(int(start) + int(count) - 1).zfill(len(start))
        if len(last) != len(start):
            raise ValueError(f"{count} identities starting at {start} do not fit {len(start)} digits")
        return start, last

    @staticmethod
    def _in_identity_range(column, first, last):
        # Equal length makes the string comparison a numeric one.
        return sqlalchemy.and_(column.between(first, last), func.length(column) == len(first))

    def Bulk_Create_Subscribers(self, imsi_start, msisdn_start, count, auc, subscriber, ims_subscriber):
        """Create ``count`` consecutive subscribers (AuC + subscriber + IMS subscriber)
        in one transaction: either all of them exist afterwards or none.

        ``auc``, ``subscriber`` and ``ims_subscriber`` hold the column values shared
        by every row. Bypasses the operation log, webhooks, geored and ENUM, which
        work per row and are what makes single creates slow; meant for test ranges.
        """
        count = int(count)
        imsi_first, imsi_last = self.identity_range(imsi_start, count)
        msisdn_first, _ = self.identity_range(msisdn_start, count)
        for model, values in ((AUC, auc), (SUBSCRIBER, subscriber), (IMS_SUBSCRIBER, ims_subscriber)):
            per_row = {model.__table__.primary_key.columns.keys()[0], 'imsi', 'msisdn', 'msisdn_list', 'auc_id', 'iccid'}
            invalid = [key for key in values if key not in model.__table__.columns or key in per_row]
            if invalid:
                raise ValueError(f"{model.__tablename__}: not a shared column: {', '.join(invalid)}")

        imsis = [str(int(imsi_first) + i).zfill(len(imsi_first)) for i in range(count)]
        msisdns = [str(int(msisdn_first) + i).zfill(len(msisdn_first)) for i in range(count)]
        last_modified = datetime.datetime.now(tz=datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S') + 'Z'

        def ids(model, key):
            rows = session.execute(select(model.imsi, key).where(self._in_identity_range(model.imsi, imsi_first, imsi_last)))
            return dict(rows.all())

        Session = sessionmaker(bind=self.engine)
        session = Session()
        try:
            session.execute(sqlalchemy.insert(AUC), [
                dict(auc, imsi=imsi, last_modified=last_modified) for imsi in imsis])
            auc_ids = ids(AUC, AUC.auc_id)
            session.execute(sqlalchemy.insert(SUBSCRIBER), [
                dict(subscriber, imsi=imsi, msisdn=msisdn, auc_id=auc_ids[imsi], last_modified=last_modified)
                for imsi, msisdn in zip(imsis, msisdns)])
            session.execute(sqlalchemy.insert(IMS_SUBSCRIBER), [
                dict(ims_subscriber, imsi=imsi, msisdn=msisdn, msisdn_list=msisdn, last_modified=last_modified)
                for imsi, msisdn in zip(imsis, msisdns)])
            subscriber_ids = ids(SUBSCRIBER, SUBSCRIBER.subscriber_id)
            ims_subscriber_ids = ids(IMS_SUBSCRIBER, IMS_SUBSCRIBER.ims_subscriber_id)
            session.commit()
        except Exception as E:
            self.safe_rollback(session)
            raise ValueError(E)
        finally:
            self.safe_close(session)

        return [{'imsi': imsi, 'msisdn': msisdn, 'auc_id': auc_ids[imsi],
                 'subscriber_id': subscriber_ids[imsi], 'ims_subscriber_id': ims_subscriber_ids[imsi]}
                for imsi, msisdn in zip(imsis, msisdns)]

    def Bulk_Count_Subscribers(self, imsi_start, count):
        """Rows per table inside the IMSI range."""
        first, last = self.identity_range(imsi_start, count)
        Session = sessionmaker(bind=self.engine)
        session = Session()
        try:
            return {
                model.__tablename__: session.query(func.count()).select_from(model).filter(
                    self._in_identity_range(model.imsi, first, last)).scalar()
                for model in (AUC, SUBSCRIBER, IMS_SUBSCRIBER)
            }
        except Exception as E:
            raise ValueError(E)
        finally:
            self.safe_close(session)

    def Bulk_Subscriber_Ids(self, imsi_start, count):
        """Subscriber and IMS subscriber ids inside the IMSI range. Per-subscriber
        state outside the database is keyed by them, so a range delete reads
        them before the rows are gone."""
        first, last = self.identity_range(imsi_start, count)
        Session = sessionmaker(bind=self.engine)
        session = Session()
        try:
            return {
                'subscriber_ids': [row[0] for row in session.query(SUBSCRIBER.subscriber_id).filter(
                    self._in_identity_range(SUBSCRIBER.imsi, first, last))],
                'ims_subscriber_ids': [row[0] for row in session.query(IMS_SUBSCRIBER.ims_subscriber_id).filter(
                    self._in_identity_range(IMS_SUBSCRIBER.imsi, first, last))],
            }
        except Exception as E:
            raise ValueError(E)
        finally:
            self.safe_close(session)

    def Bulk_Delete_Subscribers(self, imsi_start, count):
        """Delete every AuC, subscriber and IMS subscriber row inside the IMSI range
        in one transaction and return the rows deleted per table.

        Like Bulk_Create_Subscribers this bypasses the operation log, webhooks,
        geored and ENUM, and it does not deregister anything from the network:
        the caller deregisters subscribers that are still attached first.
        """
        # SPEC-DEVIATION: TS 29.228 6.1.3 / TS 29.272 5.2.2.1 -- removing a
        # subscription should trigger Cx RTR and S6a CLR; a range delete sends
        # neither, the caller uses /oam/deregister/<imsi> for attached subscribers.
        first, last = self.identity_range(imsi_start, count)
        operation_log = OPERATION_LOG_BASE.__table__
        Session = sessionmaker(bind=self.engine)
        session = Session()
        deleted = {}
        try:
            # Children first: ims_subscriber and subscriber reference the AuC row.
            for model in (IMS_SUBSCRIBER, SUBSCRIBER, AUC):
                in_range = self._in_identity_range(model.imsi, first, last)
                key = model.__table__.primary_key.columns.values()[0]
                # Operation log rows keep their history but lose the reference,
                # as the ORM does on a single delete.
                session.execute(operation_log.update()
                                .where(operation_log.c[key.name].in_(select(key).where(in_range)))
                                .values({key.name: None}))
                deleted[model.__tablename__] = session.execute(model.__table__.delete().where(in_range)).rowcount
            session.commit()
        except Exception as E:
            self.safe_rollback(session)
            raise ValueError(E)
        finally:
            self.safe_close(session)
        return deleted

    def Served_Imsis(self, mode='full', serving_mme=None):
        """Sorted IMSIs of the subscribers the network currently serves, the
        targets of a bulk deregistration (volte.io ADR-0073).

        mode 'epc': subscribers with a serving MME. mode 'full': also those
        with an S-CSCF or a Gx session, so a UE that is only on VoWiFi is
        included. serving_mme narrows both modes to the subscribers of that
        one MME.
        """
        Session = sessionmaker(bind=self.engine)
        session = Session()
        try:
            on_mme = SUBSCRIBER.serving_mme.isnot(None)
            if serving_mme:
                on_mme = SUBSCRIBER.serving_mme == serving_mme
            imsis = {row[0] for row in session.query(SUBSCRIBER.imsi).filter(on_mme)}
            if mode == 'full' and not serving_mme:
                imsis.update(row[0] for row in session.query(IMS_SUBSCRIBER.imsi).filter(
                    IMS_SUBSCRIBER.scscf.isnot(None)))
                imsis.update(row[0] for row in session.query(SUBSCRIBER.imsi).join(
                    SERVING_APN, SERVING_APN.subscriber_id == SUBSCRIBER.subscriber_id).filter(
                    SERVING_APN.serving_pgw.isnot(None)))
            return sorted(imsi for imsi in imsis if imsi)
        except Exception as E:
            raise ValueError(E)
        finally:
            self.safe_close(session)

    def Count_Served_By_MME(self):
        """Number of attached subscribers per serving MME."""
        Session = sessionmaker(bind=self.engine)
        session = Session()
        try:
            rows = session.query(SUBSCRIBER.serving_mme, func.count(SUBSCRIBER.subscriber_id)).filter(
                SUBSCRIBER.serving_mme.isnot(None)).group_by(SUBSCRIBER.serving_mme)
            return {mme: count for mme, count in rows}
        except Exception as E:
            raise ValueError(E)
        finally:
            self.safe_close(session)

    def Get_Served_PCRF_Subscribers(self, get_local_users_only=False):
        self.logTool.log(service='Database', level='debug', message="Getting all subscribers served by this PCRF", redisClient=self.redisMessaging)
        Session = sessionmaker(bind=self.engine)
        session = Session()
        Served_Subs = {}
        try:
            results = session.query(SERVING_APN).all()
            for result in results:
                result = result.__dict__
                self.logTool.log(service='Database', level='debug', message="Result: " + str(result) + " type: " + str(type(result)), redisClient=self.redisMessaging)
                result = self.Sanitize_Datetime(result)
                result.pop('_sa_instance_state')

                if get_local_users_only == True:
                    self.logTool.log(service='Database', level='debug', message="Filtering to locally served IMS Subs only", redisClient=self.redisMessaging)
                    try:
                        serving_pcrf = result['serving_pgw_peer'].split(';')[1]
                        self.logTool.log(service='Database', level='debug', message="Serving PCRF: " + str(serving_pcrf) + " and this is: " + str(config['hss']['OriginHost']), redisClient=self.redisMessaging)
                        if serving_pcrf == config['hss']['OriginHost']:
                            self.logTool.log(service='Database', level='debug', message="Serving PCRF matches local PCRF", redisClient=self.redisMessaging)
                            self.logTool.log(service='Database', level='debug', message="Processed result", redisClient=self.redisMessaging)
                            
                        else:
                            self.logTool.log(service='Database', level='debug', message="Sub is served by remote PCRF: " + str(serving_pcrf), redisClient=self.redisMessaging)
                            continue
                    except Exception as E:
                        self.logTool.log(service='Database', level='debug', message="Error in filtering Get_Served_PCRF_Subscribers to local peer only: " + str(E), redisClient=self.redisMessaging)
                        continue

                # Get APN Info
                apn_info = self.GetObj(APN, result['apn'])
                #self.logTool.log(service='Database', level='debug', message="Got APN Info: " + str(apn_info), redisClient=self.redisMessaging)
                result['apn_info'] = apn_info

                # Get Subscriber Info
                subscriber_info = self.GetObj(SUBSCRIBER, result['subscriber_id'])
                result['subscriber_info'] = subscriber_info

                #self.logTool.log(service='Database', level='debug', message="Got Subscriber Info: " + str(subscriber_info), redisClient=self.redisMessaging)

                Served_Subs[subscriber_info['imsi']] = result
                self.logTool.log(service='Database', level='debug', message="Processed result", redisClient=self.redisMessaging)
        except Exception as E:
            raise ValueError(E)
        #self.logTool.log(service='Database', level='debug', message="Final SERVING_APN: " + str(Served_Subs), redisClient=self.redisMessaging)
        self.safe_close(session)
        return Served_Subs

    def Get_Vectors_AuC(self, auc_id, action, **kwargs):
        self.logTool.log(service='Database', level='debug', message="Getting Vectors for auc_id " + str(auc_id) + " with action " + str(action), redisClient=self.redisMessaging)
        key_data = self.GetObj(AUC, auc_id)
        # An entry stored without SQN, before the column default (volte.io
        # KI-251), starts at 1 like a new one: int(None) failed every request.
        if key_data.get('sqn') is None:
            key_data['sqn'] = 1
        # A record of the external backend may hold no keys.
        if key_data.get('ki') is None or (key_data.get('opc') is None and action not in ("2g3g", "Digest-MD5")):
            raise external_auc.Unavailable("AuC record " + str(auc_id) + " holds no keys for local vector generation")
        vector_dict = {}
        
        if action == "air":
            rand, xres, autn, kasme = S6a_crypt.generate_eutran_vector(key_data['ki'], key_data['opc'], key_data['amf'], key_data['sqn'], kwargs['plmn']) 
            vector_dict['rand'] = rand
            vector_dict['xres'] = xres
            vector_dict['autn'] = autn
            vector_dict['kasme'] = kasme

            #Incriment SQN
            self.Update_AuC(auc_id, sqn=key_data['sqn']+100)

            return vector_dict

        elif action == "sqn_resync":
            self.logTool.log(service='Database', level='debug', message="Resync SQN", redisClient=self.redisMessaging)
            # TS 33.102 section 6.3.5, steps 4 and 5: SQN_HE is reset to SQN_MS
            # only when AUTS verifies. MAC-S is f1* over SQN_MS, RAND and an
            # AMF of all zeros (section 6.3.3), not the AMF of the subscriber.
            # An AUTS that fails leaves the SQN alone; the caller still
            # answers with vectors (step 6). Without the check any RAND/AUTS
            # pair in an AIR or MAR set the SQN of the subscriber (KI-362).
            try:
                auts_bytes = binascii.unhexlify(str(kwargs['auts']))
                if len(auts_bytes) != 14:
                    raise ValueError("AUTS has " + str(len(auts_bytes)) + " bytes, not 14")
                sqn, mac_s = S6a_crypt.generate_resync_s6a(key_data['ki'], key_data['opc'], "0000", str(kwargs['auts']), kwargs['rand'])
                verified = hmac.compare_digest(bytes(mac_s), auts_bytes[6:])
            except Exception as error:
                self.logTool.log(service='Database', level='warning', message="Resync for auc_id " + str(auc_id) + " ignored, AUTS cannot be evaluated: " + str(error), redisClient=self.redisMessaging)
                verified = False
            if not verified:
                self.logTool.log(service='Database', level='warning', message="Resync for auc_id " + str(auc_id) + " ignored: MAC-S of the AUTS does not verify, the SQN stays at " + str(key_data['sqn']), redisClient=self.redisMessaging)
                self._auc_metric("auc_resync_rejected_total", "counter", "inc", 1, {}, "Re-synchronisations ignored because the AUTS did not verify (MAC-S)")
                return
            self.logTool.log(service='Database', level='debug', message="SQN from resync: " + str(sqn) + " SQN in DB is "  + str(key_data['sqn']) + "(Difference of " + str(int(sqn) - int(key_data['sqn'])) + ")", redisClient=self.redisMessaging)
            self.Update_AuC(auc_id, sqn=sqn+100)
            return
        
        elif action == "sip_auth":
            rand, autn, xres, ck, ik = S6a_crypt.generate_maa_vector(key_data['ki'], key_data['opc'], key_data['amf'], key_data['sqn'], kwargs['plmn'])
            self.logTool.log(service='Database', level='debug', message="RAND is: " + str(rand), redisClient=self.redisMessaging)
            self.logTool.log(service='Database', level='debug', message="AUTN is: " + str(autn), redisClient=self.redisMessaging)
            vector_dict['SIP_Authenticate'] = rand + autn
            vector_dict['xres'] = xres
            vector_dict['ck'] = ck
            vector_dict['ik'] = ik
            self.Update_AuC(auc_id, sqn=key_data['sqn']+100)
            return vector_dict

        elif action == "aka":
            rand, autn, xres, ck, ik = S6a_crypt.generate_maa_vector(key_data['ki'], key_data['opc'], key_data['amf'], key_data['sqn'], kwargs['plmn'])
            vector_list = []
            self.logTool.log(service='Database', level='debug', message="Generating " + str(kwargs['requested_vectors']) + " vectors for GSM use", redisClient=self.redisMessaging)
            while kwargs['requested_vectors'] != 0:
                self.logTool.log(service='Database', level='debug', message="RAND is: " + str(rand), redisClient=self.redisMessaging)
                self.logTool.log(service='Database', level='debug', message="AUTN is: " + str(autn), redisClient=self.redisMessaging)

                vector_dict['rand'] = binascii.hexlify(rand).decode("utf-8")
                vector_dict['autn'] = binascii.hexlify(autn).decode("utf-8")
                vector_dict['xres'] = binascii.hexlify(xres).decode("utf-8")
                vector_dict['ck'] = binascii.hexlify(ck).decode("utf-8")
                vector_dict['ik'] = binascii.hexlify(ik).decode("utf-8")

                kwargs['requested_vectors'] = kwargs['requested_vectors'] - 1
                vector_list.append(vector_dict)
            self.Update_AuC(auc_id, sqn=key_data['sqn']+100)
            return vector_list

        elif action == "2g3g":
            # Mask first bit of AMF
            key_data['amf'] = '0' + key_data['amf'][1:]
            algo = int(key_data["algo"]) if key_data["algo"] is not None else 3
            vect = S6a_crypt.generate_2g3g_vector(key_data['ki'], key_data['opc'], key_data['amf'], int(key_data['sqn']), algo)
            vector_list = []
            self.logTool.log(service='Database', level='debug', message="Generating " + str(kwargs['requested_vectors']) + " vectors for GSM use", redisClient=self.redisMessaging)
            while kwargs['requested_vectors'] != 0:
                kwargs['requested_vectors'] = kwargs['requested_vectors'] - 1
                vector_list.append(vect)
            self.Update_AuC(auc_id, sqn=key_data['sqn']+100)
            return vector_list

        elif action == "eap_aka":
            rand, xres, autn, mac_a, ak = S6a_crypt.generate_eap_aka_vector(key_data['ki'], key_data['opc'], key_data['amf'], key_data['sqn'], kwargs['plmn'])
            self.logTool.log(service='Database', level='debug', message="RAND is: " + str(rand), redisClient=self.redisMessaging)
            self.logTool.log(service='Database', level='debug', message="AUTN is: " + str(autn), redisClient=self.redisMessaging)
            vector_dict['rand'] = binascii.hexlify(rand).decode("utf-8")
            vector_dict['autn'] = binascii.hexlify(autn).decode("utf-8")
            vector_dict['xres'] = binascii.hexlify(xres).decode("utf-8")
            vector_dict['mac'] = binascii.hexlify(mac_a).decode("utf-8")
            vector_dict['ak'] = binascii.hexlify(ak).decode("utf-8")
            self.Update_AuC(auc_id, sqn=key_data['sqn']+100)
            return vector_dict

        elif action == "Digest-MD5":
            self.logTool.log(service='Database', level='debug', message="Generating Digest-MD5 Auth vectors", redisClient=self.redisMessaging)
            nonce = uuid.uuid4().hex
            #nonce = "beef4d878f2642ed98afe491b943ca60"
            vector_dict['nonce'] = nonce
            vector_dict['SIP_Authenticate'] = key_data['ki']
            return vector_dict
        else:
            self.logTool.log(service='Database', level='error', message="Invalid action: " + str(action), redisClient=self.redisMessaging)

    def get_auth_vectors(self, auc_id, action, **kwargs):
        """Authentication vectors for one AuC record: the one entry point of
        S6a, Cx, SWx, Zh, GSUP and the API.

        Takes the actions and arguments of Get_Vectors_AuC and returns the same
        shapes. With count=N the action "air" returns a list of up to N vectors.
        The vectors are computed here (Get_Vectors_AuC) or fetched from the
        external AuC, depending on the backend of the record. Raises an
        external_auc.AucError when there are no vectors to return.
        """
        count = kwargs.pop('count', None)
        if external_auc.settings(config) is None:
            return self._local_auth_vectors(auc_id, action, count, kwargs)
        key_data = self.GetObj(AUC, auc_id)
        if external_auc.resolve_backend(key_data, config) != "external":
            return self._local_auth_vectors(auc_id, action, count, kwargs)

        pending = self.__dict__.setdefault('_auc_resync', {})
        if action == "sqn_resync":
            # Sent to the AuC with the vector request that follows in the same
            # Diameter request.
            rand = kwargs['rand']
            rand = rand.hex() if isinstance(rand, (bytes, bytearray)) else str(rand)
            pending[auc_id] = (time.monotonic(), rand, str(kwargs['auts']))
            return
        resync = pending.pop(auc_id, None)
        resync = resync[1:] if resync and time.monotonic() - resync[0] < 10 else None
        try:
            if action not in ("air", "sip_auth"):
                raise external_auc.Unsupported("action " + str(action) + " needs the subscriber key, which the external AuC does not disclose")
            if not key_data.get('auc_reference'):
                raise external_auc.UnknownSubscriber("AuC record " + str(auc_id) + " has the external backend but no auc_reference")
            if action == "air":
                vectors = self._external_auc().get(key_data['auc_reference'], "EPS_AKA", count or 1,
                                                   external_auc.serving_network_name(kwargs['plmn']), resync)
                return vectors if count is not None else vectors[0]
            vector = self._external_auc().get(key_data['auc_reference'], "IMS_AKA", 1, None, resync)[0]
            return {'SIP_Authenticate': binascii.unhexlify(vector['rand'] + vector['autn']),
                    'xres': binascii.unhexlify(vector['xres']),
                    'ck': binascii.unhexlify(vector['ck']),
                    'ik': binascii.unhexlify(vector['ik'])}
        except external_auc.Unavailable as error:
            has_keys = bool(key_data.get('ki')) and bool(key_data.get('opc'))
            if external_auc.settings(config)['on_failure'] != "fallback_local" or not has_keys:
                raise
            self.logTool.log(service='Database', level='error', message="External AuC unavailable (" + str(error) + "), computing vectors LOCALLY for auc_id " + str(auc_id) + " (hss.external_auc.on_failure: fallback_local)", redisClient=self.redisMessaging)
            self._auc_metric("auc_fallbacks_total", "counter", "inc", 1, {}, "Vector requests answered from local keys because the external AuC was unavailable")
            if resync:
                self.Get_Vectors_AuC(auc_id, "sqn_resync", rand=binascii.unhexlify(resync[0]), auts=resync[1])
            return self._local_auth_vectors(auc_id, action, count, kwargs)

    def _local_auth_vectors(self, auc_id, action, count, kwargs):
        if count is None:
            return self.Get_Vectors_AuC(auc_id, action, **kwargs)
        return [self.Get_Vectors_AuC(auc_id, action, **kwargs) for _ in range(count)]

    def _external_auc(self):
        if self.__dict__.get('_external_auc_backend') is None:
            self._external_auc_backend = external_auc.ExternalAuc(
                external_auc.settings(config), metric=self._auc_metric,
                log=lambda level, message: self.logTool.log(service='Database', level=level, message=message, redisClient=self.redisMessaging))
        return self._external_auc_backend

    def _auc_metric(self, name, metric_type, action, value, labels, help_text):
        self.redisMessaging.sendMetric(serviceName='hss', metricName=name, metricType=metric_type, metricAction=action,
                                       metricValue=value, metricLabels=labels, metricHelp=help_text, metricExpiry=60,
                                       usePrefix=True, prefixHostname=self.hostname, prefixServiceName='metric')

    def Get_Gsup_SubscriberInfo(self, imsi: str) -> SubscriberInfo:
        subscriber = self.Get_Subscriber(imsi=imsi)
        msisdn = subscriber['msisdn']

        apn_list_value = subscriber.get('apn_list', '')
        if isinstance(apn_list_value, str):
            apn_ids = [int(x) for x in apn_list_value.split(',') if x.strip()]
        else:
            apn_ids = []

        session = Session(self.engine)
        apns = [] if not apn_ids else session.query(APN).filter(APN.apn_id.in_(apn_ids)).all()

        ip_version_to_str = {
            0: 'ipv4',
            1: 'ipv6',
            2: 'ipv4v6',
            3: 'ipv4v6',
        }

        subscriber_apn_info = list()
        for apn in apns:
            ip_version_str = None
            if apn.ip_version in ip_version_to_str:
                ip_version_str = ip_version_to_str[apn.ip_version]
            subscriber_apn_info.append({'apn_id':apn.apn_id, 'name': apn.apn, 'ip_version': ip_version_str})

        location_info_2g = LocationInfo2G(vlr=subscriber.get('serving_vlr'), sgsn=subscriber.get('serving_sgsn'), msc=subscriber.get('serving_msc'))

        return SubscriberInfo(apns=subscriber_apn_info, msisdn=msisdn, imsi=imsi, location_info_2g=location_info_2g)

    def Get_APN(self, apn_id):
        self.logTool.log(service='Database', level='debug', message="Getting APN " + str(apn_id), redisClient=self.redisMessaging)
        Session = sessionmaker(bind = self.engine)
        session = Session()

        try:
            result = session.query(APN).filter_by(apn_id=apn_id).one()
        except Exception as E:
            self.safe_close(session)
            raise ValueError(E)
        result = result.__dict__
        result.pop('_sa_instance_state')
        self.safe_close(session)
        return result    

    def Get_APN_by_Name(self, apn):
        self.logTool.log(service='Database', level='debug', message="Getting APN named " + str(apn), redisClient=self.redisMessaging)
        Session = sessionmaker(bind = self.engine)
        session = Session()    
        try:
            result = session.query(APN).filter_by(apn=str(apn)).one()
        except Exception as E:
            self.safe_close(session)
            raise ValueError(E)
        result = result.__dict__
        result.pop('_sa_instance_state')
        self.safe_close(session)
        return result 

    def Get_IFC_Template_by_Name(self, name):
        """Get an IFC template by its unique name."""
        self.logTool.log(service='Database', level='debug', message="Getting IFC Template named " + str(name), redisClient=self.redisMessaging)
        Session = sessionmaker(bind=self.engine)
        session = Session()    
        try:
            result = session.query(IFC_TEMPLATE).filter_by(name=str(name)).one()
        except Exception as E:
            self.safe_close(session)
            raise ValueError(E)
        result = result.__dict__
        result.pop('_sa_instance_state')
        self.safe_close(session)
        return result

    def Update_AuC(self, auc_id, sqn=1, propagate=True):
        self.logTool.log(service='Database', level='debug', message=f"Updating AuC record for ID: {auc_id}", redisClient=self.redisMessaging)
        # The result is the whole record, keys included: not for the log.
        self.UpdateObj(AUC, {'sqn': sqn}, auc_id, True)

        if propagate:
            if config['geored'].get('enabled', False) == True:
                aucBody = {
                    "auc_id": auc_id,
                    "sqn": sqn,
                }
                self.handleGeored(aucBody)
        self.logTool.log(service='Database', level='debug', message=f"Sent Geored update for AuC: {auc_id} with SQN {sqn}", redisClient=self.redisMessaging)

        return

    def update_hlr(self, imsi: str, role: IPAPeerRole, new_id: Optional[str]) -> str:
        self.logTool.log(service='Database', level='debug', message=f"Updating GSUP record {role} for IMSI: {imsi} with new ID: {new_id}", redisClient=self.redisMessaging)
        Session = sessionmaker(bind=self.engine)
        session = Session()

        try:
            subscriber = session.query(SUBSCRIBER).filter_by(imsi=imsi).one()
            field = None
            if role == IPAPeerRole.SGSN:
                field = "serving_sgsn"
            elif role == IPAPeerRole.MSC:
                field = "serving_msc"
            elif role == "map_msc":
                field = "serving_msc"
            elif role == "map_vlr":
                field = "serving_vlr"

            old_id = getattr(subscriber, field)
            setattr(subscriber, field, new_id)
            setattr(subscriber, f"{field}_timestamp", datetime.datetime.now(tz=timezone.utc))
            session.commit()
            return old_id

        except Exception as e:
            self.safe_close(session)
            raise ValueError(str(e))


    def update_subscriber_location(self, imsi: str, last_seen_eci=None, last_seen_enodeb_id=None, last_seen_cell_id=None, last_seen_tac=None, last_seen_mcc=None, last_seen_mnc=None, last_location_update_timestamp=None, propagate=True) -> str:
        Session = sessionmaker(bind = self.engine)
        session = Session()

        try:
            result = session.query(SUBSCRIBER).filter_by(imsi=imsi).one()
            try:
                self.logTool.log(service='Database', level='debug', message=f"Updating Subscriber Location for {imsi}", redisClient=self.redisMessaging)
                if last_seen_eci:
                    result.last_seen_eci = last_seen_eci
                if last_seen_enodeb_id:
                    result.last_seen_enodeb_id = last_seen_enodeb_id
                if last_seen_cell_id:
                    result.last_seen_cell_id = last_seen_cell_id
                if last_seen_tac:
                    result.last_seen_tac = last_seen_tac
                if last_seen_mcc:
                    result.last_seen_mcc = last_seen_mcc
                if last_seen_mnc:
                    result.last_seen_mnc = last_seen_mnc
                if last_location_update_timestamp:
                    result.last_location_update_timestamp = last_location_update_timestamp
                session.commit()
                objectData = self.GetObj(SUBSCRIBER, result.subscriber_id)
                self.handleWebhook(objectData, 'PATCH')
            except:
                pass

            if propagate == True:
                if 'HSS' in config['geored'].get('sync_actions', []) and config['geored'].get('enabled', False) == True:
                    self.logTool.log(service='Database', level='debug', message="Propagate Subscriber Location changes to Geographic PyHSS instances", redisClient=self.redisMessaging)
                    self.handleGeored({"imsi": str(imsi), "last_seen_eci": last_seen_eci, "last_seen_enodeb_id": last_seen_enodeb_id,
                                        "last_seen_cell_id": last_seen_cell_id, "last_seen_tac": last_seen_tac, "last_seen_mcc": last_seen_mcc,
                                        "last_seen_mnc": last_seen_mnc, "last_location_update_timestamp": last_location_update_timestamp})
                else:
                    self.logTool.log(service='Database', level='debug', message="Config does not allow sync of IMS events", redisClient=self.redisMessaging)
        except Exception as E:
            self.logTool.log(service='Database', level='error', message="An error occurred, rolling back session: " + str(E), redisClient=self.redisMessaging)
            self.safe_rollback(session)
            raise
        finally:
            self.safe_close(session)

    def Update_Serving_MME(self, imsi, serving_mme, serving_mme_realm=None, serving_mme_peer=None, serving_mme_timestamp=None, propagate=True):
        self.logTool.log(service='Database', level='debug', message="Updating Serving MME for sub " + str(imsi) + " to MME " + str(serving_mme), redisClient=self.redisMessaging)
        Session = sessionmaker(bind = self.engine)
        session = Session()
        try:
            result = session.query(SUBSCRIBER).filter_by(imsi=imsi).one()
            # The CLR to a previous MME is sent by the ULR handler
            # (Diameter.Answer_16777251_316), not here: this method also runs for
            # every geored update and every clear, on every node.
            if type(serving_mme) == str:
                self.logTool.log(service='Database', level='debug', message="Updating serving MME & Timestamp", redisClient=self.redisMessaging)
                result.serving_mme = serving_mme
                try:
                    if serving_mme_timestamp != None and serving_mme_timestamp != 'None':
                        result.serving_mme_timestamp = datetime.strptime(serving_mme_timestamp, '%Y-%m-%dT%H:%M:%SZ')
                        result.serving_mme_timestamp = result.serving_mme_timestamp.replace(tzinfo=timezone.utc)
                        serving_mme_timestamp_string = result.serving_mme_timestamp.strftime('%Y-%m-%dT%H:%M:%SZ')
                    else:
                        result.serving_mme_timestamp = datetime.datetime.now(tz=timezone.utc)
                        serving_mme_timestamp_string = result.serving_mme_timestamp.strftime('%Y-%m-%dT%H:%M:%SZ')
                except Exception as e:
                    result.serving_mme_timestamp = datetime.datetime.now(tz=timezone.utc)
                    serving_mme_timestamp_string = result.serving_mme_timestamp.strftime('%Y-%m-%dT%H:%M:%SZ')
                result.serving_mme_realm = serving_mme_realm
                result.serving_mme_peer = serving_mme_peer
            else:
                #Clear values
                self.logTool.log(service='Database', level='debug', message="Clearing serving MME", redisClient=self.redisMessaging)
                result.serving_mme = None
                result.serving_mme_timestamp = None
                result.serving_mme_realm = None
                result.serving_mme_peer = None
                serving_mme_timestamp_string = datetime.datetime.now(tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

            session.commit()
            objectData = self.GetObj(SUBSCRIBER, result.subscriber_id)
            self.handleWebhook(objectData, 'PATCH')

            #Sync state change with geored
            if propagate == True:
                if 'HSS' in config['geored'].get('sync_actions', []) and config['geored'].get('enabled', False) == True:
                    self.logTool.log(service='Database', level='debug', message="Propagate MME changes to Geographic PyHSS instances", redisClient=self.redisMessaging)
                    self.handleGeored({
                        "imsi": str(imsi), 
                        "serving_mme": result.serving_mme, 
                        "serving_mme_realm": result.serving_mme_realm, 
                        "serving_mme_peer": result.serving_mme_peer,
                        "serving_mme_timestamp": serving_mme_timestamp_string
                        })
                else:
                    self.logTool.log(service='Database', level='debug', message="Config does not allow sync of HSS events", redisClient=self.redisMessaging)
        except Exception as E:
            self.logTool.log(service='Database', level='error', message="Error occurred in Update_Serving_MME: " + str(E), redisClient=self.redisMessaging)
        finally:
            self.safe_close(session)

    def Update_Proxy_CSCF(self, imsi, proxy_cscf, pcscf_realm=None, pcscf_peer=None, pcscf_timestamp=None, pcscf_active_session=None, propagate=True):
        self.logTool.log(service='Database', level='debug', message="Update_Proxy_CSCF for sub " + str(imsi) + " to pcscf " + str(proxy_cscf) + " with realm " + str(pcscf_realm) + " and peer " + str(pcscf_peer) + " for session id " + str(pcscf_active_session), redisClient=self.redisMessaging)
        Session = sessionmaker(bind = self.engine)
        session = Session()

        try:
            result = session.query(IMS_SUBSCRIBER).filter_by(imsi=imsi).one()
            try:
                assert(type(proxy_cscf) == str)
                assert(len(proxy_cscf) > 0)
                self.logTool.log(service='Database', level='debug', message="Setting Proxy CSCF", redisClient=self.redisMessaging)
                #Strip duplicate SIP prefix before storing
                proxy_cscf = proxy_cscf.replace("sip:sip:", "sip:")
                result.pcscf = proxy_cscf
                result.pcscf_active_session = pcscf_active_session
                try:
                    if pcscf_timestamp != None and pcscf_timestamp != 'None':
                        result.pcscf_timestamp = datetime.strptime(pcscf_timestamp, '%Y-%m-%dT%H:%M:%SZ')
                        result.pcscf_timestamp = result.pcscf_timestamp.replace(tzinfo=timezone.utc)
                        pcscf_timestamp_string = result.pcscf_timestamp.strftime('%Y-%m-%dT%H:%M:%SZ')
                    else:
                        result.pcscf_timestamp = datetime.datetime.now(tz=timezone.utc)
                        pcscf_timestamp_string = result.pcscf_timestamp.strftime('%Y-%m-%dT%H:%M:%SZ')
                except Exception as e:
                    result.pcscf_timestamp = datetime.datetime.now(tz=timezone.utc)
                    pcscf_timestamp_string = result.pcscf_timestamp.strftime('%Y-%m-%dT%H:%M:%SZ')
                result.pcscf_realm = pcscf_realm
                result.pcscf_peer = str(pcscf_peer)
            except:
                #Clear values
                self.logTool.log(service='Database', level='debug', message="Clearing Proxy CSCF", redisClient=self.redisMessaging)
                result.pcscf = None
                result.pcscf_timestamp = None
                result.pcscf_realm = None
                result.pcscf_peer = None
                result.pcscf_active_session = None
                pcscf_timestamp_string = datetime.datetime.now(tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

            session.commit()
            objectData = self.GetObj(IMS_SUBSCRIBER, result.ims_subscriber_id)
            self.handleWebhook(objectData, 'PATCH')

            #Sync state change with geored
            if propagate == True:
                if 'IMS' in config['geored']['sync_actions'] and self.georedEnabled == True:
                    self.logTool.log(service='Database', level='debug', message="Propagate IMS changes to Geographic PyHSS instances", redisClient=self.redisMessaging)
                    self.handleGeored({"imsi": str(imsi), "pcscf": result.pcscf, "pcscf_realm": result.pcscf_realm, "pcscf_timestamp": pcscf_timestamp_string, "pcscf_peer": result.pcscf_peer, "pcscf_active_session": pcscf_active_session})
                else:
                    self.logTool.log(service='Database', level='debug', message="Config does not allow sync of IMS events", redisClient=self.redisMessaging)
        except Exception as E:
            self.logTool.log(service='Database', level='error', message="An error occurred, rolling back session: " + str(E), redisClient=self.redisMessaging)
            self.safe_rollback(session)
            raise
        finally:
            self.safe_close(session)

    def Update_Serving_CSCF(self, imsi, serving_cscf, scscf_realm=None, scscf_peer=None, scscf_timestamp=None, propagate=True, scscf_state=None, scscf_restoration_info=RESTORATION_INFO_KEEP):
        """Store or clear the S-CSCF of an IMS subscriber together with its Cx
        registration state.

        scscf_state is IMS_REGISTERED or IMS_UNREGISTERED when an S-CSCF is
        stored (default IMS_REGISTERED); without an S-CSCF the state is
        IMS_NOT_REGISTERED. scscf_timestamp is the time of the change at the
        node that made it and is only passed for a geored update: an update
        older than what this node holds is dropped (last writer wins), since
        updates of different Diameter nodes arrive in no particular order.
        Returns False when the update was dropped for that reason.

        scscf_restoration_info is the hex payload of the SCSCF-Restoration-Info
        AVP to store, None to clear it, or RESTORATION_INFO_KEEP. It is only
        kept while Registered: TS 29.228 6.1.2.1 clears it with every change to
        Unregistered or Not Registered, so it is cleared there whatever is
        passed."""
        self.logTool.log(service='Database', level='debug', message="Update_Serving_CSCF for sub " + str(imsi) + " to SCSCF " + str(serving_cscf) + " with realm " + str(scscf_realm) + " and peer " + str(scscf_peer), redisClient=self.redisMessaging)
        Session = sessionmaker(bind = self.engine)
        session = Session()

        try:
            result = session.query(IMS_SUBSCRIBER).filter_by(imsi=imsi).one()

            change_time = None
            if scscf_timestamp != None and scscf_timestamp != 'None':
                try:
                    change_time = datetime.datetime.strptime(scscf_timestamp, '%Y-%m-%dT%H:%M:%SZ')
                except Exception as e:
                    self.logTool.log(service='Database', level='debug', message="Update_Serving_CSCF: unusable scscf_timestamp " + str(scscf_timestamp) + ": " + str(e), redisClient=self.redisMessaging)
            if change_time is not None and result.scscf_timestamp is not None \
                    and change_time < result.scscf_timestamp.replace(tzinfo=None):
                self.logTool.log(service='Database', level='info', message="Update_Serving_CSCF for sub " + str(imsi) + ": dropping update of " + str(scscf_timestamp) + ", local state is newer (" + str(result.scscf_timestamp) + ")", redisClient=self.redisMessaging)
                return False
            if change_time is None:
                # Stored without microseconds: the geored message carries whole
                # seconds, and the comparison above must see the same value on
                # every node.
                change_time = datetime.datetime.now(tz=timezone.utc).replace(tzinfo=None, microsecond=0)
            scscf_timestamp_string = change_time.strftime('%Y-%m-%dT%H:%M:%SZ')

            if type(serving_cscf) == str and len(serving_cscf) > 0:
                self.logTool.log(service='Database', level='debug', message="Setting serving CSCF", redisClient=self.redisMessaging)
                #Strip duplicate SIP prefix before storing
                serving_cscf = serving_cscf.replace("sip:sip:", "sip:")
                result.scscf = serving_cscf
                result.scscf_realm = scscf_realm
                result.scscf_peer = str(scscf_peer)
                result.scscf_state = IMS_UNREGISTERED if scscf_state == IMS_UNREGISTERED else IMS_REGISTERED
                if result.scscf_state == IMS_UNREGISTERED:
                    result.scscf_restoration_info = None
                elif scscf_restoration_info is not RESTORATION_INFO_KEEP:
                    result.scscf_restoration_info = scscf_restoration_info or None
            else:
                #Clear values
                self.logTool.log(service='Database', level='debug', message="Clearing serving CSCF", redisClient=self.redisMessaging)
                result.scscf = None
                result.scscf_realm = None
                result.scscf_peer = None
                result.scscf_state = IMS_NOT_REGISTERED
                result.scscf_restoration_info = None
            # Kept when the S-CSCF is cleared: it is the time of the last state
            # change, which the geored ordering above depends on.
            result.scscf_timestamp = change_time

            session.commit()
            objectData = self.GetObj(IMS_SUBSCRIBER, result.ims_subscriber_id)
            self.handleWebhook(objectData, 'PATCH')

            #Sync state change with geored
            if propagate == True:
                if 'IMS' in config['geored']['sync_actions'] and self.georedEnabled == True:
                    self.logTool.log(service='Database', level='debug', message="Propagate IMS changes to Geographic PyHSS instances", redisClient=self.redisMessaging)
                    self.handleGeored({"imsi": str(imsi), "scscf": result.scscf, "scscf_realm": result.scscf_realm, "scscf_timestamp": scscf_timestamp_string, "scscf_peer": result.scscf_peer, "scscf_state": result.scscf_state, "scscf_restoration_info": result.scscf_restoration_info})
                else:
                    self.logTool.log(service='Database', level='debug', message="Config does not allow sync of IMS events", redisClient=self.redisMessaging)
            return True
        except Exception as E:
            self.logTool.log(service='Database', level='error', message="An error occurred, rolling back session: " + str(E), redisClient=self.redisMessaging)
            self.safe_rollback(session)
            raise
        finally:
            self.safe_close(session)

    def Get_Stale_Serving_APN_Ids(self, subscriber_routing) -> list:
        """
        Returns the ids of the SERVING_APNs that hold the given subscriber_routing (IP Address), or none at all.
        The database selects them: this runs for every PDN session that is set up, and loading the whole
        table here made the cost of one session grow with the number of sessions that exist.
        """
        Session = sessionmaker(bind=self.engine)
        session = Session()
        try:
            rows = session.query(SERVING_APN.serving_apn_id).filter(
                sqlalchemy.or_(SERVING_APN.subscriber_routing == subscriber_routing,
                               SERVING_APN.subscriber_routing == None,
                               SERVING_APN.subscriber_routing == '')).all()
            return [row[0] for row in rows]
        finally:
            self.safe_close(session)

    def Update_Serving_APN(self, imsi, apn, pcrf_session_id, serving_pgw, subscriber_routing, serving_pgw_realm=None, serving_pgw_peer=None, serving_pgw_timestamp=None, propagate=True):
        """
        (1). A given UE should only ever have one IP per PDN connection.
        (2). If a UE has no active PDN connections, it's treated as no longer being served and associated data is removed from the SERVING_APN object.

        Given the above, the following logic is performed:

          - The matching SUBSCRIBER object is found for the given imsi.
            - If the SUBSCRIBER isn't found for the given IMSI, no further operations are performed.

          - All SERVING_APNs are retrieved from the database.
          - If the provided subscriber_routing(IP Address) matches any of the existing SERVING_APNs, the existing SERVING_APN is deleted (1).
            - If the stored subscriber_routing is False or equivalent, the SERVING_APN is also deleted.
            - This prevents duplicates from existing in the database, which may occur from UEs that detach where signalling was never provided.

          - The SERVING_APN is updated with the provided information, or deleted if serving_pgw is None.
        """

        self.logTool.log(service='Database', level='debug', message="Called Update_Serving_APN() for imsi " + str(imsi) + " with APN " + str(apn), redisClient=self.redisMessaging)
        self.logTool.log(service='Database', level='debug', message="PCRF Session ID " + str(pcrf_session_id) + " and serving PGW " + str(serving_pgw) + " and subscriber routing " + str(subscriber_routing), redisClient=self.redisMessaging)
        self.logTool.log(service='Database', level='debug', message="Serving PGW Realm is: " + str(serving_pgw_realm) + " and peer is: " + str(serving_pgw_peer), redisClient=self.redisMessaging)
        self.logTool.log(service='Database', level='debug', message="subscriber_routing: " + str(subscriber_routing), redisClient=self.redisMessaging)

        """
        The matching SUBSCRIBER object is found for the given imsi.
        """
        subscriber_details = self.Get_Subscriber(imsi=str(imsi))
        if not subscriber_details:
            self.logTool.log(service='Database', level='warning', message=f"Subscriber not found for IMSI: {imsi}", redisClient=self.redisMessaging)
            return None
        subscriber_id = subscriber_details['subscriber_id']

        """
        All SERVING_APNs are retrieved from the database.
        """
        try:
            if serving_pgw and subscriber_routing:
                """
                If the provided subscriber_routing(IP Address) matches any of the existing SERVING_APNs, the existing SERVING_APN is deleted (1).
                If the stored subscriber_routing is False or equivalent, the SERVING_APN is also deleted.
                """
                for servingApnId in self.Get_Stale_Serving_APN_Ids(subscriber_routing):
                    self.DeleteObj(SERVING_APN, int(servingApnId), True)
        except Exception as e:
            self.logTool.log(service='Database', level='warning', message=f"Error handling subscriber_routing duplicate check: {traceback.format_exc()}", redisClient=self.redisMessaging)

        """
        The SERVING_APN is updated with the provided information, or deleted if serving_pgw is None.
        """
        
        #Split the APN list into a list
        apn_list = subscriber_details['apn_list'].split(',')
        self.logTool.log(service='Database', level='debug', message="Current APN List: " + str(apn_list), redisClient=self.redisMessaging)
        #Remove the default APN from the list
        try:
            apn_list.remove(str(subscriber_details['default_apn']))
        except:
            self.logTool.log(service='Database', level='debug', message="Failed to remove default APN (" + str(subscriber_details['default_apn']) + " from APN List", redisClient=self.redisMessaging)
            pass
        #Add default APN in first position
        apn_list.insert(0, str(subscriber_details['default_apn']))

        #Get APN ID from APN
        for apn_id in apn_list:
            #Get each APN in List
            apn_data = self.Get_APN(apn_id)
            self.logTool.log(service='Database', level='debug', message=apn_data, redisClient=self.redisMessaging)
            if str(apn_data['apn']).lower() == str(apn).lower():
                self.logTool.log(service='Database', level='debug', message="Matched named APN " + str(apn_data['apn']) + " with APN ID " + str(apn_id), redisClient=self.redisMessaging)
                break
        self.logTool.log(service='Database', level='debug', message="APN ID is " + str(apn_id), redisClient=self.redisMessaging)

        try:
            if serving_pgw_timestamp != None and serving_pgw_timestamp != 'None':
                # datetime is the module here: datetime.strptime raised, and
                # every pushed row got the time of its arrival instead of the
                # attach time, which the serving APN catch-up compares (helm KI-310).
                serving_pgw_timestamp = datetime.datetime.strptime(str(serving_pgw_timestamp), '%Y-%m-%dT%H:%M:%SZ')
                serving_pgw_timestamp = serving_pgw_timestamp.replace(tzinfo=timezone.utc)
                serving_pgw_timestamp_string = serving_pgw_timestamp.strftime('%Y-%m-%dT%H:%M:%SZ')
            else:
                serving_pgw_timestamp = datetime.datetime.now(tz=timezone.utc)
                serving_pgw_timestamp_string = serving_pgw_timestamp.strftime('%Y-%m-%dT%H:%M:%SZ')
        except Exception as e:
            serving_pgw_timestamp = datetime.datetime.now(tz=timezone.utc)
            serving_pgw_timestamp_string = serving_pgw_timestamp.strftime('%Y-%m-%dT%H:%M:%SZ')
        serving_pgw_realm = serving_pgw_realm
        serving_pgw_peer = serving_pgw_peer

        json_data = {
            'apn' : apn_id,
            'subscriber_id' : subscriber_id,
            'pcrf_session_id' : str(pcrf_session_id),
            'serving_pgw' : str(serving_pgw),
            'serving_pgw_realm' : str(serving_pgw_realm),
            'serving_pgw_peer' : str(serving_pgw_peer),
            'serving_pgw_timestamp' : serving_pgw_timestamp,
            'subscriber_routing' : str(subscriber_routing)
        }

        if serving_pgw is None:
            try:
                ServingAPN = self.Get_Serving_APN(subscriber_id=subscriber_id, apn_id=apn_id)
                self.logTool.log(service='Database', level='debug', message="Clearing PCRF session ID on serving_apn_id: " + str(ServingAPN['serving_apn_id']), redisClient=self.redisMessaging)
                objectData = self.GetObj(SERVING_APN, ServingAPN['serving_apn_id'])
                self.handleWebhook(objectData, 'DELETE')
                self.DeleteObj(SERVING_APN, ServingAPN['serving_apn_id'], True)
            except Exception as e:
                self.logTool.log(service='Database', level='debug', message=f"Error when trying to delete serving_apn id: {apn_id}", redisClient=self.redisMessaging)
        else:
            try:
            #Check if already a serving APN on record
                self.logTool.log(service='Database', level='debug', message="Checking to see if subscriber id " + str(subscriber_id) + " already has an active PCRF profile on APN id " + str(apn_id), redisClient=self.redisMessaging)
                ServingAPN = self.Get_Serving_APN(subscriber_id=subscriber_id, apn_id=apn_id)
                self.logTool.log(service='Database', level='debug', message="Existing Serving APN ID on record, updating", redisClient=self.redisMessaging)
                try:
                    assert(type(serving_pgw) == str)
                    assert(len(serving_pgw) > 0)
                    assert("None" not in serving_pgw)
                    
                    if ServingAPN and ((subscriber_routing == "None") or (subscriber_routing == "") or (subscriber_routing == "Failed to Decode / Get UE IP") or (subscriber_routing == None)):
                        json_data['subscriber_routing'] = ServingAPN['subscriber_routing']
                        self.logTool.log(service='Database', level='debug', message="Using existing subscriber routing from Serving APN", redisClient=self.redisMessaging)

                    self.UpdateObj(SERVING_APN, json_data, ServingAPN['serving_apn_id'], True)
                    objectData = self.GetObj(SERVING_APN, ServingAPN['serving_apn_id'])
                    self.handleWebhook(objectData, 'PATCH')
                except:
                    self.logTool.log(service='Database', level='debug', message="Clearing PCRF session ID on serving_apn_id: " + str(ServingAPN['serving_apn_id']), redisClient=self.redisMessaging)
                    objectData = self.GetObj(SERVING_APN, ServingAPN['serving_apn_id'])
                    self.handleWebhook(objectData, 'DELETE')
                    self.DeleteObj(SERVING_APN, ServingAPN['serving_apn_id'], True)
            except Exception as E:
                self.logTool.log(service='Database', level='debug', message="Failed to update existing APN " + str(E), redisClient=self.redisMessaging)
                #Create if does not exist
                self.CreateObj(SERVING_APN, json_data, True)
                ServingAPN = self.Get_Serving_APN(subscriber_id=subscriber_id, apn_id=apn_id)
                objectData = self.GetObj(SERVING_APN, ServingAPN['serving_apn_id'])
                self.handleWebhook(objectData, 'PUT')

        #Sync state change with geored
        if propagate == True:
            try:
                if 'PCRF' in config['geored']['sync_actions'] and self.georedEnabled == True:
                    self.logTool.log(service='Database', level='debug', message="Propagate PCRF changes to Geographic PyHSS instances", redisClient=self.redisMessaging)
                    self.handleGeored({"imsi": str(imsi),
                                    'serving_apn' : apn,
                                    'pcrf_session_id': pcrf_session_id,
                                    'serving_pgw': serving_pgw,
                                    'serving_pgw_realm': serving_pgw_realm,
                                    'serving_pgw_peer': serving_pgw_peer,
                                    'serving_pgw_timestamp': serving_pgw_timestamp_string,
                                    'subscriber_routing': subscriber_routing
                                    })
                else:
                    self.logTool.log(service='Database', level='debug', message="Config does not allow sync of PCRF events", redisClient=self.redisMessaging)
            except Exception as E:
                self.logTool.log(service='Database', level='debug', message="Nothing synced to Geographic PyHSS instances for event PCRF", redisClient=self.redisMessaging)

            return

    def Get_Serving_APN(self, subscriber_id, apn_id):
        self.logTool.log(service='Database', level='debug', message="Getting Serving APN " + str(apn_id) + " with subscriber_id " + str(subscriber_id), redisClient=self.redisMessaging)
        Session = sessionmaker(bind = self.engine)
        session = Session()
        result = None

        try:
            result = session.query(SERVING_APN).filter_by(subscriber_id=subscriber_id, apn=apn_id).first()
        except Exception as E:
            self.logTool.log(service='Database', level='debug', message=E, redisClient=self.redisMessaging)
            self.safe_close(session)
            raise ValueError(E)
        if result is None:
            self.logTool.log(service='Database', level='debug', message="No matching SERVING_APN found for subscriber_id " + str(subscriber_id) + " and apn_id " + str(apn_id), redisClient=self.redisMessaging)
            self.safe_close(session)
            return None        
        result = result.__dict__
        result.pop('_sa_instance_state')
        
        self.safe_close(session)
        return result   

    def Get_Serving_APN_Rows(self, imsi=None, page=0, page_size=2000) -> list:
        """The serving APN rows in the form a geored push carries them (IMSI
        and APN name instead of the local ids), for the catch-up between
        Diameter nodes (serving_apn_sync, helm KI-310)."""
        Session = sessionmaker(bind=self.engine)
        session = Session()
        try:
            query = (session.query(SERVING_APN, SUBSCRIBER.imsi, APN.apn)
                     .join(SUBSCRIBER, SERVING_APN.subscriber_id == SUBSCRIBER.subscriber_id)
                     .join(APN, SERVING_APN.apn == APN.apn_id))
            if imsi:
                query = query.filter(SUBSCRIBER.imsi == str(imsi))
            query = query.order_by(SERVING_APN.serving_apn_id).offset(int(page) * int(page_size)).limit(int(page_size))
            rows = []
            for serving, subscriberImsi, apnName in query.all():
                when = serving.serving_pgw_timestamp
                rows.append({
                    'imsi': str(subscriberImsi),
                    'serving_apn': apnName,
                    'pcrf_session_id': serving.pcrf_session_id,
                    'serving_pgw': serving.serving_pgw,
                    'serving_pgw_realm': serving.serving_pgw_realm,
                    'serving_pgw_peer': serving.serving_pgw_peer,
                    'serving_pgw_timestamp': when.strftime('%Y-%m-%dT%H:%M:%SZ') if when else None,
                    'subscriber_routing': serving.subscriber_routing,
                })
            return rows
        finally:
            self.safe_close(session)

    def Get_Serving_APNs(self, subscriber_id: int) -> dict:
        """
        Returns all a dictionary containing all APNs that a subscriber is configured for (subscriber/apn_list), 
        with active sessions being a populated dictionary, and inactive sessions being an empty dictionary.
        """
        self.logTool.log(service='Database', level='debug', message=f"Getting Serving APNs for subscriber_id: {subscriber_id}", redisClient=self.redisMessaging)
        Session = sessionmaker(bind = self.engine)
        session = Session()
        apnDict = {'apns': {}}

        try:
            subscriber = self.Get_Subscriber(subscriber_id=subscriber_id)
        except:
            self.logTool.log(service='Database', level='debug', message=f"Unable to get subscriber with ID: {subscriber_id}: {traceback.format_exc()} ", redisClient=self.redisMessaging)
            return apnDict
        
        apnList = subscriber.get('apn_list', []).split(',')
        for apnId in apnList:
            try:
                apnData = self.Get_APN(apnId)
                apnName = apnData.get('apn', 'Unknown')
                try:
                    servingApn = self.Sanitize_Datetime(self.Get_Serving_APN(subscriber_id=subscriber_id, apn_id=apnId))
                    self.logTool.log(service='Database', level='debug', message=f"Got serving APN: {servingApn}", redisClient=self.redisMessaging)
                    if len(servingApn) > 0:
                        apnDict['apns'][apnName] = servingApn
                    else:
                        apnDict['apns'][apnName] = {}
                except Exception as e:
                    apnDict['apns'][apnName] = {}
                    continue
            except Exception as E:
                self.logTool.log(service='Database', level='debug', message=f"Error getting apn for subscriber id: {subscriber_id}: {traceback.format_exc()} ", redisClient=self.redisMessaging)
        
        self.logTool.log(service='Database', level='debug', message=f"Returning: {apnDict}", redisClient=self.redisMessaging)

        return apnDict

    def Get_Serving_APN_By_IP(self, subscriberIp):
        Session = sessionmaker(bind = self.engine)
        session = Session()

        try:
            result = session.query(SERVING_APN).filter_by(subscriber_routing=subscriberIp).first()
        except Exception as E:
            self.logTool.log(service='Database', level='debug', message=E, redisClient=self.redisMessaging)
            self.safe_close(session)
            raise ValueError(E)
        result = result.__dict__
        result.pop('_sa_instance_state')
        
        self.safe_close(session)
        return result   

    # Rx AF (signalling-bearer) subscriptions are stored in Redis by the
    # Diameter class (rx_store/remove/get_af_subscription); the legacy
    # serving_apn.af_subscriptions column is retained but unused.

    def Get_Charging_Rule(self, charging_rule_id):
        self.logTool.log(service='Database', level='debug', message="Called Get_Charging_Rule() for  charging_rule_id " + str(charging_rule_id), redisClient=self.redisMessaging)
        Session = sessionmaker(bind = self.engine)
        session = Session()
        #Get base Rule
        ChargingRule = self.GetObj(CHARGING_RULE, charging_rule_id)
        ChargingRule['tft'] = []
        #Get TFTs
        try:
            results = session.query(TFT).filter_by(tft_group_id=ChargingRule['tft_group_id'])
            for result in results:
                result = result.__dict__
                result.pop('_sa_instance_state')
                ChargingRule['tft'].append(result)
        except Exception as E:
            self.safe_close(session)
            raise ValueError(E)
        self.safe_close(session)
        return ChargingRule

    def Get_Charging_Rules(self, imsi, apn):
        self.logTool.log(service='Database', level='debug', message="Called Get_Charging_Rules() for IMSI " + str(imsi) + " and APN " + str(apn), redisClient=self.redisMessaging)
        #Get Subscriber ID from IMSI
        subscriber_details = self.Get_Subscriber(imsi=str(imsi))

        #Split the APN list into a list
        apn_list = subscriber_details['apn_list'].split(',')
        self.logTool.log(service='Database', level='debug', message="Current APN List: " + str(apn_list), redisClient=self.redisMessaging)
        #Remove the default APN from the list
        try:
            apn_list.remove(str(subscriber_details['default_apn']))
        except:
            self.logTool.log(service='Database', level='debug', message="Failed to remove default APN (" + str(subscriber_details['default_apn']) + " from APN List", redisClient=self.redisMessaging)
            pass
        #Add default APN in first position
        apn_list.insert(0, str(subscriber_details['default_apn']))

        #Get APN ID from APN
        for apn_id in apn_list:
            self.logTool.log(service='Database', level='debug', message="Getting APN ID " + str(apn_id) + " to see if it matches APN " + str(apn), redisClient=self.redisMessaging)
            #Get each APN in List
            apn_data = self.Get_APN(apn_id)
            self.logTool.log(service='Database', level='debug', message=apn_data, redisClient=self.redisMessaging)
            if str(apn_data['apn']).lower() == str(apn).lower():
                self.logTool.log(service='Database', level='debug', message="Matched named APN " + str(apn_data['apn']) + " with APN ID " + str(apn_id), redisClient=self.redisMessaging)

                self.logTool.log(service='Database', level='debug', message="Getting charging rule list from " + str(apn_data['charging_rule_list']), redisClient=self.redisMessaging)
                ChargingRule = {}
                ChargingRule['charging_rule_list'] = str(apn_data['charging_rule_list']).split(',')
                ChargingRule['apn_data'] = apn_data

                #Get Charging Rules list
                if not apn_data['charging_rule_list'] or apn_data['charging_rule_list'].strip() == '':
                    self.logTool.log(service='Database', level='debug', message="No Charging Rule associated with this APN", redisClient=self.redisMessaging)
                    ChargingRule['charging_rules'] = None
                    return ChargingRule

                self.logTool.log(service='Database', level='debug', message="ChargingRule['charging_rule_list'] is: " + str(ChargingRule['charging_rule_list']), redisClient=self.redisMessaging)
                #Empty dict for the Charging Rules to go into
                ChargingRule['charging_rules'] = []
                #Add each of the Charging Rules for the APN
                for individual_charging_rule in ChargingRule['charging_rule_list']:
                    self.logTool.log(service='Database', level='debug', message="Getting Charging rule " + str(individual_charging_rule), redisClient=self.redisMessaging)
                    individual_charging_rule_complete = self.Get_Charging_Rule(individual_charging_rule)
                    self.logTool.log(service='Database', level='debug', message="Got individual_charging_rule_complete: " + str(individual_charging_rule_complete), redisClient=self.redisMessaging)
                    ChargingRule['charging_rules'].append(individual_charging_rule_complete)
                self.logTool.log(service='Database', level='debug', message="Completed Get_Charging_Rules()", redisClient=self.redisMessaging)
                self.logTool.log(service='Database', level='debug', message=ChargingRule, redisClient=self.redisMessaging)
                return ChargingRule

    def Get_UE_by_IP(self, subscriber_routing):   
        self.logTool.log(service='Database', level='debug', message="Called Get_UE_by_IP() for IP " + str(subscriber_routing), redisClient=self.redisMessaging)

        Session = sessionmaker(bind = self.engine)
        session = Session()
        
        try:
            result = session.query(SERVING_APN).filter_by(subscriber_routing=subscriber_routing).one()
        except Exception as E:
            self.safe_close(session)
            raise ValueError(E)
        result = result.__dict__
        result.pop('_sa_instance_state')
        self.safe_close(session)
        result = self.Sanitize_Datetime(result)
        return result

    def Get_IMS_Subscriber_By_Session_Id(self, sessionId):   
        self.logTool.log(service='Database', level='debug', message="Called Get_IMS_Subscriber_By_Session_Id() for Session " + str(sessionId), redisClient=self.redisMessaging)

        Session = sessionmaker(bind = self.engine)
        session = Session()    
        
        try:
            result = session.query(IMS_SUBSCRIBER).filter_by(pcscf_active_session=sessionId).one()
        except Exception as E:
            self.safe_close(session)
            raise ValueError(E)
        result = result.__dict__
        result.pop('_sa_instance_state')
        self.safe_close(session)
        result = self.Sanitize_Datetime(result)
        return result

    def Get_Emergency_Subscriber(self, emergencySubscriberId: int=None, subscriberIp: str=None, gxSessionId: str=None, rxSessionId: str=None, imsi: str=None, **kwargs) -> dict:
        self.logTool.log(service='Database', level='debug', message=f"[database.py] [Get_Emergency_Subscriber] Getting Emergency_Subscriber", redisClient=self.redisMessaging)
        Session = sessionmaker(bind = self.engine)
        session = Session()

        result = None

        try:
            while not result:
                if imsi and not result:
                    result = session.query(EMERGENCY_SUBSCRIBER).filter_by(imsi=imsi).first()
                    if result:
                        self.logTool.log(service='Database', level='debug', message=f"[database.py] [Get_Emergency_Subscriber] Matched emergency subscriber on IMSI: {imsi}", redisClient=self.redisMessaging)
                        break
                if emergencySubscriberId and not result:
                    result = session.query(EMERGENCY_SUBSCRIBER).filter_by(emergency_subscriber_id=emergencySubscriberId).first()
                    if result:
                        self.logTool.log(service='Database', level='debug', message=f"[database.py] [Get_Emergency_Subscriber] Matched emergency subscriber on IMSI: {imsi}", redisClient=self.redisMessaging)
                        break
                if subscriberIp and not result:
                    result = session.query(EMERGENCY_SUBSCRIBER).filter_by(ip=subscriberIp).first()
                    if result:
                        self.logTool.log(service='Database', level='debug', message=f"[database.py] [Get_Emergency_Subscriber] Matched emergency subscriber on IMSI: {imsi}", redisClient=self.redisMessaging)
                        break
                if gxSessionId and not result:
                    result = session.query(EMERGENCY_SUBSCRIBER).filter_by(serving_pgw=gxSessionId).first()
                    if result:
                        self.logTool.log(service='Database', level='debug', message=f"[database.py] [Get_Emergency_Subscriber] Matched emergency subscriber on IMSI: {imsi}", redisClient=self.redisMessaging)
                        break
                if rxSessionId and not result:
                    result = session.query(EMERGENCY_SUBSCRIBER).filter_by(serving_pcscf=rxSessionId).first()
                    if result:
                        self.logTool.log(service='Database', level='debug', message=f"[database.py] [Get_Emergency_Subscriber] Matched emergency subscriber on IMSI: {imsi}", redisClient=self.redisMessaging)
                        break
                break

            if not result:
                self.logTool.log(service='Database', level='debug', message=f"[database.py] [Get_Emergency_Subscriber] No match for emergency subscriber on IMSI: {imsi} / Subscriber IP: {subscriberIp} / gxSessionId: {gxSessionId} / rxSessionId: {rxSessionId}", redisClient=self.redisMessaging)
                self.safe_close(session)
                return None
            result = result.__dict__
            result.pop('_sa_instance_state')
            self.safe_close(session)
            return result
        
        except Exception as E:
            self.logTool.log(service='Database', level='error', message=f"[database.py] [Get_Emergency_Subscriber] Error getting emergency subscriber: {traceback.format_exc()}", redisClient=self.redisMessaging)
            self.safe_close(session)
            return None

    def Update_Emergency_Subscriber(self, emergencySubscriberId: int=None, subscriberIp: str=None, gxSessionId: str=None, rxSessionId: str=None, imsi: str=None, subscriberData: dict={}, propagate: bool=True) -> dict:
        """
        First, get at most one emergency subscriber.
        Try and match on IMSI first (To detect an updated IP for an existing record),
        If IMSI is None or no result was found, then try with a combination of all of the arguments.
        Then update all data with the provided subscriberData, and push to geored.
        """
        Session = sessionmaker(bind = self.engine)
        session = Session()

        result = None

        """
        We need to check for duplicate IPs, in case the old entries haven't been flushed automatically.
        """

        try:
            all_subscribers_matching_ip = session.query(EMERGENCY_SUBSCRIBER).filter_by(ip=subscriberIp)
            if len(all_subscribers_matching_ip) > 1:
                most_recent_timestamp = 0
                most_recent_emergency_subscriber_id = None
                for matching_subscriber in all_subscribers_matching_ip:
                    if int(matching_subscriber.serving_pgw_timestamp) > most_recent_timestamp:
                        most_recent_timestamp = int(matching_subscriber.serving_pgw_timestamp)
                        most_recent_emergency_subscriber_id = int(matching_subscriber.emergency_subscriber_id)
                for matching_subscriber in all_subscribers_matching_ip:
                    if int(matching_subscriber.emergency_subscriber_id) != most_recent_emergency_subscriber_id:
                        self.Delete_Emergency_Subscriber(emergencySubscriberId=int(matching_subscriber.emergency_subscriber_id))
        except:
            self.logTool.log(service='Database', level='error', message=f"[database.py] [Update_Emergency_Subscriber] Duplicate IP detection failed: {traceback.format_exc()}", redisClient=self.redisMessaging)

        while not result:
            if imsi and not result:
                result = session.query(EMERGENCY_SUBSCRIBER).filter_by(imsi=imsi).first()
                self.logTool.log(service='Database', level='debug', message=f"[database.py] [Update_Emergency_Subscriber] Matched emergency subscriber on IMSI: {imsi}", redisClient=self.redisMessaging)
                break
            if emergencySubscriberId and not result:
                result = session.query(EMERGENCY_SUBSCRIBER).filter_by(emergency_subscriber_id=emergencySubscriberId).first()
                self.logTool.log(service='Database', level='debug', message=f"[database.py] [Update_Emergency_Subscriber] Matched emergency subscriber on emergency_subscriber_id: {emergencySubscriberId}", redisClient=self.redisMessaging)
                break
            if subscriberIp and not result:
                result = session.query(EMERGENCY_SUBSCRIBER).filter_by(ip=subscriberIp).first()
                self.logTool.log(service='Database', level='debug', message=f"[database.py] [Update_Emergency_Subscriber] Matched emergency subscriber on IP: {subscriberIp}", redisClient=self.redisMessaging)
                break
            if gxSessionId and not result:
                result = session.query(EMERGENCY_SUBSCRIBER).filter_by(serving_pgw=gxSessionId).first()
                self.logTool.log(service='Database', level='debug', message=f"[database.py] [Update_Emergency_Subscriber] Matched emergency subscriber on Gx Session ID: {gxSessionId}", redisClient=self.redisMessaging)
                break
            if rxSessionId and not result:
                result = session.query(EMERGENCY_SUBSCRIBER).filter_by(serving_pcscf=rxSessionId).first()
                self.logTool.log(service='Database', level='debug', message=f"[database.py] [Update_Emergency_Subscriber] Matched emergency subscriber on Rx Session ID: {rxSessionId}", redisClient=self.redisMessaging)
                break
            break


        """
        If we havent matched in on any entries at this point, create a new emergency subscriber.
        """
        if not result:
            result = EMERGENCY_SUBSCRIBER()
            session.add(result)

        result.imsi = subscriberData.get('imsi')
        result.serving_pgw = subscriberData.get('servingPgw')
        result.serving_pgw_timestamp = subscriberData.get('requestTime')
        result.serving_pcscf = subscriberData.get('servingPcscf')
        result.serving_pcscf_timestamp = subscriberData.get('aarRequestTime')
        result.gx_origin_realm = subscriberData.get('gxOriginRealm')
        result.gx_origin_host = subscriberData.get('gxOriginHost')
        result.rat_type = subscriberData.get('ratType')
        result.ip = subscriberData.get('ip')
        result.access_network_gateway_address = subscriberData.get('accessNetworkGatewayAddress')
        result.access_network_charging_address = subscriberData.get('accessNetworkChargingAddress')

        try:
            session.commit()
            emergencySubscriberId = result.emergency_subscriber_id
            if propagate:
                self.handleGeored({ "emergency_subscriber_id": int(emergencySubscriberId),
                                    "emergency_subscriber_imsi": subscriberData.get('imsi'),
                                    "emergency_subscriber_serving_pgw": subscriberData.get('servingPgw'), 
                                    "emergency_subscriber_serving_pgw_timestamp": subscriberData.get('requestTime'), 
                                    "emergency_subscriber_serving_pcscf": subscriberData.get('servingPcscf'), 
                                    "emergency_subscriber_serving_pcscf_timestamp": subscriberData.get('aarRequestTime'), 
                                    "emergency_subscriber_gx_origin_realm":  subscriberData.get('gxOriginRealm'),
                                    "emergency_subscriber_gx_origin_host": subscriberData.get('gxOriginHost'),
                                    "emergency_subscriber_rat_type": subscriberData.get('ratType'),
                                    "emergency_subscriber_ip": subscriberData.get('ip'),
                                    "emergency_subscriber_access_network_gateway_address": subscriberData.get('accessNetworkGatewayAddress'),
                                    "emergency_subscriber_access_network_charging_address": subscriberData.get('accessNetworkChargingAddress'),
                                    })

        except Exception as E:
            self.safe_close(session)
            self.logTool.log(service='Database', level='error', message=f"[database.py] [Update_Emergency_Subscriber] Error updating emergency subscriber: {traceback.format_exc()}", redisClient=self.redisMessaging)
            return None
        result = result.__dict__
        result.pop('_sa_instance_state')
        self.safe_close(session)
        return result

    def Delete_Emergency_Subscriber(self, emergencySubscriberId: int=None, subscriberIp: str=None, gxSessionId: str=None, rxSessionId: str=None, imsi: str=None, subscriberData: dict={}, propagate: bool=True) -> bool:
        """
        First, get at most one emergency subscriber matching the provided identifiers.
        Then delete the emergency subscriber, and push to geored.
        """
        Session = sessionmaker(bind = self.engine)
        session = Session()

        result = None

        while not result:
            if imsi and not result:
                result = session.query(EMERGENCY_SUBSCRIBER).filter_by(imsi=imsi).first()
                self.logTool.log(service='Database', level='debug', message=f"[database.py] [Delete_Emergency_Subscriber] Matched emergency subscriber on IMSI: {imsi}", redisClient=self.redisMessaging)
                break
            if emergencySubscriberId and not result:
                result = session.query(EMERGENCY_SUBSCRIBER).filter_by(emergency_subscriber_id=emergencySubscriberId).first()
                self.logTool.log(service='Database', level='debug', message=f"[database.py] [Delete_Emergency_Subscriber] Matched emergency subscriber on emergency_subscriber_id: {emergencySubscriberId}", redisClient=self.redisMessaging)
                break
            if subscriberIp and not result:
                result = session.query(EMERGENCY_SUBSCRIBER).filter_by(ip=subscriberIp).first()
                self.logTool.log(service='Database', level='debug', message=f"[database.py] [Delete_Emergency_Subscriber] Matched emergency subscriber on IP: {subscriberIp}", redisClient=self.redisMessaging)
                break
            if gxSessionId and not result:
                self.logTool.log(service='Database', level='debug', message=f"[database.py] [Delete_Emergency_Subscriber] Matched emergency subscriber on Gx Session ID: {gxSessionId}", redisClient=self.redisMessaging)
                result = session.query(EMERGENCY_SUBSCRIBER).filter_by(serving_pgw=gxSessionId).first()
                break
            if rxSessionId and not result:
                result = session.query(EMERGENCY_SUBSCRIBER).filter_by(serving_pcscf=rxSessionId).first()
                self.logTool.log(service='Database', level='debug', message=f"[database.py] [Delete_Emergency_Subscriber] Matched emergency subscriber on Rx Session ID: {rxSessionId}", redisClient=self.redisMessaging)
                break
            break

        if not result:
            self.safe_close(session)
            return True
        
        try:
            emergencySubscriberId = result.emergency_subscriber_id
            session.delete(result)
            session.commit()
            result = result.__dict__
            if propagate:
                self.handleGeored({
                                    "emergency_subscriber_imsi": result.get('imsi'),
                                    "emergency_subscriber_ip": result.get('ip'),
                                    "emergency_subscriber_delete": True,
                                })
            self.safe_close(session)
            return True
        except Exception as E:
            self.safe_close(session)
            self.logTool.log(service='Database', level='error', message=f"[database.py] [Delete_Emergency_Subscriber] Error deleting emergency subscriber: {traceback.format_exc()}", redisClient=self.redisMessaging)
            return False

    def Store_IMSI_IMEI_Binding(self, imsi, imei, match_response_code, propagate=True):
        #IMSI           14-15 Digits
        #IMEI           15 Digits
        #IMEI-SV        2 Digits
        self.logTool.log(service='Database', level='debug', message=f"[database.py] [Store_IMSI_IMEI_Binding] Received IMSI: {imsi}, IMEI: {imei}, Match Response Code: {match_response_code}", redisClient=self.redisMessaging)
        if not self.imsiImeiLogging:
            self.logTool.log(service='Database', level='debug', message="[database.py] [Store_IMSI_IMEI_Binding] IMSI IMEI Logging disabled, skipping storing binding.", redisClient=self.redisMessaging)
            return
        #Concat IMEI + IMSI
        imsi_imei = str(imsi) + "," + str(imei)
        Session = sessionmaker(bind = self.engine)
        session = Session()

        try:
            aucSearchResult = session.query(AUC).filter_by(imsi=imsi).one()
        except Exception as e:
            if not self.eirStoreOffnetImsi:
                self.logTool.log(service='Database', level='debug', message=f"[database.py] [Store_IMSI_IMEI_Binding] IMSI not present in AUC, not adding to EIR", redisClient=self.redisMessaging)   
                self.safe_close(session)
                return
        try:
            imsiImeiResult = session.query(IMSI_IMEI_HISTORY).filter_by(imsi_imei=imsi_imei).one()
            if imsiImeiResult:
                self.logTool.log(service='Database', level='debug', message=f"Entry already exists IMSI_IMEI_HISTORY for IMSI/IMEI: {imsi}/{imei}", redisClient=self.redisMessaging)   
                self.safe_close(session)
                return
        except Exception as e:
            self.logTool.log(service='Database', level='debug', message=f"No existing IMSI_IMEI_HISTORY for IMSI/IMEI: {imsi}/{imei}", redisClient=self.redisMessaging)   

        newObj = IMSI_IMEI_HISTORY(imsi_imei=imsi_imei, match_response_code=match_response_code, imsi_imei_timestamp = datetime.datetime.now(tz=timezone.utc))
        session.add(newObj)
        try:
            session.commit()
        except Exception as E:
            self.logTool.log(service='Database', level='error', message=f"Failed to commit session, error: {traceback.format_exc()}", redisClient=self.redisMessaging)
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)
        self.safe_close(session)
        self.logTool.log(service='Database', level='debug', message="Added new IMSI_IMEI_HISTORY binding", redisClient=self.redisMessaging)

        if self.simSwapNotificationEnabled:
            self.logTool.log(service='Database', level='debug', message="Sending SIM Swap notification to Webhook", redisClient=self.redisMessaging)
            try:
                dictToSend = {'imei':imei, 'imsi': imsi, 'match_response_code': match_response_code}
                self.handleWebhook(dictToSend)
            except Exception as E:
                self.logTool.log(service='Database', level='debug', message="Failed to post to Webhook", redisClient=self.redisMessaging)
                self.logTool.log(service='Database', level='debug', message=str(E), redisClient=self.redisMessaging)

        #Lookup Device Info
        if self.tacDatabasePath:
            try:
                device_info = self.getTacDataFromImei(imei=str(imei))
                self.logTool.log(service='Database', level='debug', message="Got Device Info: " + str(device_info), redisClient=self.redisMessaging)
                self.redisMessaging.sendMetric(serviceName='database', metricName='prom_eir_devices',
                                                metricType='counter', metricAction='inc', 
                                                metricValue=1, metricHelp='Profile of attached devices',
                                                metricLabels={'imei_prefix': device_info['tacPrefix'],
                                                                'device_type': device_info['name'],
                                                                'device_name': device_info['model']},
                                                metricExpiry=60,
                                                usePrefix=True, 
                                                prefixHostname=self.hostname, 
                                                prefixServiceName='metric')
            except Exception as E:
                self.logTool.log(service='Database', level='debug', message="Failed to get device info from TAC", redisClient=self.redisMessaging)
                self.redisMessaging.sendMetric(serviceName='database', metricName='prom_eir_devices',
                            metricType='counter', metricAction='inc', 
                            metricValue=1, metricHelp='Profile of attached devices',
                            metricLabels={'imei_prefix': str(imei)[0:8],
                                            'device_type': 'Unknown',
                                            'device_name': 'Unknown'},
                            metricExpiry=60,
                            usePrefix=True, 
                            prefixHostname=self.hostname, 
                            prefixServiceName='metric')
        else:
            self.logTool.log(service='Database', level='debug', message="No TAC database configured, skipping device info lookup", redisClient=self.redisMessaging)

        #Sync state change with geored
        if propagate == True:
            try:
                if 'EIR' in config['geored']['sync_actions'] and self.georedEnabled == True:
                    self.logTool.log(service='Database', level='debug', message="Propagate EIR changes to Geographic PyHSS instances", redisClient=self.redisMessaging)
                    self.handleGeored(
                        {"imsi": str(imsi), 
                        "imei": str(imei), 
                        "match_response_code": str(match_response_code)}
                        )
                else:
                    self.logTool.log(service='Database', level='debug', message="Config does not allow sync of EIR events", redisClient=self.redisMessaging)
            except Exception as E:
                self.logTool.log(service='Database', level='debug', message="Nothing synced to Geographic PyHSS instances for EIR event", redisClient=self.redisMessaging)
                self.logTool.log(service='Database', level='debug', message=E, redisClient=self.redisMessaging)

        return

    def Get_IMEI_IMSI_History(self, attribute):
        self.logTool.log(service='Database', level='debug', message="Called Get_IMEI_IMSI_History() for entry matching " + str(self.Get_IMEI_IMSI_History), redisClient=self.redisMessaging)
        Session = sessionmaker(bind = self.engine)
        session = Session()
        result_array = []
        try:
            results = session.query(IMSI_IMEI_HISTORY).filter(IMSI_IMEI_HISTORY.imsi_imei.ilike("%" + str(attribute) + "%")).all()
            for result in results:
                result = result.__dict__
                result.pop('_sa_instance_state')
                result = self.Sanitize_Datetime(result)
                try:
                    result['imsi'] = result['imsi_imei'].split(",")[0]
                except:
                    continue
                try:
                    result['imei'] = result['imsi_imei'].split(",")[1]
                except:
                    continue                
                result_array.append(result)
            self.safe_close(session)
            return result_array
        except Exception as E:
            self.safe_close(session)
            raise ValueError(E)

    def Check_EIR(self, imsi, imei):
        eir_response_code_table = {0 : 'Whitelist', 1: 'Blacklist', 2: 'Greylist'}
        self.logTool.log(service='Database', level='debug', message="Called Check_EIR() for  imsi " + str(imsi) + " and imei: " + str(imei), redisClient=self.redisMessaging)
        Session = sessionmaker(bind = self.engine)
        session = Session()
        #Check for Exact Matches
        self.logTool.log(service='Database', level='debug', message="Looking for exact matches", redisClient=self.redisMessaging)
        #Check for exact Matches
        try:
            # S13 carries the 14 digits TAC + SNR (TS 23.003 6.2.1). A rule may hold
            # the 15 digits printed on the device (with check digit) or an IMEISV:
            # only the first 14 identify the device. Shorter values match literally.
            imei_condition = EIR.imei == str(imei)
            if len(str(imei)) >= 14:
                imei_condition = sqlalchemy.or_(imei_condition, sqlalchemy.and_(
                    func.length(EIR.imei) >= 14,
                    func.substr(EIR.imei, 1, 14) == str(imei)[:14]))
            results = session.query(EIR).filter(imei_condition, EIR.regex_mode == 0)
            for result in results:
                result = result.__dict__
                match_response_code = result['match_response_code']
                if result['imsi'] == '':
                    self.logTool.log(service='Database', level='debug', message="No IMSI specified in DB, so matching only on IMEI", redisClient=self.redisMessaging)
                    self.Store_IMSI_IMEI_Binding(imsi=imsi, imei=imei, match_response_code=match_response_code)
                    self.safe_close(session)
                    return match_response_code
                elif result['imsi'] == str(imsi):
                    self.logTool.log(service='Database', level='debug', message="Matched on IMEI and IMSI", redisClient=self.redisMessaging)
                    self.Store_IMSI_IMEI_Binding(imsi=imsi, imei=imei, match_response_code=match_response_code)
                    self.safe_close(session)
                    return match_response_code
        except Exception as E:
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)
        
        self.logTool.log(service='Database', level='debug', message="Did not match any Exact Matches - Checking Regex", redisClient=self.redisMessaging)   
        try:
            results = session.query(EIR).filter_by(regex_mode=1)    #Get all Regex records from DB
            for result in results:
                result = result.__dict__
                match_response_code = result['match_response_code']
                if re.match(result['imei'], imei):
                    self.logTool.log(service='Database', level='debug', message="IMEI matched " + str(result['imei']), redisClient=self.redisMessaging)
                    #Check if IMSI also specified
                    if len(result['imsi']) != 0:
                        self.logTool.log(service='Database', level='debug', message="With IMEI matched, now checking if IMSI matches regex", redisClient=self.redisMessaging)
                        if re.match(result['imsi'], imsi):
                            self.logTool.log(service='Database', level='debug', message="IMSI also matched, so match OK!", redisClient=self.redisMessaging)
                            self.Store_IMSI_IMEI_Binding(imsi=imsi, imei=imei, match_response_code=match_response_code)
                            self.safe_close(session)
                            return match_response_code
                    else:
                        self.logTool.log(service='Database', level='debug', message="No IMSI specified, so match OK!", redisClient=self.redisMessaging)
                        self.Store_IMSI_IMEI_Binding(imsi=imsi, imei=imei, match_response_code=match_response_code)
                        self.safe_close(session)
                        return match_response_code
        except Exception as E:
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)

        try:
            session.commit()
        except Exception as E:
            self.logTool.log(service='Database', level='error', message="Failed to commit session, error: " + str(E), redisClient=self.redisMessaging)
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)
        self.logTool.log(service='Database', level='debug', message="No matches at all - Returning default response", redisClient=self.redisMessaging)
        try:
            self.Store_IMSI_IMEI_Binding(imsi=imsi, imei=imei, match_response_code=self.eirNoMatchResponse)
        except Exception as e:
            self.logTool.log(service='Database', level='error', message=f"Error Storing IMSI / IMEI Binding: {traceback.format_exc()}", redisClient=self.redisMessaging)
        self.safe_close(session)
        return config['eir']['no_match_response']

    def Get_EIR_Rules(self):
        self.logTool.log(service='Database', level='debug', message="Getting all EIR Rules", redisClient=self.redisMessaging)
        Session = sessionmaker(bind = self.engine)
        session = Session()
        EIR_Rules = []
        try:
            results = session.query(EIR)
            for result in results:
                result = result.__dict__
                result.pop('_sa_instance_state')
                EIR_Rules.append(result)
        except Exception as E:
            self.safe_rollback(session)
            self.safe_close(session)
            raise ValueError(E)
        self.logTool.log(service='Database', level='debug', message="Final EIR_Rules: " + str(EIR_Rules), redisClient=self.redisMessaging)
        self.safe_close(session)
        return EIR_Rules 


    def dict_bytes_to_dict_string(self, dict_bytes):
        dict_string = {}
        for key, value in dict_bytes.items():
            dict_string[key.decode()] = value.decode()
        return 
        
    def findImeiInTacList(self, imei, tacList):
        """
        Iterate over every tac in the tacList and try to match the first 8 digits of the IMEI.
        If that fails, try to match the first 6 digits of the IMEI.
        """
        for tac in tacList['tacList']:
            for key, value in tac.items():
                if str(key) == str(imei[0:8]):
                    return {'tacPrefix': key, 'name': str(tac[key]['name']), 'model': str(tac[key]['model'])}
            for key, value in tac.items():
                if str(key) == str(imei[0:6]):
                    return {'tacPrefix': key, 'name': str(tac[key]['name']), 'model': str(tac[key]['model'])}
        return {}

    def getTacDataFromImei(self, imei) -> dict:
        self.logTool.log(service='Database', level='debug', message="Getting Device Info from IMEI: " + str(imei), redisClient=self.redisMessaging)
        try:
            imei_result = self.findImeiInTacList(imei, self.tacData)
            assert(len(imei_result) != 0)
            self.logTool.log(service='Database', level='debug', message="Found match for IMEI " + str(imei) + " with result " + str(imei_result), redisClient=self.redisMessaging)
            return imei_result
        except:
            self.logTool.log(service='Database', level='debug', message="Failed to match on 8 digit IMEI", redisClient=self.redisMessaging)

        learned = self.Get_Learned_TAC(imei)
        if learned:
            return learned

        raise ValueError("No matching TAC in IMEI Database")

    def Get_Learned_TAC(self, imei) -> dict:
        """Device of an IMEI from the learned TAC table (volte.io ADR-0074), in
        the form of getTacDataFromImei plus the source; {} when unknown."""
        tac = tac_database.tac_of(imei)
        if not tac:
            return {}
        Session = sessionmaker(bind = self.engine)
        session = Session()
        try:
            row = session.query(EIR_TAC).filter_by(tac=tac).first()
            if row is None or not (row.vendor or row.model or row.user_agent):
                return {}
            return {'tacPrefix': row.tac, 'name': row.vendor or '', 'model': row.model or '',
                    'source': row.source, 'user_agent': row.user_agent or ''}
        finally:
            self.safe_close(session)

    def Store_TAC_Observations(self, observations) -> dict:
        """Add observations of devices to the learned TAC table. Returns how
        many rows were created, updated and how many observations were of no use."""
        result = {'created': 0, 'updated': 0, 'ignored': 0}
        Session = sessionmaker(bind = self.engine)
        session = Session()
        try:
            now = datetime.datetime.now(tz=timezone.utc)
            rows = {}
            for observation in observations:
                new = tac_database.normalise(observation) if isinstance(observation, dict) else None
                if new is None:
                    result['ignored'] += 1
                    continue
                row = rows.get(new['tac']) or session.query(EIR_TAC).filter_by(tac=new['tac']).first()
                if row is None:
                    row = EIR_TAC(tac=new['tac'], first_seen_timestamp=now, observations=0)
                    session.add(row)
                    result['created'] += 1
                elif new['tac'] not in rows:
                    result['updated'] += 1
                rows[new['tac']] = row
                if tac_database.replaces(row.source, bool(row.vendor or row.model), new):
                    row.vendor, row.model, row.source = new['vendor'], new['model'], new['source']
                if new['user_agent']:
                    row.user_agent = new['user_agent']
                row.last_seen_timestamp = now
                row.observations = (row.observations or 0) + 1
                row.last_modified = str(now)
            session.commit()
            return result
        except Exception:
            self.safe_rollback(session)
            raise
        finally:
            self.safe_close(session)
