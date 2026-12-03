# Copyright 2025 sysmocom - s.f.m.c. GmbH <info@sysmocom.de>
# SPDX-License-Identifier: AGPL-3.0-or-later
import sys
import time

import sqlalchemy
from sqlalchemy.engine import Engine
from sqlalchemy_utils import create_database, database_exists


class DatabaseSchema:
    latest = 10

    def __init__(self, logTool, base, engine: Engine, main_service: bool):
        self.logTool = logTool
        self.base = base
        self.engine = engine

        if not self.is_ready():
            if main_service:
                self.init_db()
            else:
                self.wait_until_ready()

    def table_exists(self, table):
        inspector = sqlalchemy.inspect(self.engine)
        return table in inspector.get_table_names()

    def column_exists(self, table, column):
        inspector = sqlalchemy.inspect(self.engine)
        columns = inspector.get_columns(table)

        for col in columns:
            if col["name"] == column:
                return True

        return False

    def get_version(self):
        ret = 0
        if not self.table_exists("database_schema_version"):
            return ret
        try:
            sql = """
                SELECT upgrade_id
                FROM database_schema_version
                ORDER BY upgrade_id DESC
                LIMIT 1
            """
            with self.engine.connect() as conn:
                result = conn.execute(sqlalchemy.text(sql)).fetchone()
                if result:
                    ret = result[0]
        except Exception:  # noqa: S110 - ignoring is fine; callers log on failure
            pass
        return ret

    def execute(self, sql):
        with self.engine.connect() as conn:
            conn.execute(sqlalchemy.text(sql))
            conn.commit()

    def set_version(self, new_version):
        self.logTool.log(
            service="Database",
            level="info",
            message=f"New database schema version is {new_version}",
        )
        self.execute(f"""
            INSERT INTO database_schema_version (upgrade_id, comment)
            VALUES ({int(new_version)}, 'automatic upgrade from PyHSS')
        """)

    def is_ready(self):
        if not database_exists(self.engine.url):
            return False
        return self.get_version() == self.latest

    def wait_until_ready(self):
        self.logTool.log(
            service="Database",
            level="info",
            message="Waiting for the main service to prepare the database",
        )

        for i in range(100):
            time.sleep(0.2)
            if self.is_ready():
                return

        self.logTool.log(
            service="Database",
            level="error",
            message="Database did not get ready. Is pyhss_hss (hssService) running?",
        )
        sys.exit(10)

    def ensure_release_1_0_1_or_newer(self):
        expected = {
            "apn": [
                "nbiot",
                "nidd_scef_id",
                "nidd_scef_realm",
                "nidd_mechanism",
                "nidd_rds",
                "nidd_preferred_data_mode",
            ],
            "ims_subscriber": [
                "xcap_profile",
                "sh_template_path",
            ],
            "operation_log": [
                "roaming_rule_id",
                "roaming_network_id",
                "emergency_subscriber_id",
            ],
            "subscriber": [
                "roaming_enabled",
                "roaming_rule_list",
            ],
        }

        for table, columns in expected.items():
            for column in columns:
                if not self.column_exists(table, column):
                    self.logTool.log(
                        service="Database",
                        level="warning",
                        message=f"Database column missing: {table}.{column}",
                    )
                    self.logTool.log(
                        service="Database",
                        level="error",
                        message="Database schemas from before PyHSS 1.0.1 are not supported."
                        " Start with a new database or migrate manually:"
                        " https://github.com/nickvsnetworking/pyhss/blob/master/CHANGELOG.md#101---2024-01-23",
                    )
                    sys.exit(20)

    def init_db(self):
        # Create database if it does not exist
        if not database_exists(self.engine.url):
            self.logTool.log(
                service="Database",
                level="debug",
                message="Creating database",
            )
            create_database(self.engine.url)

        if not self.table_exists("subscriber"):
            # Assume completely empty database (either because it was just
            # created, or for mysql/postgresql an admin may create the database
            # first before an application accesses it with a different user)
            self.logTool.log(
                service="Database",
                level="debug",
                message="Initializing empty database",
            )
            self.base.metadata.create_all(self.engine)
            self.set_version(self.latest)
        else:
            version = self.get_version()
            self.logTool.log(
                service="Database",
                level="debug",
                message=f"Database already created (schema version: {version})",
            )
            if version > self.latest:
                self.logTool.log(
                    service="Database",
                    level="warning",
                    message=f"Database schema version {version} is higher than latest known version {self.latest}",
                )
            if version < self.latest:
                self.ensure_release_1_0_1_or_newer()
                self.upgrade_all()

    def upgrade_msg(self, new_version):
        self.logTool.log(
            service="Database",
            level="info",
            message=f"Upgrading database schema to version {new_version}",
        )

    def add_column(self, table, column, typename):
        if self.column_exists(table, column):
            return
        if typename == "DATETIME" and self.engine.name == "postgresql":
            # PostgreSQL doesn't have DATETIME:
            # https://www.postgresql.org/docs/current/datatype-datetime.html
            typename = "TIMESTAMP"

        # MySQL and SQLite have no ADD COLUMN IF NOT EXISTS. Elsewhere it keeps the
        # replicated statement harmless on a replica that added the column itself.
        is_mysql = self.engine.name == "mysql" and not self.engine.dialect.is_mariadb
        guard = "" if is_mysql or self.engine.name == "sqlite" else "IF NOT EXISTS "
        self.execute(f"ALTER TABLE {table} ADD COLUMN {guard}{column} {typename}")

    def upgrade_from_20240603_release_1_0_1(self):
        if self.get_version() >= 1:
            return
        self.upgrade_msg(1)
        self.base.metadata.tables["database_schema_version"].create(bind=self.engine)
        self.add_column("auc", "algo", "VARCHAR(20)")
        self.add_column("subscriber", "last_location_update_timestamp", "DATETIME")
        self.add_column("subscriber", "last_seen_cell_id", "VARCHAR(64)")
        self.add_column("subscriber", "last_seen_eci", "VARCHAR(64)")
        self.add_column("subscriber", "last_seen_enodeb_id", "VARCHAR(64)")
        self.add_column("subscriber", "last_seen_mcc", "VARCHAR(3)")
        self.add_column("subscriber", "last_seen_mnc", "VARCHAR(3)")
        self.add_column("subscriber", "last_seen_tac", "VARCHAR(64)")
        self.add_column("subscriber", "serving_msc", "VARCHAR(512)")
        self.add_column("subscriber", "serving_msc_timestamp", "DATETIME")
        self.add_column("subscriber", "serving_sgsn", "VARCHAR(512)")
        self.add_column("subscriber", "serving_sgsn_timestamp", "DATETIME")
        self.add_column("subscriber", "serving_vlr", "VARCHAR(512)")
        self.add_column("subscriber", "serving_vlr_timestamp", "DATETIME")
        self.set_version(1)

    def upgrade_add_ifc_template(self):
        if self.get_version() >= 2:
            return
        self.upgrade_msg(2)
        # Create the ifc_template table (check if exists to handle race conditions)
        if not self.table_exists("ifc_template"):
            self.base.metadata.tables["ifc_template"].create(bind=self.engine)
        # Add foreign key column to ims_subscriber
        self.add_column("ims_subscriber", "ifc_template_id", "INTEGER")
        # Add foreign key column to operation_log for IFC_TEMPLATE_OPERATION_LOG
        self.add_column("operation_log", "ifc_template_id", "INTEGER")
        # Add af_subscriptions column to serving_apn
        self.add_column("serving_apn", "af_subscriptions", "VARCHAR(1024)")
        self.set_version(2)

    def upgrade_add_apn_list_swx(self):
        if self.get_version() >= 3:
            return
        self.upgrade_msg(3)
        self.add_column("subscriber", "apn_list_swx", "VARCHAR(64)")
        self.set_version(3)

    def upgrade_add_sh_srvcc_columns(self):
        if self.get_version() >= 4:
            return
        self.upgrade_msg(4)
        self.add_column("ims_subscriber", "stn_sr", "VARCHAR(64)")
        self.add_column("ims_subscriber", "ue_srvcc_capability", "INTEGER")
        self.set_version(4)

    def add_index(self, table, column):
        # Same name SQLAlchemy gives an index=True column.
        name = f"ix_{table}_{column}"
        inspector = sqlalchemy.inspect(self.engine)
        if any(index["name"] == name for index in inspector.get_indexes(table)):
            return
        # MySQL has no CREATE INDEX IF NOT EXISTS. Elsewhere it keeps the
        # replicated statement harmless on a replica that created the index itself.
        is_mysql = self.engine.name == "mysql" and not self.engine.dialect.is_mariadb
        guard = "" if is_mysql else "IF NOT EXISTS "
        self.execute(f"CREATE INDEX {guard}{name} ON {table} ({column})")

    def upgrade_add_lookup_indexes(self):
        if self.get_version() >= 5:
            return
        self.upgrade_msg(5)
        # Cx/Sh look IMS subscribers up by IMSI and Sh/SWx look subscribers up
        # by MSISDN on every transaction; without an index each is a table scan.
        self.add_index("ims_subscriber", "imsi")
        self.add_index("subscriber", "msisdn")
        self.set_version(5)

    def upgrade_add_scscf_state(self):
        if self.get_version() >= 6:
            return
        self.upgrade_msg(6)
        # Cx registration state (TS 29.228 section 6.1.2). Existing rows keep
        # NULL, which reads as Registered when an S-CSCF is stored, so no row
        # has to be rewritten.
        self.add_column("ims_subscriber", "scscf_state", "SMALLINT")
        # Every Rx STR looks the IMS subscriber up by its P-CSCF session id
        # (Get_IMS_Subscriber_By_Session_Id); without an index that is a table
        # scan per de-registration. add_index() tolerates an existing index.
        self.add_index("ims_subscriber", "pcscf_active_session")
        self.set_version(6)

    def upgrade_add_scscf_restoration_info(self):
        if self.get_version() >= 7:
            return
        self.upgrade_msg(7)
        # S-CSCF restoration information (TS 23.380). NULL for every existing
        # row, which is what an S-CSCF that never stored any leaves too.
        self.add_column("ims_subscriber", "scscf_restoration_info", "TEXT")
        self.set_version(7)

    def add_foreign_key(self, table, column, ref_table, ref_column):
        """Add a foreign key to an existing table, after clearing values that
        point at no row (the constraint would refuse them). Not possible on
        SQLite, which cannot add a constraint to an existing table."""
        inspector = sqlalchemy.inspect(self.engine)
        if any(fk["constrained_columns"] == [column] and fk["referred_table"] == ref_table
               for fk in inspector.get_foreign_keys(table)):
            return
        dangling_filter = (f"{column} IS NOT NULL AND {column} NOT IN "
                           f"(SELECT {ref_column} FROM {ref_table})")
        with self.engine.connect() as conn:
            dangling = conn.execute(sqlalchemy.text(f"SELECT COUNT(*) FROM {table} WHERE {dangling_filter}")).scalar()
        if dangling:
            self.logTool.log(
                service="Database",
                level="warning",
                message=f"{dangling} rows of {table} point at a {ref_table} that does not exist; "
                        f"setting their {column} to NULL before adding the foreign key",
            )
            self.execute(f"UPDATE {table} SET {column} = NULL WHERE {dangling_filter}")
        # MariaDB's IF NOT EXISTS keeps the replicated statement harmless on a
        # replica that has the constraint already.
        guard = "IF NOT EXISTS " if self.engine.name == "mysql" and self.engine.dialect.is_mariadb else ""
        self.execute(f"ALTER TABLE {table} ADD CONSTRAINT fk_{table}_{column} "
                     f"FOREIGN KEY {guard}({column}) REFERENCES {ref_table} ({ref_column})")

    def upgrade_add_ifc_template_foreign_keys(self):
        if self.get_version() >= 8:
            return
        self.upgrade_msg(8)
        # Upgrade 2 added both ifc_template_id columns without the foreign keys
        # a new database has, so an iFC template still in use could be deleted
        # (KI-65).
        if self.engine.name == "sqlite":
            self.logTool.log(
                service="Database",
                level="info",
                message="SQLite cannot add a foreign key to an existing table; "
                        "ifc_template_id stays without one on this upgraded database",
            )
        else:
            self.add_foreign_key("ims_subscriber", "ifc_template_id", "ifc_template", "ifc_template_id")
            self.add_foreign_key("operation_log", "ifc_template_id", "ifc_template", "ifc_template_id")
        self.set_version(8)

    def drop_not_null(self, table, column, typename):
        """Allow NULL in an existing column. Not possible on SQLite, which
        cannot alter a column."""
        inspector = sqlalchemy.inspect(self.engine)
        if all(col["nullable"] for col in inspector.get_columns(table) if col["name"] == column):
            return
        if self.engine.name == "mysql":
            self.execute(f"ALTER TABLE {table} MODIFY {column} {typename} NULL")
        else:
            self.execute(f"ALTER TABLE {table} ALTER COLUMN {column} DROP NOT NULL")

    def redact_auc_keys_in_operation_log(self):
        """Remove the AuC keys that earlier versions wrote to the operation
        log in clear text. The entries stay; their key values do not."""
        secrets = ("opc", "ki", "des", "kid", "psk", "adm1")
        with self.engine.connect() as conn:
            rows = conn.execute(sqlalchemy.text("SELECT id, changes FROM operation_log WHERE table_name = 'auc'")).fetchall()
            for row_id, changes in rows:
                parts = (changes or "").split("\r\n\r\n")
                redacted = [
                    f"{part.split(': ', 1)[0]}: [redacted] *** ----> [redacted] ***"
                    if part.split(": ", 1)[0] in secrets else part
                    for part in parts
                ]
                if redacted != parts:
                    conn.execute(
                        sqlalchemy.text("UPDATE operation_log SET changes = :changes WHERE id = :id"),
                        {"changes": "\r\n\r\n".join(redacted), "id": row_id},
                    )
            conn.commit()

    def upgrade_add_external_auc(self):
        if self.get_version() >= 9:
            return
        self.upgrade_msg(9)
        # Vectors from an external AuC: such a record holds a reference instead
        # of K and OPc. Existing rows keep NULL in both new columns, which is
        # the local backend they always had.
        self.add_column("auc", "auth_backend", "VARCHAR(16)")
        self.add_column("auc", "auc_reference", "VARCHAR(128)")
        if self.engine.name == "sqlite":
            self.logTool.log(
                service="Database",
                level="info",
                message="SQLite cannot alter a column; auc.ki and auc.opc stay NOT NULL on this "
                        "upgraded database, so a record of the external AuC needs empty strings there",
            )
        else:
            self.drop_not_null("auc", "ki", "VARCHAR(32)")
            self.drop_not_null("auc", "opc", "VARCHAR(32)")
        self.redact_auc_keys_in_operation_log()
        self.set_version(9)

    def upgrade_add_eir_tac(self):
        if self.get_version() >= 10:
            return
        self.upgrade_msg(10)
        # Learned TAC database of the EIR (volte.io ADR-0074).
        if not self.table_exists("eir_tac"):
            self.base.metadata.tables["eir_tac"].create(bind=self.engine)
        self.set_version(10)

    def upgrade_all(self):
        self.upgrade_from_20240603_release_1_0_1()
        self.upgrade_add_ifc_template()
        self.upgrade_add_apn_list_swx()
        self.upgrade_add_sh_srvcc_columns()
        self.upgrade_add_lookup_indexes()
        self.upgrade_add_scscf_state()
        self.upgrade_add_scscf_restoration_info()
        self.upgrade_add_ifc_template_foreign_keys()
        self.upgrade_add_external_auc()
        self.upgrade_add_eir_tac()
