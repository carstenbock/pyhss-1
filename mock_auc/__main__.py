# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Start the mock AuC: python3 -m mock_auc

Environment:
  MOCK_AUC_KEYS      key file (default: keys.yaml next to this file's example)
  MOCK_AUC_LISTEN_ADDRESS   address to listen on (default 0.0.0.0)
  MOCK_AUC_LISTEN_PORT      port (default 8443). Not MOCK_AUC_PORT: Kubernetes sets
                            that name for a Service called mock-auc.
  MOCK_AUC_TLS_CERT, MOCK_AUC_TLS_KEY   server certificate and key
  MOCK_AUC_TLS_CA    CA that signed the client certificates (mutual TLS)
  MOCK_AUC_PLAIN_HTTP=1   no TLS at all, for experiments on localhost only
"""

import os
import ssl
import sys

import uvicorn

from .app import KeyStore, create_app


def main():
    store = KeyStore.from_file(os.environ.get("MOCK_AUC_KEYS", "keys.yaml"))
    options = {
        "host": os.environ.get("MOCK_AUC_LISTEN_ADDRESS", "0.0.0.0"),  # noqa: S104
        "port": int(os.environ.get("MOCK_AUC_LISTEN_PORT", "8443")),
        "log_level": "info",
    }
    if os.environ.get("MOCK_AUC_PLAIN_HTTP") != "1":
        try:
            options.update(
                ssl_certfile=os.environ["MOCK_AUC_TLS_CERT"],
                ssl_keyfile=os.environ["MOCK_AUC_TLS_KEY"],
                ssl_ca_certs=os.environ["MOCK_AUC_TLS_CA"],
                ssl_cert_reqs=ssl.CERT_REQUIRED,
            )
        except KeyError as missing:
            sys.exit(f"{missing.args[0]} is not set (mutual TLS needs MOCK_AUC_TLS_CERT, MOCK_AUC_TLS_KEY, MOCK_AUC_TLS_CA)")
    print(f"mock AuC: {len(store.subscribers)} subscribers", flush=True)
    uvicorn.run(create_app(store), **options)


if __name__ == "__main__":
    main()
