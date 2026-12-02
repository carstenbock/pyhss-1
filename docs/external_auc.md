# External AuC

PyHSS can fetch authentication vectors from an external Authentication Centre
(AuC) instead of computing them from K and OPc in its database. The interface
is the **AuC Vector Service API v1**: [auc-vector-service-v1.yaml](auc-vector-service-v1.yaml)
(OpenAPI 3.0; REST/JSON over HTTPS with mutual TLS).

Off by default. With `hss.external_auc.enabled: False` nothing changes.

## How it works

- Every vector request (S6a AIR, Cx MAR, SWx MAR, Zh MAR, GSUP, API) goes
  through `Database.get_auth_vectors()` in `lib/database.py`. It computes the
  vectors locally (`Get_Vectors_AuC`) or fetches them (`lib/external_auc.py`).
- The backend of a subscriber is `auc.auth_backend` (`local`, `external`), or
  `hss.auth_backend` when the column is empty.
- An external AuC entry holds `auc_reference` and needs no `ki`/`opc`. The AuC
  keeps the keys and the SQN and handles AUTS.
- `EPS_AKA` vectors are requested for S6a, `IMS_AKA` vectors for Cx, SWx
  (EAP-AKA; for EAP-AKA' the HSS derives CK'/IK') and Zh.
- SIP Digest (`Digest-MD5`), 2G/3G vectors (GSUP) and the vector endpoints of
  the API need the key and are refused for an external entry.

## Configuration

See the commented `hss.auth_backend` and `hss.external_auc` blocks in
`config.yaml`: URL, client certificate, key and CA, timeouts, `on_failure`
(`fail` or `fallback_local`), the hold after a failure and the optional
per-subscriber vector pool. Each option can also be set from the environment
(`AUTH_BACKEND`, `EXTERNAL_AUC_ENABLED`, `EXTERNAL_AUC_URL`, `EXTERNAL_AUC_TLS_CERT`,
`EXTERNAL_AUC_TLS_KEY`, `EXTERNAL_AUC_TLS_CA`, `EXTERNAL_AUC_TIMEOUT`,
`EXTERNAL_AUC_CONNECT_TIMEOUT`, `EXTERNAL_AUC_ON_FAILURE`,
`EXTERNAL_AUC_DOWN_HOLD_SECONDS`, `EXTERNAL_AUC_POOL_ENABLED`,
`EXTERNAL_AUC_POOL_DEPTH`, `EXTERNAL_AUC_POOL_LOW_WATER`,
`EXTERNAL_AUC_POOL_MAX_AGE_SECONDS`, `EXTERNAL_AUC_POOL_MAX_SUBSCRIBERS`).
PyHSS does not start with an invalid combination.

## Behaviour

- A request is repeated once, and only when no connection could be
  established. After anything was sent it is not repeated: vectors must not be
  consumed twice. Every request uses its own connection.
- The Diameter worker is serial. The pool answers from memory and a background
  thread refills it; after a failed request the AuC is not tried again for
  `down_hold_seconds`.
- Pooled vectors are single-use, kept in memory only, and dropped for a
  subscriber when it re-synchronises.
- Errors: `UNKNOWN_SUBSCRIBER` gives `DIAMETER_ERROR_USER_UNKNOWN` (5001);
  an unreachable AuC gives `DIAMETER_AUTHENTICATION_DATA_UNAVAILABLE` (4181)
  on S6a, `DIAMETER_TOO_BUSY` (3004) on Cx and Result-Code
  `DIAMETER_UNABLE_TO_COMPLY` (5012) on SWx (TS 29.273 clause 8.1.2.1.2,
  which defines no transient codes) and on Zh (TS 29.109 clause 4.2). On
  Zh an unknown subscriber is `DIAMETER_ERROR_IDENTITY_UNKNOWN` (5401).
- Metrics: `auc_requests_total`, `auc_latency_seconds`, `auc_pool_depth`,
  `auc_fallbacks_total`, `auc_failures_total`.

## Mock AuC

`mock_auc/` is a reference server of the API for tests: Milenage from a key
file (`mock_auc/keys.example.yaml`), re-synchronisation with MAC-S check,
mutual TLS. Never use it with keys of real subscribers.

```shell
mock_auc/make-test-pki.sh /tmp/pki localhost,127.0.0.1
pip install -r mock_auc/requirements.txt
MOCK_AUC_KEYS=mock_auc/keys.example.yaml MOCK_AUC_TLS_CERT=/tmp/pki/auc.crt \
  MOCK_AUC_TLS_KEY=/tmp/pki/auc.key MOCK_AUC_TLS_CA=/tmp/pki/ca.crt python3 -m mock_auc
```

`tests/test_external_auc.py` covers the client and the pool,
`tests/test_external_auc_integration.py` runs S6a, Cx and SWx requests against
the mock.
