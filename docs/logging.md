# Logging specification

This document describes the events that must be logged. See [general logging requirements](https://github.com/minvws/gfmodules-coordination-private/blob/main/docs/logging/nvi_log_specs.md)
for overall requirements and guidelines on logging practices.

## Legend

<!-- markdownlint-disable MD033 MD013 -->
| Column | Description |
| :--- | :--- |
| **ID** | Reference ID between documents / traceability to TO |
| **EventID** | Event ID in the logs (for SOC/SIEM purposes) |
| **Event** | Description of the log line; what should be included in the `message` or `event` field |
| **Trigger** | Condition under which the event must be logged |
| **Level** | Log level: `INFO`, `WARNING`, `ERROR`, or `DEBUG` |
| **Mandatory Fields** | Additional mandatory fields to include in the `message` or `event` field |
| **Streams** | Destination log file(s):<br>**1** = Citizen Access (EHDS)<br>**2** = Application Logging (Standards, Audits & Forensics)<br>**3** = SIEM (Authentication/Authorization & Security Use Cases) |
<!-- markdownlint-enable MD033 MD013 -->

## Event Table

<!-- markdownlint-disable MD033 MD013 -->
| ID | EventID | Event | Trigger | Level | Mandatory Fields | Streams |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **NVI-AUTH-001** | 094445 | JWT verification failed | Invalid, expired, or missing Bearer token at protected endpoint | `WARNING` | `error_reason`, `token_present` (bool), `endpoint` | 2, 3 |
| **NVI-AUTH-002** | 094446 | mTLS binding mismatch | Certificate not presented or `cnf.x5t#S256` claim in JWT does not match thumbprint | `ERROR` | `jwt_ura`, `cert_thumbprint_jwt`, `cert_thumbprint_presented`, `endpoint`, `ip`, `client-id` | 2, 3 |
| **NVI-AUTH-003** | 094447 | URA authorization mismatch (403) | JWT valid, but `jwt.sub` (URA) ≠ `source.value` / resource-URA in payload | `WARNING` | `jwt_ura`, `resource_ura`, `resource_id`, `endpoint`, `method`, `ip`, `client-id` | 2, 3 |
| **NVI-AUTH-004** | 091111 | Successfully authenticated | Successfully validated JWT + mTLS at protected endpoint | `INFO` | `ura_number`, `cert_thumbprint_hash`, `endpoint`, `method`, `scope` | 2, 3 |
| **NVI-AUTH-005** | 094449 | Call without Authorization header | Request to protected endpoint without any Authorization header | `WARNING` | `endpoint`, `method`, `token_present: false`, `ip`, `client-id` | 2, 3 |
| **NVI-AUTH-006** | 094450 | Token issued | OAuth2 access token issued to authenticated client | `INFO` | `kvk`, `ura_number`, `source_identifier`, `token_lifetime_seconds`, `client-id` | 2, 3 |
| **NVI-AUTH-007** | 094451 | Rate limit exceeded (HTTP 429) | Rate limit per URA/KvK/source exceeded | `WARNING` | `ura_number`, `kvk`, `endpoint`, `limit_type`, `retry_after_seconds`, `ip`, `client-id` | 2, 3 |
<!-- markdownlint-enable MD033 MD013 -->

## How to use the loggers

In app.conf Set the environment to something else than `dev` to enable structured logging. In `dev`, the loggers will output
normal unstructured log lines. Set the logging paths to the open syslog sockets. For example:

```ini
[logging]
siem_path = syslog:5514
public_inspect_path = syslog:5515
debug_path= # Leave empty to not log to a socket for this stream
```

After this you can add log lines in the code.
Get a logger at the top of the module and log with `extra` containing `stream`, `event_id`, and any
mandatory fields from the event table:

```python
import logging
from app.logging.filters import LoggingStreams

logger = logging.getLogger(__name__)

logger.info(
    "index page visited",
    extra={
        "event_id": "091110",
        "stream": [LoggingStreams.APP],
        "endpoint": "/",
    },
)
```

- `stream` controls which log files receive the record (see the Streams column in the event table).
- Omit `stream` only for debug/internal messages that don't need to reach any structured handler.
- For exceptions, use `logger.exception(...)` or `logger.error(..., exc_info=True)`, the stack trace is captured
  automatically and routed
  to the stack trace log without requiring `stream`.

The call above produces the following JSON on stdout (the console/app handler):

```json
{
  "event_id": "091110",
  "timestamp": "2026-03-23T13:50:12.405107+00:00",
  "level": "INFO",
  "event_description": "index page visited",
  "source": "default:27",
  "message": {
    "request_id": "0717558d-dd16-4367-87aa-678011f04167",
    "ip": "172.18.0.1",
    "endpoint": "/"
  }
}
```
