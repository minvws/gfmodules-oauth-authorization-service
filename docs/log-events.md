# Log events

<!-- markdownlint-disable MD013 -->

Generated from `app.logging.events:Log` by `gfmodules.logging.event_overview`.
Do not edit by hand.

Each stream lists the events that reach it and the fields they carry there besides the context fields.
*any* means the event has no allow-list, so every field it is logged with reaches the stream.
*none* means the event carries only the context fields there.

## Context fields

Every event carries these on every stream, whenever the request context holds a value for them.

- `request_id`
- `ip`
- `user_agent`
- `client_trace_id`
- `correlation_id`
- `endpoint`
- `method`
- `scope`

The request context also holds these, but an event carries them only on the streams whose fields name them.

- `certificate_organization_identifier`
- `client_domains`
- `client_id`
- `represented_organization_identifier`

## Stream `app`

| Event | Id | Level | Fields |
| --- | --- | --- | --- |
| `SYS_MISSING_CORRELATION_ID` | 100628 | ERROR | `endpoint`, `method` |
| `SYS_APP_STARTED` | 100601 | INFO | `version`, `config_path`, `management_api_mock_enabled` |
| `SYS_APP_STOPPED` | 100602 | INFO | `shutdown_reason`, `last_exception_type` |
| `SYS_APP_CRASHED` | 100602 | CRITICAL | `shutdown_reason`, `last_exception_type` |
| `SYS_UNHANDLED_EXCEPTION` | 100604 | ERROR | `exception_type`, `endpoint`, `method` |
| `ACCESS_REQUEST` | 100 | INFO | `endpoint`, `method`, `status_code`, `status_code_missing`, `duration_ms`, `body`, `body_truncated`, `certificate_organization_identifier`, `client_domains`, `client_id`, `represented_organization_identifier` |
| `HEALTH_UNHEALTHY` | 100600 | ERROR | `component`, `status`, `error_detail` |
| `TOKEN_ISSUED` | 094450 | INFO | `certificate_organization_identifier`, `client_domain`, `client_id`, `represented_organization_identifier`, `target_audience`, `requested_scope`, `token_lifetime_seconds` |
| `AUTH_INVALID_REQUEST` | 094503 | WARNING | `error_reason`, `certificate_organization_identifier`, `client_domains`, `client_id`, `represented_organization_identifier` |
| `ORG_IDENTIFIER_VALIDATION_FAILED` | 094507 | WARNING | `certificate_organization_identifier` |

## Stream `siem`

| Event | Id | Level | Fields |
| --- | --- | --- | --- |
| `SYS_APP_STOPPED` | 100602 | INFO | `shutdown_reason` |
| `SYS_APP_CRASHED` | 100602 | CRITICAL | `shutdown_reason` |
| `SYS_UNHANDLED_EXCEPTION` | 100604 | ERROR | `exception_type`, `endpoint`, `method` |
| `HEALTH_UNHEALTHY` | 100600 | ERROR | `component`, `status` |
| `TOKEN_ISSUED` | 094450 | INFO | `certificate_organization_identifier`, `client_domain`, `client_id`, `represented_organization_identifier`, `target_audience`, `requested_scope`, `token_lifetime_seconds` |
| `AUTH_INVALID_REQUEST` | 094503 | WARNING | `error_reason`, `certificate_organization_identifier`, `client_domains`, `client_id`, `represented_organization_identifier` |
| `ORG_IDENTIFIER_VALIDATION_FAILED` | 094507 | WARNING | `certificate_organization_identifier` |
