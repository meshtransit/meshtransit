# Monitoring

What Core and the relay expose for health, metrics and logs, and the alerts
worth setting.

## Health

Every Core process serves its operator listener
(`MESHTRANSIT_HEALTH_ADDRESS`, `127.0.0.1:8081` by default):

| Endpoint | Answers |
|---|---|
| `GET /live` | Always 200: the process runs. Use for liveness |
| `GET /ready` | 200 or 503 with the role and each dependency (`postgresql`, `redis`, `private_login`, `identity_postgresql`, `identity_configuration`, `identity_signer`) as `ready`, `unavailable` or `unknown`. Use for readiness |
| `GET /ready/login` | Readiness of the Console login; 404 when it is not configured |
| `GET /health` | Always 200, `ok` or `degraded`, with the same components |
| `GET /metrics` | Prometheus metrics |
| `GET /scale/v1/sessions` | On `control`: session counts for an autoscaler (KEDA's metrics API) |

Readiness checks every dependency every 10 seconds; PostgreSQL readiness
includes the [schema check](upgrades.md#the-rules-that-make-it-safe). A
pending operator step does not lower readiness, since some steps must wait
until a rollout ends. The check only wakes a background read of the operator
steps, at most once a minute, which logs the pending ones when they change
and counts them in `meshtransit_postgres_operator_steps_pending` (-1 while
that read fails). The same read counts role memberships of MeshTransit
roles in `meshtransit_postgres_role_memberships` and logs a warning when they
change; there must be none. In an
`all` process, losing the identity broker or the Console login lowers only
`/ready/login`; `/ready` stays up for the other work. The operator listener
belongs on a private network.

A process that cannot stop one of its components within
`MESHTRANSIT_SHUTDOWN_TIMEOUT` exits with a non-zero status and leaves its
resources to the operating system; let the orchestrator replace it.

`meshrelay` serves `/metrics` and `/healthz` (`ok N sessions`) on `--admin`
(`127.0.0.1:9479`).

## Core metrics

Names are stable; labels carry outcome names only, never identifiers.

| Area | Metrics |
|---|---|
| Process | `meshtransit_build_info{version,revision,go_version,config_schema_version}`, `meshtransit_runtime_ready`, `meshtransit_runtime_role{role}`, `meshtransit_dependency_ready{component}`, `meshtransit_login_ready` |
| MTCP | `meshtransit_mtcp_handshakes_total{result}`, `meshtransit_mtcp_sessions_active`, `meshtransit_mtcp_messages_total{direction,type}`, `meshtransit_mtcp_map_stream_ends_total{reason}`, `meshtransit_mtcp_session_limits_total{limit}`, `meshtransit_mtcp_sessions_shed_total`, `meshtransit_mtcp_unproven_sessions_closed_total`, `meshtransit_mtcp_untrusted_forwarding_total`, `meshtransit_mtcp_control_key_not_after_timestamp_seconds`, `meshtransit_mtcp_sessions_device_expiring{within}` (`14d`, `1d`: connected Devices whose expiry is that close; sum over control replicas), `meshtransit_mtcp_map_names_degraded_total{reason}`, `meshtransit_mtcp_routed_filter_groups_omitted_total` (Site traffic groups left out of a router's full packet filter: its consumers of those Sites are refused) (`unlabeled_device`, `dropped_record`, `route_budget`; a rising `unlabeled_device` means a write path bypassed the Device label trigger, a rising `route_budget` a Network whose DNS zones and names pass the 248 domains or 15.5 KiB one client routes) |
| Control listener | `meshtransit_control_connections_active`, `meshtransit_control_connections_limit`, `meshtransit_control_connection_rejections_total` |
| Maps | `meshtransit_map_snapshots_total{source}`, `meshtransit_map_inventory_reads_total`, `meshtransit_map_inventory_policy_mismatches_total`, `meshtransit_map_connectivity_*` |
| Endpoints | `meshtransit_endpoint_announcements_total{outcome}` (`announced`, `deferred`, `unchanged`, `flushed`) |
| PostgreSQL | `meshtransit_postgres_operations_total{pool_role,operation,result}`, `…_operation_duration_seconds`, `meshtransit_postgres_pool_connections{pool_role,state}`, `…_pool_connections_max`, `…_pool_acquires_total{pool_role,result}` |
| Clocks | `meshtransit_postgres_clock_skew_seconds` (this host's clock minus the database's; positive when the host runs ahead), `…_clock_skew_round_trip_seconds`, `…_clock_skew_sampled_timestamp_seconds`, `…_clock_skew_samples_total{result}` ([clocks](#clocks)) |
| Operator steps | `meshtransit_postgres_role_memberships{pool_role}` (memberships of MeshTransit roles, none allowed; -1 when the read fails), `meshtransit_postgres_operator_steps_pending{pool_role}` (operator steps of applied migrations that do not hold, read in the background at most once a minute; -1 when the read fails), `meshtransit_postgres_function_version{pool_role,path}` (the function version the last call of `policy_publication`, `imported_policy_destinations`, `share_decision`, `device_alias_worker`, `alias_map_edges` or `sharing_dependencies` selected; below the newest while its operator step is pending) |
| Redis | `meshtransit_redis_commands_total{operation,result}`, `…_command_duration_seconds`, `meshtransit_redis_pool_connections{state}`, `…_pool_pending_requests`, `…_pool_timeouts_total`, `meshtransit_redis_subscriptions_active` |
| Wakeups | `meshtransit_revision_feed_*`, `meshtransit_connectivity_feed_*`: subscriber connected, watchers, wakeups, fan-out, reconnects |
| Revision worker | `meshtransit_revision_worker_ready_backlog_events`, `…_oldest_ready_event_age_seconds`, `…_delivery_attempts_total{result}` |
| Other workers | `meshtransit_<job>_worker_running` and `…_passes_total`, plus per-job counters, for `access_ledger`, `enforcement_ledger`, `contract_expiry`, `device_alias`, `private_endpoint` |
| Sites | `meshtransit_site_election_worker_running`, `…_passes_total`, `…_read_errors_total`, `…_elections_total` (a primary router changed), `…_write_errors_total`, `…_wakeups_total`; `meshtransit_site_election_sites{state}` (`served`, `degraded`: routers, none can serve now; `unserved`: no router the Site can use) and `meshtransit_site_election_routers{state}` (`usable`, `hold_down`, `draining`, `failed`, `ineligible`; one per router of each Site), from the last sweep that could read router health |
| Relay authority | `meshtransit_relay_authority_refreshes_total{result}`, `…_requests_total{result}`, `…_tickets_total{result}`, `…_revocations`, `…_last_refresh_timestamp_seconds` |
| API | `meshtransit_management_requests_active`, `…_limit`, `…_total{operation,result}`, `…_request_duration_seconds` |
| Sign-in | `meshtransit_browser_*`, `meshtransit_oidc_*` (login starts, callbacks, session issuance, expiry worker), `meshtransit_identity_*` (broker connections and requests) |

Go runtime and process metrics are included.

## Relay metrics

| Metric | Meaning |
|---|---|
| `meshrelay_sessions`, `meshrelay_routes` | Current sessions and routes |
| `meshrelay_handshakes_total{result}` | `ok`, `bad_ticket`, `overloaded`, `source_limited`, `replay`, … |
| `meshrelay_data_frames_total{result}` | `forwarded` and drop reasons, including `network_rate_limited` |
| `meshrelay_data_forwarded_bytes_total` | Bytes forwarded |
| `meshrelay_control_frames_total{result}`, `meshrelay_stream_events_total{result}`, `meshrelay_stun_requests_total{result}` | Control frames, TLS/WebSocket events, STUN |
| `meshrelay_sessions_closed_total{reason}` | `revoked`, `expired`, `idle`, `replaced`, … |
| `meshrelay_core_state_polls_total{result}`, `meshrelay_revocations` | Relay state from Core |
| `meshrelay_tls_certificate_expiry_timestamp_seconds` | Certificate expiry |

## Suggested alerts

| Alert | Expression (sketch) |
|---|---|
| Core not ready | `meshtransit_runtime_ready == 0` for 2 m |
| Control key expiring | `meshtransit_mtcp_control_key_not_after_timestamp_seconds - time() < 60*86400` |
| Control near capacity | `meshtransit_control_connections_active / meshtransit_control_connections_limit > 0.9`; any `meshtransit_control_connection_rejections_total` increase |
| Map streams failing | rate of `meshtransit_mtcp_map_stream_ends_total{reason="unavailable"}` > 0 |
| Policy mismatch in maps | `increase(meshtransit_map_inventory_policy_mismatches_total[15m]) > 0` |
| Untrusted proxy | sustained rate of `meshtransit_mtcp_untrusted_forwarding_total` (a proxy is missing from the trusted list) |
| Revisions not delivered | `meshtransit_revision_worker_oldest_ready_event_age_seconds > 60` |
| PostgreSQL | error rate of `meshtransit_postgres_operations_total` > 0; p99 duration > 1 s; pool acquired / max > 0.9 |
| Clock skew | `abs(meshtransit_postgres_clock_skew_seconds) > 1` for 10 m; `time() - meshtransit_postgres_clock_skew_sampled_timestamp_seconds > 300` (no recent sample) |
| MeshTransit role membership | `max(meshtransit_postgres_role_memberships) > 0` |
| Operator step forgotten | `max(meshtransit_postgres_operator_steps_pending) > 0` for 24 h (a step pending during a rollout is expected); `< 0` for 1 h means the check cannot read the steps |
| Redis | error rate > 0; p99 > 0.5 s; `…_pool_pending_requests > 0`; timeouts |
| A worker job stopped | `meshtransit_<job>_worker_running != 1` for an enabled job |
| Enforcement mismatch | rate of `meshtransit_enforcement_ledger_worker_audited_total` > 0 (Devices not enforcing what they were sent) |
| Site down | `max(meshtransit_site_election_sites{state=~"degraded|unserved"}) > 0` for 5 m (open the Site in the Console for each router's health); `increase(meshtransit_site_election_worker_elections_total[15m]) > 0` (a failover) |
| Relay | `meshrelay_core_state_polls_total{result!="ok"}` rising; `meshrelay_tls_certificate_expiry_timestamp_seconds > 0` and within 14 days; `network_rate_limited` drops |

## Clocks

Core decides every persisted time, and every comparison with one, on the
PostgreSQL clock ([architecture](../architecture/core.md#time)), so a Core
host whose clock drifts does not change who may do what or when something
expires. The host clock still bounds local timeouts, and a few early checks
on it can refuse a request the database would have accepted: a session
within the skew of its expiry, for example. Keep every Core host and the
database host synchronised (NTP or the platform's time service).

Each Core process with a PostgreSQL connection samples the database's
`clock_timestamp()` at start and then every minute, in the background, so a
slow or failing sample never delays startup or readiness. The sample is
corrected by half its round trip, which bounds its error:

| Metric | Meaning |
|---|---|
| `meshtransit_postgres_clock_skew_seconds` | This host's clock minus the database's at the last good sample; positive when the host runs ahead. Absent until a sample succeeds |
| `meshtransit_postgres_clock_skew_round_trip_seconds` | Round trip of that sample; the skew is accurate to half of it |
| `meshtransit_postgres_clock_skew_sampled_timestamp_seconds` | When that sample was taken, by this host's clock |
| `meshtransit_api_keys_active` | Live personal API keys of the Deployment (worker, read at most every 15 s; every replica reports the same value, aggregate with `max()`). Absent while the last read failed |
| `meshtransit_api_keys_active_by_digest_key{digest_key_id}` | Live personal API keys per digest key that verifies them, from the same refresh. A key ID without a series while the total is present verifies no live key and may leave the keyring. Absent while the last read failed |
| `meshtransit_postgres_clock_skew_samples_total{result}` | Samples by `success` or `error` |

A sample further than one second from the database logs a warning with
`error_code` `clock_skew_exceeded` and the measured `skew_seconds`; a failed
sample logs `clock_skew_sample_failed`.

## Logs

Core and `meshrelay` write JSON logs to standard error
(`MESHTRANSIT_LOG_LEVEL`, `--log-level`).

- **Core** is written not to log keys, tokens, cookies, OIDC codes,
  registration links, policy contents, DNS names, endpoints or topology, and
  its logger redacts the value of every attribute whose name looks sensitive (`error`, `email`,
  `query`, anything containing `key`, `token`, `secret`, `password`, `cookie`,
  `url`, …). Because the `error` value is redacted, diagnose with the
  `error_code` attribute, which names the failure; for configuration errors it
  is `invalid_configuration`, without the variable.
- **meshrelay** does not redact attribute values: error texts and, for ACME,
  its host name appear as they are.
