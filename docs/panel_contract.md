# Panel contract

The native client talks only to the versioned panel API under
`/api/client/v1`. A breaking change requires a new `/api/client/v2` prefix;
fields may be added to v1 only when an older client can safely ignore them.

## Contract source

JSON Schemas live in `contracts/schemas`, shared examples in
`contracts/fixtures`, and checked Rust types in `crates/contracts`. The Python
fixture check is intentionally standard-library-only so the panel can run it
without adding a runtime dependency.

Enums that select a network layer, route, connection mode, platform, update
requirement, or connection state are closed. An unknown value must stop the
operation and trigger a bootstrap/update check; it must never silently fall
back to another route.

## Security boundary

Candidate IDs are opaque and short-lived. The client never receives server
inventory, agent credentials, SSH details, or internal server IDs. Probe
results are advisory; the panel validates freshness and makes the final server
selection.

After an authenticated bootstrap, the native layer requests candidates for the
selected layer and measures their HTTPS probe endpoints without an
authorization header. All eligible candidates in the response (up to 20)
are probed concurrently. Each request has its own three-second timeout.
Successful measurements survive other endpoints timing out.
Results are cached independently for Tic and Stray
for no longer than five minutes or the earliest candidate expiry, whichever
comes first. The cache is cleared on login, logout, and peer rebinding.
Personal Tic mode uses the already bound user peer and therefore performs no
candidate request or latency probe.

The webview can request a refresh and display its progress, but cannot supply
probe results to a connection command. The native application replaces any
caller-provided values with its own current measurements before
`connections/start`. If a measurement is unavailable, the panel remains the
only authority allowed to select an alternate server.

The isolated HTTP flow test in `crates/client-application/tests/http_flow.rs`
exercises login, peer binding, candidate measurement, dynamic Stray start,
pin, stop, warm reconnect, unpin, peer unbinding, and logout through the real
`ClientApi` serialization boundary. It never uses production accounts, peers,
or endpoints.

### Connection-intent recovery

The additive recovery contract is gated by
`connection_intent_recovery_v1`. Authenticated bootstrap includes a capability
snapshot, and an Android background client can refresh the same snapshot with
`GET /api/client/v1/background/capabilities` using
`Authorization: Device <background token>`. A client may create a new recovery
operation only while the snapshot is present, enabled, and unexpired. Missing,
expired, explicitly disabled, `404`, and stable unsupported responses all mean
disabled for new work. They do not block exact replay, reconciliation,
cancellation, or cleanup of an operation already stored with its original
contract version and fingerprint.

Before an Android recovery coordinator sends each genuinely new background
start, it synchronizes the preferences from its durable intent template through
`POST /api/client/v1/background/device/sync-binding`. The route accepts only an
active Device credential (never the cleanup-only credential), infers the
device's existing binding and peer, and returns a success marker without tunnel
configuration, keys, or other secrets. An exact preference replay is a no-op,
including while that binding has an active lease; a conflicting active lease,
missing or invalid binding, or invalid preferences are terminal. A transient
agent mutation failure is the retryable stable code `binding_sync_failed`.
Reconciliation must precede this preflight: applied/exact replay operations skip
it, while `not_found` operations synchronize immediately before the panel start.
The durable coordinator retries the step and rechecks its generation after it,
so Stop can cancel without allowing a late start.

The capability `revision` is an opaque, persistent, monotonically increasing
server generation independent of wall-clock time. A greater revision replaces
an older snapshot. Equal revisions represent the same server generation and
are merged conservatively: `false` and the earlier expiry win. Clients must not
derive time from the revision.

Dynamic background recovery obtains candidates from
`GET /api/client/v1/background/server-candidates` with Device authorization.
The subsequent HTTPS probe requests never carry either Bearer or Device
authorization. A measured recovery start sends
`require_measured_selection: true`; legacy starts omit the field and retain the
existing default `false`. Recovery-aware starts also send
`recovery_contract_version` and the matching SHA-256 `request_fingerprint`.

`POST /api/client/v1/background/operations/reconcile` accepts the original
operation ID, kind (`start` or `stalled_stop`), contract version, fingerprint,
and `cancel_if_absent`. Its state is one of `not_found`, `pending`, `applying`,
`compensating`, `applied`, `terminal`, or `cancelled`; optional lease and retry
fields are authoritative server state. `operation_id_conflict` remains a common
error payload and is terminal. A verified dynamic AWG3 stall may be reported by
the stop request as `tunnel_data_plane_stalled`; other stop semantics remain
unchanged.

Connection-intent diagnostics use only the following stable event names:

- `connection.intent.started`;
- `connection.intent.retry_scheduled`;
- `connection.intent.network_wakeup`;
- `connection.intent.lease_replacement_started`;
- `connection.intent.recovered`;
- `connection.intent.cancelled`;
- `connection.intent.terminal_failure`;
- `connection.intent.slow_recovery_notified`.

`retry_scheduled` carries only a numeric attempt, a bounded delay in seconds,
and a stable reason class. Terminal and notification events carry only the
stable reason class. Unknown source codes map to `other`; raw error messages,
configuration, keys, credentials, endpoint addresses, and arbitrary source
codes are never copied into these event payloads.

A pinned Stray configuration and a temporary alternate lease are stored in
separate protected slots. Starting an alternate connection must never replace
the pinned configuration. Unbinding stops the local tunnel and clears both
slots only after the panel confirms the operation.

WireGuard configuration is a privileged native payload. It must pass directly
from the authenticated API layer to `TunnelController`; frontend state, common
error payloads, analytics, audit events, and application logs must never
contain it. Common errors contain exactly `request_id`, `code`, and `message`.
Android UI requests to the isolated VPN service have a 30-second reply
deadline. A timed-out start is cancelled by its unique client operation ID;
late replies are ignored and cannot leave a tunnel running behind an unlocked
UI or stop a newer connection. A separate 40-second watchdog recycles only the
Android VPN process if the native WireGuard backend itself stops responding.
Desktop helper IPC and every external route or interface command also have
finite deadlines. A stuck desktop helper exits after its watchdog deadline and
is restarted by launchd, systemd, or the Windows service recovery policy. The
independently hosted WireGuard tunnel is not stopped merely because its manager
was recycled. Failed and partially completed local stops remain in `Stopping`;
the application retries cleanup and the same idempotent panel operation every
30 seconds until the connection state is reconciled. When an AWG3 start ends
with `tunnel_handshake_timeout`, its compensating `connections/stop` request
includes that optional `failure_code`. Other stops omit it. This lets the panel
recycle a peer immediately without mistaking a short user-requested session for
a failed handshake. For a pinned Stray peer, the panel preserves the saved peer
but requires an explicitly approved alternate after such a timeout instead of
immediately reusing the failed saved connection. The saved peer becomes
retryable again after the panel cooldown. After the compensating stop succeeds,
the client removes the failed dynamic configuration from its offline cache. A
pinned configuration is preserved, but its operation-ID reuse is blocked for
the same cooldown. Offline start stays blocked until a later successful online
reissue refreshes the saved configuration, so it cannot bypass the server-side
peer reset. The same cache invalidation or pinned block is applied when an
offline AWG3 start reaches the handshake timeout and local cleanup succeeds.

## Diagnostic reports

Android records `runtime.auth_channel_closed` with the first local private-IPC
closure reason (EOF, request cancellation/deadline, framing/queue failure or
rejected response/control). Codes are fixed strings; frame bodies and tokens
are never included. Later cleanup cannot overwrite the first reason. The UI
continues to block Start after a real channel closure. A native Start timeout
alone is not evidence that this authenticated channel closed.

Recovery-v2 redundant Stop checks pending cleanup using the existing coalescing
scheduler at one-second intervals. It still waits for the required server ACK;
failed Start and total-loss cleanup do not become normal asynchronous Stop.

An authenticated device can explicitly send a bounded diagnostic report to:

```text
POST /api/client/v1/diagnostics
Authorization: Bearer <access token>
Content-Type: application/json
```

The native layer assembles the report; the webview never receives log contents.
Reports contain structured application events and, when readable, the bounded
tail of the privileged tunnel helper log. Passwords, session tokens, and
WireGuard configuration must never be logged. The panel applies a second
redaction pass, accepts at most 512 KiB once per minute per device, keeps five
reports per device for no longer than 30 days, and exposes them only to an
administrator. Android also persists background reports after tunnel stops,
unexpected VPN-process interruptions, and six-hour checkpoints. Interrupted
reports end at the last durable data-plane observation and retain historical
memory samples without attributing the replacement process to the lost
session. A terminal connection-start failure queues one report
with the `connection_start_failed` trigger and no tunnel-session metadata;
repeated failures share that device-scoped pending report and are rate-limited
to one new report per device per 15 minutes. The current device identifier is
supplied by the authenticated UI, so the report remains durable even while its
background credential is temporarily unavailable. Android first persists a
small device-scoped request with `fsync`, then snapshots the logs and resource
state into the full pending report before acknowledging the enqueue. A
persisted system job in the VPN process recovers an interrupted request and
uploads the report. UI preflight, Quick Settings, and sticky-restore failures
use the same deduplicated queue; a background start keeps the service alive
until that durable snapshot succeeds or reports a storage failure. Invalid
request markers are retained under quarantine names and do not block later
reports. Pending requests and reports are retained until upload succeeds, while
only the three newest confirmed reports remain on the device. The UI waits at
most five seconds for a start-failure snapshot before becoming interactive;
durable report creation continues in the VPN process after that deadline. New
clients also attach a `session_delta` resource snapshot. Desktop counters are
captured at process start and report creation. Android additionally reports
UID-level CPU, network, and system-provided charge estimates, plus current and
kernel peak RSS for the UI and VPN processes. A bounded memory time series is
written to the existing rotating native log at tunnel start, fixed uptime
milestones, UI task removal, and physical-network changes; it does not create
extra reports or change the six-hour upload interval.

One connection-intent report is queued for an episode at the first scheduled
backoff of at least 300 seconds or, if that has not happened, at the first
terminal failure. Its payload contains only the safe `connection.intent.*`
events above and omits helper logs, incident snapshots, configuration, secrets,
addresses, and full error messages. The first slow backoff may also emit one
user notification. Repeated retries and a later terminal result cannot create
another report or notification for that episode. A successful handshake or a
new explicit Start resets suppression. Existing device/session upload rate
limits still apply.

Tunnel-session reports may also carry the dynamic `connection_lease_id` and a
bounded incident snapshot. Desktop keeps at most three detailed stalls per
session and aggregates later occurrences; Android writes the same bounded
events from its AWG3 telemetry ring. Android omits endpoint hosts entirely and
records only the numeric port; server agents use a keyed server-local HMAC when
they need to correlate changes of a remote endpoint without disclosing its
address. A manually requested report created while a tunnel is active includes
the current lease identifier and only that lease's incident entries, including
the native VPN-process journal on Android, so the panel can correlate the same
server history as for an automatic report. Incident capture does not trigger an
extra upload: the existing tunnel-stop, six-hour, and manual paths remain the
only report triggers.
For `cpu_average_basis_points`, `10000` means one fully occupied logical CPU;
multithreaded work can legitimately exceed that value.

## Compatibility

- Unknown optional object fields are ignored by v1 clients.
- Required fields cannot be removed or change meaning in v1.
- Unknown routing or security enums are rejected.
- Timestamps use UTC RFC 3339.
- `operation_id` makes connection mutations idempotent.
- Artifact downloads stay on authenticated relative `/api/client/v1` URLs.

## Application updates

Bootstrap remains the source of update policy. `update_available` tells the
client to display an offer, while `required` blocks new tunnel connections
until a compatible version is installed. Disabling automatic updates does not
hide that offer and does not bypass a required update.

Authenticated bootstrap requests from update-capable clients include:

```text
X-Nelomai-App-Version: <running semantic version>
```

The panel records this value before calculating compatibility. The header is
optional for older clients and never replaces the signed manifest version
check performed by the updater.

Native clients request a dynamic updater manifest from:

```text
GET /api/client/v1/updates/manifest/{target}/{current_version}
Authorization: Bearer <access token>
```

The panel returns `204` when no update is available. Otherwise it returns the
signed manifest described by `update-manifest.schema.json`. Its artifact URL
must remain under:

```text
https://nelomai.ru/api/client/v1/updates/artifacts/{artifact}
```

The same bearer header is used for the artifact request. The client rejects a
different origin, credentials embedded in the URL, query strings, fragments,
and paths outside this prefix before sending the token. Desktop packages are
verified by the Tauri updater using its embedded public key. An Android
manifest additionally contains `sha256` and `size_bytes`; its `signature`
field is the SHA-256 fingerprint of the APK signing certificate. Android
checks all three values before opening the system installer.
