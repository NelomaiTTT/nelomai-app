package ru.nelomai.tunnel

import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ResultReceiver
import androidx.core.content.ContextCompat
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

internal const val SERVICE_RESULT_OK = 1
internal const val SERVICE_RESULT_ERROR = 2

internal fun androidServiceDispatchErrorCode(): String =
    "android_service_dispatch_unavailable"

internal const val EXTRA_RESULT_RECEIVER = "result_receiver"
internal const val EXTRA_API_VERSION = "api_version"
internal const val EXTRA_FAILED_START_OPERATION_ID = "failed_start_operation_id"
internal const val EXTRA_STOP_SEAL_REPLY = "stop_seal_reply"
internal const val EXTRA_LOCAL_STOP_RECEIPT = "local_stop_receipt"
internal const val EXTRA_LEGACY_STOP_ONLY = "legacy_stop_only"
internal const val EXTRA_START_SOURCE = "start_source"
internal const val EXTRA_CONFIGURATION = "configuration"
internal const val EXTRA_OPTIONS = "options"
internal const val EXTRA_CACHE_QUICK_ACTION = "cache_quick_action"
internal const val EXTRA_QUICK_ACTION_VALID_UNTIL = "quick_action_valid_until"
internal const val EXTRA_QUICK_CONNECTION = "quick_connection"
internal const val EXTRA_REDUNDANCY = "redundancy"
internal const val EXTRA_POLICY_SESSION_ID = "policy_session_id"
internal const val EXTRA_POLICY_OUTCOME = "policy_outcome"
internal const val EXTRA_POLICY_DEADLINE = "policy_deadline"
internal const val EXTRA_QUICK_PLAN_EPOCH = "quick_plan_epoch"
internal const val EXTRA_QUICK_CLEAR_DEADLINE = "quick_clear_deadline"
internal const val EXTRA_POLICY_REPLY_OWNER = "policy_reply_owner"
internal const val EXTRA_RESERVE_PREFERENCE = "reserve_preference"
internal const val EXTRA_PROBE = "probe"
internal const val EXTRA_STATE = "state"
internal const val EXTRA_DURATION_MILLIS = "duration_millis"
internal const val EXTRA_ERROR_CODE = "error_code"
internal const val EXTRA_RECEIVED_BYTES = "received_bytes"
internal const val EXTRA_SENT_BYTES = "sent_bytes"
internal const val EXTRA_LATEST_HANDSHAKE_EPOCH_MILLIS = "latest_handshake_epoch_millis"
internal const val EXTRA_PROBE_TARGET = "probe_target"
internal const val EXTRA_PANEL_BASE = "panel_base"
internal const val EXTRA_TOKEN = "token"
internal const val EXTRA_DEVICE_ID = "device_id"
internal const val EXTRA_EXPIRES_AT_UNIX = "expires_at_unix"
internal const val EXTRA_CONFIGURED = "configured"
internal const val EXTRA_CREDENTIAL_REVISION = "credential_revision"
internal const val EXTRA_INSTALL_SECRET = "install_secret"
internal const val EXTRA_ACCESS_TOKEN = "access_token"
internal const val EXTRA_REFRESH_TOKEN = "refresh_token"
internal const val EXTRA_AUTH_RESPONSE = "auth_response"
internal const val EXTRA_OWNER_OPERATION = "owner_operation"
internal const val EXTRA_OWNER_CANCEL_EPOCH = "owner_cancel_epoch"
internal const val EXTRA_OWNER_PROVISION_MODE = "owner_provision_mode"
internal const val EXTRA_CAPABILITY_REVISION = "capability_revision"
internal const val EXTRA_CAPABILITY_ENABLED = "capability_enabled"
internal const val EXTRA_CAPABILITY_EXPIRES_AT = "capability_expires_at"
internal const val EXTRA_MUTATION_READY = "mutation_ready"
internal const val EXTRA_MUTATION_PENDING = "mutation_pending"
internal const val EXTRA_LOGOUT_PENDING = "logout_pending"
internal const val EXTRA_CHANGED = "changed"
internal const val EXTRA_STATE_CHANGE_REVISION = "state_change_revision"
internal const val EXTRA_DNS_SERVERS = "dns_servers"
internal const val EXTRA_CLIENT_OPERATION_ID = "client_operation_id"
internal const val EXTRA_GENERATION = "generation"
internal const val EXTRA_DESIRED_ACTIVE = "desired_active"
internal const val EXTRA_CONNECTION_INTENT_STATUS = "connection_intent_status"
internal const val EXTRA_LEASE_PHASE = "lease_phase"
internal const val EXTRA_NEXT_RETRY_AT_UNIX = "next_retry_at_unix"
internal const val EXTRA_LAST_ERROR_CODE = "last_error_code"
internal const val EXTRA_RESERVE_STATE = "reserve_state"
internal const val EXTRA_REDUNDANT_SESSION_OWNED = "redundant_session_owned"
internal const val EXTRA_LOGOUT_OWNERSHIP = "logout_ownership"
internal const val EXTRA_ACCOUNT_SCOPE = "account_scope"
internal const val EXTRA_LAYER = "layer"
internal const val EXTRA_TIC_CONNECTION_MODE = "tic_connection_mode"
internal const val EXTRA_ROUTE_MODE = "route_mode"
internal const val EXTRA_EGRESS_MODE = "egress_mode"
internal const val EXTRA_ALLOW_ALTERNATE = "allow_alternate"
internal const val EXTRA_SYNC_BINDING_PREFERENCES = "sync_binding_preferences"
private const val QUICK_DNS_UPDATE_TIMEOUT_MILLIS = 3_000L
private const val METRICS_REQUEST_TIMEOUT_MILLIS = 1_800L
private const val UDP_REBIND_REQUEST_TIMEOUT_MILLIS = 3_250L
private const val SERVICE_REQUEST_TIMEOUT_MILLIS = OWNED_POLICY_REQUEST_TIMEOUT_MILLIS
private const val SERVICE_REQUEST_TIMEOUT_ERROR = "tunnel_service_timeout"
private const val CREDENTIAL_MUTATION_NETWORK_STEPS = 3L
private const val CREDENTIAL_MUTATION_COMPLETION_SLACK_MILLIS = 5_000L

internal fun backgroundCredentialMutationTimeoutMillis(): Long =
    CREDENTIAL_MUTATION_NETWORK_STEPS *
        (BACKGROUND_CONNECT_TIMEOUT_MILLIS + BACKGROUND_READ_TIMEOUT_MILLIS).toLong() +
        CREDENTIAL_MUTATION_COMPLETION_SLACK_MILLIS

internal enum class BackgroundLogoutOwnership(val wireName: String) {
    NATIVE("native"),
    NOT_OWNED("not_owned"),
    ;

    companion object {
        fun fromWireName(value: String?): BackgroundLogoutOwnership = values().firstOrNull {
            it.wireName == value
        } ?: throw IllegalArgumentException("invalid_background_logout_ownership")
    }
}

internal class ServiceRequestCompletion {
    private val completed = AtomicBoolean(false)

    fun finish(action: () -> Unit): Boolean {
        if (!completed.compareAndSet(false, true)) return false
        action()
        return true
    }
}

internal data class ConnectionIntentCancelServiceRequest(
    val action: String,
    val generation: Long?,
)

internal fun cancelConnectionIntentServiceRequest(
    generation: Long?,
): ConnectionIntentCancelServiceRequest = ConnectionIntentCancelServiceRequest(
    action = if (generation == null) {
        NelomaiVpnService.ACTION_CANCEL_CURRENT_CONNECTION_INTENT
    } else {
        NelomaiVpnService.ACTION_CANCEL_CONNECTION_INTENT
    },
    generation = generation,
)

internal object TunnelServiceClient {
    fun applyOwnedRedundantPolicy(
        context: Context,
        args: OwnedRedundantPolicyArgs,
        onSuccess: (String) -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_APPLY_OWNED_REDUNDANT_POLICY)
            .putExtra(EXTRA_API_VERSION, args.apiVersion)
            .putExtra(EXTRA_CLIENT_OPERATION_ID, args.operationId)
            .putExtra(EXTRA_POLICY_SESSION_ID, args.sessionId)
            .putExtra(EXTRA_POLICY_REPLY_OWNER, Bundle().apply { putBinder("owner", android.os.Binder()) })
            .putExtra(EXTRA_POLICY_DEADLINE, android.os.SystemClock.elapsedRealtime() + SERVICE_REQUEST_TIMEOUT_MILLIS)
            .putExtra(EXTRA_QUICK_CONNECTION, args.connection.toBundle())
            .putExtra(EXTRA_OPTIONS, args.options.toBundle()),
        { onSuccess(it.getString(EXTRA_POLICY_OUTCOME) ?: "failed") }, onError,
        onTimeout = { cancelOwnedRedundantPolicy(context, args.operationId) })

    fun cancelOwnedRedundantPolicy(context: Context, operationId: String) = dispatch(context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_CANCEL_OWNED_REDUNDANT_POLICY)
            .putExtra(EXTRA_CLIENT_OPERATION_ID, operationId))

    fun toggleConnectionIntent(
        context: Context,
        onSuccess: (ConnectionIntentServiceStatus) -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_QUICK_TOGGLE),
        { onSuccess(it.toConnectionIntentServiceStatus()) },
        onError,
        foreground = !QuickTunnelController.desiredActive(context.applicationContext),
    )

    fun beginConnectionIntent(
        context: Context,
        args: BeginConnectionIntentArgs,
        onSuccess: (ConnectionIntentServiceStatus) -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_BEGIN_CONNECTION_INTENT)
            .putExtra(EXTRA_API_VERSION, args.apiVersion)
            .putExtra(EXTRA_DEVICE_ID, args.template.deviceId)
            .putExtra(EXTRA_ACCOUNT_SCOPE, args.template.accountScope)
            .putExtra(EXTRA_LAYER, args.template.layer)
            .putExtra(EXTRA_TIC_CONNECTION_MODE, args.template.ticConnectionMode)
            .putExtra(EXTRA_ROUTE_MODE, args.template.routeMode)
            .putExtra(EXTRA_EGRESS_MODE, args.template.egressMode)
            .putExtra(EXTRA_ALLOW_ALTERNATE, args.template.allowAlternate)
            .putExtra(
                EXTRA_SYNC_BINDING_PREFERENCES,
                args.template.syncBindingPreferences,
            )
            .putExtra(EXTRA_OPTIONS, args.template.options.toBundle()),
        { onSuccess(it.toConnectionIntentServiceStatus()) },
        onError,
        foreground = true,
    )

    fun cancelConnectionIntent(
        context: Context,
        generation: Long,
        onSuccess: (ConnectionIntentServiceStatus) -> Unit,
        onError: (String) -> Unit,
    ) = cancelConnectionIntent(
        context,
        cancelConnectionIntentServiceRequest(generation),
        onSuccess,
        onError,
    )

    fun cancelCurrentConnectionIntent(
        context: Context,
        onSuccess: (ConnectionIntentServiceStatus) -> Unit,
        onError: (String) -> Unit,
    ) = cancelConnectionIntent(
        context,
        cancelConnectionIntentServiceRequest(generation = null),
        onSuccess,
        onError,
    )

    private fun cancelConnectionIntent(
        context: Context,
        request: ConnectionIntentCancelServiceRequest,
        onSuccess: (ConnectionIntentServiceStatus) -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(request.action)
            .apply { request.generation?.let { putExtra(EXTRA_GENERATION, it) } },
        { onSuccess(it.toConnectionIntentServiceStatus()) },
        onError,
    )

    fun connectionIntentStatus(
        context: Context,
        onSuccess: (ConnectionIntentServiceStatus) -> Unit,
        onError: (String) -> Unit,
    ) {
        IdleConnectionIntentProjection.open(context).read()?.let {
            onSuccess(it)
            return
        }
        requestBundle(
            context,
            ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
                .setAction(NelomaiVpnService.ACTION_CONNECTION_INTENT_STATUS),
            { onSuccess(it.toConnectionIntentServiceStatus()) },
            onError,
        )
    }

    fun releaseRedundantStandby(
        context: Context,
        onSuccess: (ConnectionIntentServiceStatus) -> Unit,
        onError: (String) -> Unit,
        reservePreference: Boolean? = null,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_RELEASE_REDUNDANT_STANDBY)
            .apply { reservePreference?.let { putExtra(EXTRA_RESERVE_PREFERENCE, it) } },
        { onSuccess(it.toConnectionIntentServiceStatus()) },
        onError,
    )

    fun start(
        context: Context,
        args: StartTunnelArgs,
        onSuccess: (SessionState, Long) -> Unit,
        onError: (String) -> Unit,
    ) {
        val configuration = args.configuration.copyOf()
        val redundant = args.redundancy?.copyForServiceTransport()
        // Redundant ownership, cancellation and durable stop fences all use the
        // server start operation. Core can supply the same identity for a legacy Start.
        val clientOperationId = redundant?.operationId ?: args.clientOperationId ?: UUID.randomUUID().toString()
        try {
            requestBundle(
                context,
                ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
                    .setAction(NelomaiVpnService.ACTION_CLIENT_START)
                    .putExtra(EXTRA_API_VERSION, args.apiVersion)
                    .putExtra(EXTRA_CLIENT_OPERATION_ID, clientOperationId)
                    .putExtra(EXTRA_START_SOURCE, args.startSource)
                    .putExtra(EXTRA_CONFIGURATION, configuration)
                    .putExtra(EXTRA_OPTIONS, args.options.toBundle())
                    .putExtra(EXTRA_CACHE_QUICK_ACTION, args.cacheQuickAction)
                    .putExtra(
                        EXTRA_QUICK_ACTION_VALID_UNTIL,
                        args.quickActionValidUntilUnix ?: Long.MIN_VALUE,
                    )
                    .putExtra(EXTRA_QUICK_CONNECTION, args.quickConnection?.toBundle())
                    .putExtra(EXTRA_REDUNDANCY, redundant?.toBundle()),
                { result ->
                    val state = SessionState.values().firstOrNull {
                        it.wireName == result.getString(EXTRA_STATE)
                    } ?: SessionState.FAILED
                    onSuccess(state, result.getLong(EXTRA_DURATION_MILLIS))
                },
                onError,
                foreground = true,
                timeoutError = "tunnel_start_timeout",
                onTimeout = { cancelClientStart(context, clientOperationId) },
            )
        } finally {
            args.clearSensitiveConfigurations()
            configuration.fill(0)
            redundant?.standby?.configuration?.fill(0)
        }
    }

    fun retryProtectedConnection(context: Context, onSuccess: () -> Unit, onError: (String) -> Unit) =
        requestBundle(context, ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_ENSURE_RUNNING).putExtra("manual_retry", true),
            { onSuccess() }, killSwitchTransportError("recovery", onError))

    fun setKillSwitchPreference(context: Context, enabled: Boolean, confirmed: Boolean,
        onSuccess: (Bundle) -> Unit, onError: (String) -> Unit) = requestBundle(context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_KILL_SWITCH_PREFERENCE)
            .putExtra("enabled", enabled).putExtra("confirmed", confirmed),
        onSuccess, killSwitchTransportError(if (enabled) "enable" else "disable", onError))

    private fun killSwitchTransportError(stage: String, onError: (String) -> Unit): (String) -> Unit = { code ->
        val reason = when (code) {
            androidServiceDispatchErrorCode() -> "service_dispatch_unavailable"
            SERVICE_REQUEST_TIMEOUT_ERROR -> "service_timeout"
            else -> null
        }
        if (reason != null) {
            runCatching { KillSwitchDiagnostic(stage, "failed", "unknown", reason).record() }
        }
        onError(code)
    }

    // Keep the six-argument JVM entry point for callers without a seal receiver.
    @JvmOverloads
    fun stop(
        context: Context,
        apiVersion: Int,
        onSuccess: (SessionState, Long) -> Unit,
        onError: (String) -> Unit,
        legacyOnly: Boolean = false,
        failedStartOperationId: String? = null,
        sealReply: ResultReceiver? = null,
    ) {
        val receipts = LocalStopReceipts.open(context.applicationContext)
        val receipt = if (legacyOnly) null else receipts.create()
        requestBundle(
            context,
            ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
                .setAction(NelomaiVpnService.ACTION_CLIENT_STOP)
                .putExtra(EXTRA_API_VERSION, apiVersion)
                .putExtra(EXTRA_LEGACY_STOP_ONLY, legacyOnly)
                .apply { if (sealReply != null) putExtra(EXTRA_STOP_SEAL_REPLY, sealReply) }
                .putExtra(EXTRA_FAILED_START_OPERATION_ID, failedStartOperationId)
                .putExtra(EXTRA_LOCAL_STOP_RECEIPT, receipt),
            { result ->
                receipts.consume(receipt)
                val state = SessionState.values().firstOrNull {
                    it.wireName == result.getString(EXTRA_STATE)
                } ?: SessionState.FAILED
                onSuccess(state, result.getLong(EXTRA_DURATION_MILLIS))
            },
            { code ->
                val stopped = receipts.consume(receipt)
                if (legacyOnly || code != SERVICE_REQUEST_TIMEOUT_ERROR) onError(code)
                else if (stopped) onSuccess(SessionState.STOPPED, 45_000)
                else TunnelStatusTransport.request(context, apiVersion, { status ->
                    // Re-observe after the owner's 40s fallback. IPC EOF is never proof.
                    if (status.getString(EXTRA_STATE) == SessionState.STOPPED.wireName &&
                        status.getString("kill_switch_state") == "off") onSuccess(SessionState.STOPPED, 45_000)
                    else onError("tunnel_stop_unconfirmed")
                }, { onError("tunnel_stop_unconfirmed") })
            },
            timeoutMillis = if (legacyOnly) SERVICE_REQUEST_TIMEOUT_MILLIS else 45_000L,
        )
    }

    fun status(
        context: Context,
        apiVersion: Int,
        onSuccess: (SessionState, Long) -> Unit,
        onError: (String) -> Unit,
    ) = TunnelStatusTransport.request(
        context,
        apiVersion,
        { result ->
            val state = SessionState.values().firstOrNull {
                it.wireName == result.getString(EXTRA_STATE)
            } ?: SessionState.FAILED
            onSuccess(state, result.getLong(EXTRA_DURATION_MILLIS))
        },
        onError,
    )

    fun metrics(
        context: Context,
        apiVersion: Int,
        probe: Boolean,
        onSuccess: (Long, Long, Long?, String?) -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_CLIENT_METRICS)
            .putExtra(EXTRA_API_VERSION, apiVersion)
            .putExtra(EXTRA_PROBE, probe),
        { result ->
            onSuccess(
                result.getLong(EXTRA_RECEIVED_BYTES),
                result.getLong(EXTRA_SENT_BYTES),
                result.getLong(EXTRA_LATEST_HANDSHAKE_EPOCH_MILLIS)
                    .takeIf { result.containsKey(EXTRA_LATEST_HANDSHAKE_EPOCH_MILLIS) },
                result.getString(EXTRA_PROBE_TARGET),
            )
        },
        onError,
        timeoutMillis = METRICS_REQUEST_TIMEOUT_MILLIS,
    )

    fun rebindUdp(
        context: Context,
        apiVersion: Int,
        onSuccess: (SessionState, Long) -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_CLIENT_REBIND_UDP)
            .putExtra(EXTRA_API_VERSION, apiVersion),
        { result ->
            val state = SessionState.values().firstOrNull {
                it.wireName == result.getString(EXTRA_STATE)
            } ?: SessionState.FAILED
            onSuccess(state, result.getLong(EXTRA_DURATION_MILLIS))
        },
        onError,
        timeoutMillis = UDP_REBIND_REQUEST_TIMEOUT_MILLIS,
    )

    fun configureBackground(
        context: Context,
        args: BackgroundCredentialArgs,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_CONFIGURE_BACKGROUND)
            .putExtra(EXTRA_API_VERSION, args.apiVersion)
            .putExtra(EXTRA_CREDENTIAL_REVISION, args.expectedRevision)
            .putExtra(EXTRA_DEVICE_ID, args.deviceId)
            .putExtra(EXTRA_PANEL_BASE, args.panelBase)
            .putExtra(EXTRA_TOKEN, args.token)
            .putExtra(EXTRA_EXPIRES_AT_UNIX, args.expiresAtUnix)
            .putExtra(EXTRA_INSTALL_SECRET, args.installSecret)
            .putExtra(EXTRA_CAPABILITY_REVISION, args.capabilityRevision)
            .putExtra(EXTRA_CAPABILITY_ENABLED, args.capabilityEnabled)
            .putExtra("dns46_dot_json", args.dns46DotJson)
            .putExtra(EXTRA_CAPABILITY_EXPIRES_AT, args.capabilityExpiresAt),
        { onSuccess() },
        onError,
    )

    fun backgroundCredentialStatus(
        context: Context,
        onSuccess: (Boolean, Long, Boolean, Boolean, Long, Boolean, Long?, String?, Long?) -> Unit,
        onError: (String) -> Unit,
        onLogoutPending: (() -> Unit)? = null,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_BACKGROUND_STATUS),
        {
            if (it.getBoolean(EXTRA_LOGOUT_PENDING) && onLogoutPending != null) {
                onLogoutPending()
                return@requestBundle
            }
            val configured = it.getBoolean(EXTRA_CONFIGURED)
            onSuccess(
                configured,
                it.getLong(EXTRA_CREDENTIAL_REVISION),
                it.getBoolean(EXTRA_MUTATION_READY),
                it.getBoolean(EXTRA_MUTATION_PENDING),
                it.getLong(EXTRA_CAPABILITY_REVISION),
                it.getBoolean(EXTRA_CAPABILITY_ENABLED),
                it.getLong(EXTRA_CAPABILITY_EXPIRES_AT).takeIf { value ->
                    value != Long.MIN_VALUE
                },
                if (configured) it.getString(EXTRA_DEVICE_ID) else null,
                if (configured) it.getLong(EXTRA_EXPIRES_AT_UNIX) else null,
            )
        },
        onError,
    )

    fun rotateBackground(
        context: Context,
        expectedRevision: Long,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_ROTATE_BACKGROUND)
            .putExtra(EXTRA_CREDENTIAL_REVISION, expectedRevision),
        { onSuccess() },
        onError,
        timeoutMillis = backgroundCredentialMutationTimeoutMillis(),
    )

    fun provisionBackground(
        context: Context,
        args: BackgroundUiProvisionArgs,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_PROVISION_BACKGROUND)
            .putExtra(EXTRA_API_VERSION, args.apiVersion)
            .putExtra(EXTRA_CREDENTIAL_REVISION, args.expectedRevision)
            .putExtra(EXTRA_DEVICE_ID, args.deviceId)
            .putExtra(EXTRA_PANEL_BASE, args.panelBase)
            .putExtra(EXTRA_ACCESS_TOKEN, args.accessToken)
            .putExtra(EXTRA_OWNER_OPERATION, args.ownerOperation)
            .putExtra(EXTRA_OWNER_PROVISION_MODE, args.mode)
            .putExtra(EXTRA_INSTALL_SECRET, args.installSecret)
            .putExtra(EXTRA_CAPABILITY_REVISION, args.capabilityRevision)
            .putExtra(EXTRA_CAPABILITY_ENABLED, args.capabilityEnabled)
            .putExtra("dns46_dot_json", args.dns46DotJson)
            .putExtra(EXTRA_CAPABILITY_EXPIRES_AT, args.capabilityExpiresAt),
        { onSuccess() },
        onError,
        timeoutMillis = backgroundCredentialMutationTimeoutMillis(),
    )

    fun recoverBackgroundSession(
        context: Context,
        installSecret: String,
        ownerOperation: String,
        onSuccess: (String) -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_RECOVER_BACKGROUND_SESSION)
            .putExtra(EXTRA_INSTALL_SECRET, installSecret)
            .putExtra(EXTRA_OWNER_OPERATION, ownerOperation),
        { result ->
            onSuccess(
                requireNotNull(result.getString(EXTRA_AUTH_RESPONSE)),
            )
        },
        onError,
        timeoutMillis = backgroundCredentialMutationTimeoutMillis(),
    )

    fun clearBackground(
        context: Context,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_CLEAR_BACKGROUND),
        { onSuccess() },
        onError,
    )

    fun beginBackgroundLogout(
        context: Context,
        cancelEpoch: Long,
        onSuccess: (BackgroundLogoutOwnership) -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_BEGIN_BACKGROUND_LOGOUT)
            .putExtra(EXTRA_OWNER_CANCEL_EPOCH, cancelEpoch),
        { result ->
            onSuccess(
                BackgroundLogoutOwnership.fromWireName(
                    result.getString(EXTRA_LOGOUT_OWNERSHIP),
                ),
            )
        },
        onError,
    )

    fun clearQuickPlan(
        context: Context,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
        deadlineElapsedMs: Long? = null,
    ) {
        val now = android.os.SystemClock.elapsedRealtime()
        if (deadlineElapsedMs != null && deadlineElapsedMs <= now) {
            onError(SERVICE_REQUEST_TIMEOUT_ERROR)
            return
        }
        val intent = ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_CLEAR_QUICK_PLAN)
        val timeout = if (deadlineElapsedMs != null) {
            intent.putExtra(EXTRA_QUICK_CLEAR_DEADLINE, deadlineElapsedMs)
            minOf(deadlineElapsedMs - now, SERVICE_REQUEST_TIMEOUT_MILLIS)
        } else {
            // Login/unbind invalidate the previous plan before the service IPC.
            // Logout uses its own journal and bounded deadline.
            runCatching { QuickPlanEpoch(context).advance() }
                .onSuccess { intent.putExtra(EXTRA_QUICK_PLAN_EPOCH, it) }
                .onFailure { TunnelLog.warning("quick_plan.epoch_write_failed") }
            SERVICE_REQUEST_TIMEOUT_MILLIS
        }
        requestBundle(context, intent, {
            if (deadlineElapsedMs != null && android.os.SystemClock.elapsedRealtime() >= deadlineElapsedMs) {
                onError(SERVICE_REQUEST_TIMEOUT_ERROR)
            } else {
                onSuccess()
            }
        }, onError, timeoutMillis = timeout)
    }

    fun updateQuickDns(
        context: Context,
        dnsServers: ArrayList<String>,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_UPDATE_QUICK_DNS)
            .putStringArrayListExtra(EXTRA_DNS_SERVERS, dnsServers),
        { onSuccess() },
        onError,
        timeoutMillis = QUICK_DNS_UPDATE_TIMEOUT_MILLIS,
    )

    fun prepareQuickPlan(context: Context, args: PrepareQuickPlanArgs,
        onSuccess: () -> Unit, onError: (String) -> Unit,
    ) {
        val epoch = runCatching { QuickPlanEpoch(context).current() }.getOrElse {
            onError("quick_plan_read_failed")
            return
        }
        requestBundle(context,
            ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
                .setAction(NelomaiVpnService.ACTION_PREPARE_QUICK_PLAN)
                .putExtra(EXTRA_QUICK_PLAN_EPOCH, epoch)
                .putExtra(EXTRA_API_VERSION, args.apiVersion)
                .putExtra(EXTRA_DEVICE_ID, args.deviceId)
                .putExtra(EXTRA_QUICK_CONNECTION, args.connection.toBundle())
                .putExtra(EXTRA_OPTIONS, args.options.toBundle())
                .apply { args.reserveEnabled?.let { putExtra(EXTRA_RESERVE_PREFERENCE, it) } },
            { onSuccess() }, onError)
    }

    fun takeQuickStateChange(
        context: Context,
        onSuccess: (Boolean, Long) -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_TAKE_STATE_CHANGE),
        {
            onSuccess(
                it.getBoolean(EXTRA_CHANGED),
                it.getLong(EXTRA_STATE_CHANGE_REVISION),
            )
        },
        onError,
    )

    fun acknowledgeQuickStateChange(
        context: Context,
        revision: Long,
        onSuccess: (Long) -> Unit,
        onError: (String) -> Unit,
    ) = requestBundle(
        context,
        ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
            .setAction(NelomaiVpnService.ACTION_ACKNOWLEDGE_STATE_CHANGE)
            .putExtra(EXTRA_STATE_CHANGE_REVISION, revision),
        { onSuccess(it.getLong(EXTRA_STATE_CHANGE_REVISION)) },
        onError,
    )

    private fun requestBundle(
        context: Context,
        intent: Intent,
        onSuccess: (Bundle) -> Unit,
        onError: (String) -> Unit,
        foreground: Boolean = false,
        timeoutMillis: Long = SERVICE_REQUEST_TIMEOUT_MILLIS,
        timeoutError: String = SERVICE_REQUEST_TIMEOUT_ERROR,
        onTimeout: () -> Unit = {},
    ) {
        val completion = ServiceRequestCompletion()
        val handler = Handler(Looper.getMainLooper())
        lateinit var timeout: Runnable
        fun finish(action: () -> Unit) {
            completion.finish {
                handler.removeCallbacks(timeout)
                action()
            }
        }
        timeout = Runnable {
            finish {
                try {
                    onTimeout()
                } finally {
                    onError(timeoutError)
                }
            }
        }
        val receiver = object : ResultReceiver(handler) {
            override fun onReceiveResult(resultCode: Int, resultData: Bundle?) {
                finish {
                    if (resultCode == SERVICE_RESULT_OK) {
                        onSuccess(resultData ?: Bundle.EMPTY)
                    } else {
                        onError(resultData?.getString(EXTRA_ERROR_CODE) ?: "tunnel_backend_error")
                    }
                }
            }
        }
        handler.postDelayed(timeout, timeoutMillis.coerceAtLeast(1))
        dispatch(
            context,
            intent.putExtra(EXTRA_RESULT_RECEIVER, receiver),
            { code -> finish { onError(code) } },
            foreground,
        )
    }

    private fun cancelClientStart(context: Context, clientOperationId: String) {
        dispatch(
            context,
            ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context)
                .setAction(NelomaiVpnService.ACTION_CANCEL_CLIENT_START)
                .putExtra(EXTRA_CLIENT_OPERATION_ID, clientOperationId),
            { code -> TunnelLog.warning("client_start.cancel_dispatch_failed", code) },
        )
    }

    private fun dispatch(
        context: Context,
        intent: Intent,
        onError: (String) -> Unit = {},
        foreground: Boolean = false,
    ) {
        try {
            if (foreground) {
                ContextCompat.startForegroundService(context.applicationContext,
                    ru.nelomai.runtime.v1.RuntimeServiceIntents.foreground(intent))
            } else {
                context.applicationContext.startService(intent)
            }
        } catch (error: Throwable) {
            val code = androidServiceDispatchErrorCode()
            TunnelLog.warning(
                if (foreground) "client_service.foreground_dispatch_failed" else "client_service.dispatch_failed",
                code,
                error,
            )
            onError(code)
        }
    }
}

internal fun Intent.resultReceiver(key: String = EXTRA_RESULT_RECEIVER): ResultReceiver? =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        getParcelableExtra(key, ResultReceiver::class.java)
    } else {
        @Suppress("DEPRECATION")
        getParcelableExtra(key)
    }

internal fun ConnectionIntentServiceStatus.toBundle(): Bundle = Bundle().apply {
    putLong(EXTRA_GENERATION, generation)
    putBoolean(EXTRA_DESIRED_ACTIVE, desiredActive)
    putString(EXTRA_CONNECTION_INTENT_STATUS, status)
    leasePhase?.let { putString(EXTRA_LEASE_PHASE, it) }
    nextRetryAtUnix?.let { putLong(EXTRA_NEXT_RETRY_AT_UNIX, it) }
    lastErrorCode?.let { putString(EXTRA_LAST_ERROR_CODE, it) }
    reserveState?.let { putString(EXTRA_RESERVE_STATE, it) }
    putBoolean(EXTRA_REDUNDANT_SESSION_OWNED, redundantSessionOwned)
    putBoolean("local_stop_pending_cleanup", localStopPendingCleanup)
    probeLeaseSha256?.let { putString("probe_lease_sha256", it) }
}

internal fun Bundle.toConnectionIntentServiceStatus() = ConnectionIntentServiceStatus(
    generation = getLong(EXTRA_GENERATION),
    desiredActive = getBoolean(EXTRA_DESIRED_ACTIVE),
    status = getString(EXTRA_CONNECTION_INTENT_STATUS) ?: "none",
    leasePhase = getString(EXTRA_LEASE_PHASE),
    nextRetryAtUnix = getLong(EXTRA_NEXT_RETRY_AT_UNIX).takeIf {
        containsKey(EXTRA_NEXT_RETRY_AT_UNIX)
    },
    lastErrorCode = getString(EXTRA_LAST_ERROR_CODE),
    reserveState = getString(EXTRA_RESERVE_STATE),
    redundantSessionOwned = getBoolean(EXTRA_REDUNDANT_SESSION_OWNED),
    localStopPendingCleanup = getBoolean("local_stop_pending_cleanup", false),
    probeLeaseSha256 = getString("probe_lease_sha256"),
)

internal fun TunnelOptionsArgs.toBundle(): Bundle = Bundle().apply {
    putBoolean("split_active", splitActive)
    putString("policy_hash", policyHash)
    putString("application_mode", applicationMode)
    putStringArrayList("excluded_packages", excludedPackages)
    putStringArrayList("included_packages", includedPackages)
    putStringArrayList("split_tunnel_routes", splitTunnelRoutes)
    putBoolean("exclude_local_networks", excludeLocalNetworks)
    putStringArrayList("dns_servers", dnsServers)
    dns46DotHostname?.let { putString("dns46_dot_hostname", it) }
    putStringArrayList("dns46_dot_endpoints", dns46DotEndpointIpv4s)
    putLong("dns46_dot_expires_at", dns46DotExpiresAtUnix)
}

internal fun Bundle.toTunnelOptions(): TunnelOptionsArgs = TunnelOptionsArgs().also {
    it.splitActive = getBoolean("split_active")
    it.policyHash = getString("policy_hash")
    it.applicationMode = getString("application_mode")
    it.excludedPackages = getStringArrayList("excluded_packages") ?: arrayListOf()
    it.includedPackages = getStringArrayList("included_packages") ?: arrayListOf()
    it.splitTunnelRoutes = getStringArrayList("split_tunnel_routes") ?: arrayListOf()
    it.excludeLocalNetworks = getBoolean("exclude_local_networks")
    it.dnsServers = getStringArrayList("dns_servers") ?: arrayListOf()
    it.dns46DotHostname = getString("dns46_dot_hostname")
    it.dns46DotEndpointIpv4s = getStringArrayList("dns46_dot_endpoints") ?: arrayListOf()
    it.dns46DotExpiresAtUnix = getLong("dns46_dot_expires_at", 0)
}

internal fun QuickConnectionArgs.toBundle(): Bundle = Bundle().apply {
    putString("lease_id", leaseId)
    putString("layer", layer)
    putString("tic_connection_mode", ticConnectionMode)
    putString("route_mode", routeMode)
    putString("egress_mode", egressMode)
    putBoolean("allow_alternate", allowAlternate)
    reserveEnabled?.let { putBoolean("reserve_enabled", it) }
}

internal fun Bundle.toQuickConnection(): QuickConnectionArgs = QuickConnectionArgs().also {
    it.leaseId = requireNotNull(getString("lease_id"))
    it.layer = requireNotNull(getString("layer"))
    it.ticConnectionMode = requireNotNull(getString("tic_connection_mode"))
    it.routeMode = requireNotNull(getString("route_mode"))
    it.egressMode = getString("egress_mode") ?: "ipv4"
    it.allowAlternate = getBoolean("allow_alternate")
    it.reserveEnabled = if (containsKey("reserve_enabled")) getBoolean("reserve_enabled") else null
}

private fun RedundantHealthProbeArgs.toBundle(): Bundle = Bundle().apply {
    putString("kind", kind)
    putString("target_ipv4", targetIpv4)
    putString("query_name", queryName)
    putLong("timeout_ms", timeoutMs)
}

private fun Bundle.toRedundantHealthProbe(): RedundantHealthProbeArgs =
    RedundantHealthProbeArgs().also {
        it.kind = requireNotNull(getString("kind"))
        it.targetIpv4 = requireNotNull(getString("target_ipv4"))
        it.queryName = requireNotNull(getString("query_name"))
        it.timeoutMs = getLong("timeout_ms")
    }

private fun RedundantMemberArgs.toBundle(): Bundle = Bundle().apply {
    putString("slot", slot)
    putString("lease_id", leaseId)
    putBundle("health_probe", healthProbe?.toBundle())
}

private fun Bundle.toRedundantMember(): RedundantMemberArgs = RedundantMemberArgs().also {
    it.slot = requireNotNull(getString("slot"))
    it.leaseId = requireNotNull(getString("lease_id"))
    it.healthProbe = getBundle("health_probe")?.toRedundantHealthProbe()
}

private fun RedundantStartArgs.copyForServiceTransport(): RedundantStartArgs =
    RedundantStartArgs().also { copy ->
        copy.warmStopV1 = warmStopV1
        copy.asyncStopV1 = asyncStopV1
        copy.sessionId = sessionId
        copy.state = state
        copy.operationId = operationId
        copy.requestFingerprint = requestFingerprint
        copy.reserveEnabled = reserveEnabled
        copy.virtualAddressV4 = virtualAddressV4
        copy.standbyDesired = standbyDesired
        copy.activeLeaseId = activeLeaseId
        copy.localActiveLeaseId = localActiveLeaseId
        copy.roleGeneration = roleGeneration
        copy.membershipGeneration = membershipGeneration
        copy.primary = primary
        copy.standby = standby?.let { source ->
            RedundantStandbyArgs().also {
                it.member = source.member
                it.configuration = source.configuration.copyOf()
            }
        }
    }

internal fun RedundantStartArgs.toBundle(): Bundle = Bundle().apply {
    putBoolean("warm_stop_v1", warmStopV1)
    putBoolean("async_stop_v1", asyncStopV1)
    putString("session_id", sessionId)
    putString("state", state)
    putString("operation_id", operationId)
    putString("request_fingerprint", requestFingerprint)
    putBoolean("reserve_enabled", reserveEnabled)
    putString("virtual_address_v4", virtualAddressV4)
    putBoolean("standby_desired", standbyDesired)
    putString("active_lease_id", activeLeaseId)
    putString("local_active_lease_id", localActiveLeaseId)
    putLong("role_generation", roleGeneration)
    putLong("membership_generation", membershipGeneration)
    putBundle("primary", primary.toBundle())
    standby?.let { value ->
        putBundle("standby", Bundle().apply {
            putBundle("member", value.member.toBundle())
            putByteArray("configuration", value.configuration)
        })
    }
}

internal fun Bundle.toRedundantStart(): RedundantStartArgs = RedundantStartArgs().also {
    it.warmStopV1 = getBoolean("warm_stop_v1", false)
    it.asyncStopV1 = getBoolean("async_stop_v1", false)
    it.sessionId = requireNotNull(getString("session_id"))
    it.state = requireNotNull(getString("state"))
    it.operationId = requireNotNull(getString("operation_id"))
    it.requestFingerprint = requireNotNull(getString("request_fingerprint"))
    it.reserveEnabled = getBoolean("reserve_enabled")
    it.virtualAddressV4 = requireNotNull(getString("virtual_address_v4"))
    it.standbyDesired = getBoolean("standby_desired")
    it.activeLeaseId = requireNotNull(getString("active_lease_id"))
    it.localActiveLeaseId = requireNotNull(getString("local_active_lease_id"))
    it.roleGeneration = getLong("role_generation")
    it.membershipGeneration = getLong("membership_generation")
    it.primary = requireNotNull(getBundle("primary")).toRedundantMember()
    it.standby = getBundle("standby")?.let { value ->
        RedundantStandbyArgs().also { standby ->
            standby.member = requireNotNull(value.getBundle("member")).toRedundantMember()
            standby.configuration = requireNotNull(value.getByteArray("configuration"))
        }
    }
}
