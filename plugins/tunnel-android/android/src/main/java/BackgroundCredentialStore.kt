package ru.nelomai.tunnel

import android.content.Context
import android.util.Base64
import java.net.URI
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

internal const val BACKGROUND_CREDENTIAL_FORMAT = 3

internal sealed class CredentialStoreResult<out T> {
    data class Success<T>(val value: T) : CredentialStoreResult<T>()
    data class Failure(val code: String) : CredentialStoreResult<Nothing>()
}

internal data class BackgroundCredential(
    val deviceId: String,
    val panelBase: String,
    val token: String,
    val expiresAtUnix: Long,
    val ownerScope: NativeOwnerScope? = null,
) {
    override fun toString(): String =
        "BackgroundCredential(deviceId=$deviceId, panelBase=$panelBase, token=<redacted>, expiresAtUnix=$expiresAtUnix)"
}

internal data class BackgroundCapabilitySnapshot(
    val revision: Long,
    val enabled: Boolean,
    val expiresAtUnix: Long,
    val reserveEnabled: Boolean = false,
    val dns46Dot: Dns46DotMetadata? = null,
)

internal fun conservativeBackgroundCapability(
    current: BackgroundCapabilitySnapshot?,
    proposed: BackgroundCapabilitySnapshot,
): BackgroundCapabilitySnapshot = when {
    current == null || proposed.revision > current.revision -> proposed
    current.revision > proposed.revision -> current
    else -> BackgroundCapabilitySnapshot(
        revision = current.revision,
        enabled = current.enabled && proposed.enabled,
        expiresAtUnix = minOf(current.expiresAtUnix, proposed.expiresAtUnix),
        reserveEnabled = current.reserveEnabled && proposed.reserveEnabled,
        dns46Dot = current.dns46Dot.takeIf { it == proposed.dns46Dot },
    )
}

internal data class BackgroundCredentialProvision(
    val deviceId: String,
    val panelBase: String,
    val token: String,
    val expiresAtUnix: Long,
    val installSecret: String,
    val installGeneration: Long,
    val capability: BackgroundCapabilitySnapshot,
) {
    override fun toString(): String =
        "BackgroundCredentialProvision(deviceId=$deviceId, panelBase=$panelBase, token=<redacted>, expiresAtUnix=$expiresAtUnix, installSecret=<redacted>, installGeneration=$installGeneration, capability=$capability)"
}

internal data class BackgroundCredentialProvisionReservation(
    val deviceId: String,
    val panelBase: String,
    val installSecret: String,
    val installGeneration: Long,
    val capability: BackgroundCapabilitySnapshot,
) {
    override fun toString(): String =
        "BackgroundCredentialProvisionReservation(deviceId=$deviceId, panelBase=$panelBase, installSecret=<redacted>, installGeneration=$installGeneration, capability=$capability)"
}

internal data class BackgroundMutationReservation(
    val mutationId: String,
    val activationOperationId: String,
    val deviceId: String,
    val expiresAtUnix: Long,
)

internal data class BackgroundPendingToken(
    val token: String,
    val stagedExpiresAtUnix: Long,
    val tokenGeneration: Long,
    val prepareOperationId: String,
    val activationOperationId: String,
    val contractVersion: Int,
) {
    override fun toString(): String =
        "BackgroundPendingToken(token=<redacted>, stagedExpiresAtUnix=$stagedExpiresAtUnix, tokenGeneration=$tokenGeneration, prepareOperationId=$prepareOperationId, activationOperationId=$activationOperationId, contractVersion=$contractVersion)"
}

internal enum class BackgroundLogoutPhase(val wireName: String) {
    PENDING("pending"),
    FINALIZED("finalized"),
    ;

    companion object {
        fun fromWireName(value: String): BackgroundLogoutPhase = values().firstOrNull {
            it.wireName == value
        } ?: throw IllegalArgumentException("invalid_background_logout_phase")
    }
}

internal data class BackgroundLogoutState(
    val operationId: String,
    val installGeneration: Long,
    val phase: BackgroundLogoutPhase,
)

internal sealed class BackgroundLogoutBegin {
    abstract val envelope: BackgroundCredentialEnvelope

    data class Owned(
        override val envelope: BackgroundCredentialEnvelope,
    ) : BackgroundLogoutBegin()

    data class NotOwned(
        override val envelope: BackgroundCredentialEnvelope,
    ) : BackgroundLogoutBegin()
}

internal data class BackgroundCredentialEnvelope(
    val formatVersion: Int = BACKGROUND_CREDENTIAL_FORMAT,
    val revision: Long = 0,
    val deviceId: String? = null,
    val panelBase: String? = null,
    val installSecret: String? = null,
    val installGeneration: Long? = null,
    val active: BackgroundCredential? = null,
    val previous: BackgroundCredential? = null,
    val pending: BackgroundPendingToken? = null,
    val capability: BackgroundCapabilitySnapshot? = null,
    val reservation: BackgroundMutationReservation? = null,
    val cleanupCredential: BackgroundCredential? = null,
    val logoutState: BackgroundLogoutState? = null,
    val ownerScope: NativeOwnerScope? = null,
    val ownerOperation: NativeOwnerOperation? = null,
    val ownerAttempt: Long = 0,
    val ownerCancelEpoch: Long? = null,
    // A pending activation may belong to a pre-resume session, even when its
    // idempotent server receipt says APPLIED. Keep fresh issuance durable.
    val requiresFreshProvision: Boolean = false,
) {
    // FINALIZED stays on disk until activation. reserveProvision has already
    // stored the successor generation, so retries must use the receipt's floor.
    fun generationForProvision(): Long = if (logoutState?.phase == BackgroundLogoutPhase.FINALIZED) {
        Math.addExact(logoutState.installGeneration, 1)
    } else installGeneration ?: 1

    val replacingFinalizedLogout: Boolean
        get() = logoutState?.phase == BackgroundLogoutPhase.FINALIZED &&
            installSecret != null && installGeneration == generationForProvision()

    override fun toString(): String =
        "BackgroundCredentialEnvelope(formatVersion=$formatVersion, revision=$revision, deviceId=$deviceId, panelBase=$panelBase, installSecret=${if (installSecret == null) null else "<redacted>"}, installGeneration=$installGeneration, active=${active?.copy(token = "<redacted>")}, previous=${previous?.copy(token = "<redacted>")}, pending=${pending?.copy(token = "<redacted>")}, capability=$capability, reservation=$reservation, cleanupCredential=${cleanupCredential?.copy(token = "<redacted>")}, logoutState=$logoutState)"
}

internal fun hasRecoverableBackgroundCredential(
    envelope: BackgroundCredentialEnvelope,
): Boolean = envelope.active != null ||
    (envelope.pending != null && envelope.logoutState?.phase != BackgroundLogoutPhase.PENDING)

internal object BackgroundCredentialEnvelopeCodec {
    fun encode(envelope: BackgroundCredentialEnvelope): ByteArray {
        validate(envelope)
        val payload = JSONObject().apply {
            put("formatVersion", envelope.formatVersion)
            put("revision", envelope.revision)
            envelope.deviceId?.let { put("deviceId", it) }
            envelope.panelBase?.let { put("panelBase", it) }
            envelope.installSecret?.let { put("installSecret", it) }
            envelope.installGeneration?.let { put("installGeneration", it) }
            envelope.active?.let { put("active", credentialToJson(it)) }
            envelope.previous?.let { put("previous", credentialToJson(it)) }
            envelope.pending?.let { put("pending", pendingToJson(it)) }
            envelope.capability?.let { put("capability", capabilityToJson(it)) }
            envelope.reservation?.let { put("reservation", reservationToJson(it)) }
            envelope.cleanupCredential?.let { put("cleanupCredential", credentialToJson(it)) }
            envelope.logoutState?.let { put("logoutState", logoutToJson(it)) }
            envelope.ownerScope?.let { put("ownerScope", it.toJson()) }
            envelope.ownerOperation?.let { put("ownerOperation", it.toJson()) }
            put("ownerAttempt", envelope.ownerAttempt)
            envelope.ownerCancelEpoch?.let { put("ownerCancelEpoch", it) }
            put("requiresFreshProvision", envelope.requiresFreshProvision)
        }
        return payload.toString().toByteArray(Charsets.UTF_8)
    }

    fun decode(plaintext: ByteArray): BackgroundCredentialEnvelope {
        val payload = JSONObject(plaintext.toString(Charsets.UTF_8))
        require(payload.getInt("formatVersion") == BACKGROUND_CREDENTIAL_FORMAT) {
            "unsupported_background_credential_format"
        }
        return BackgroundCredentialEnvelope(
            revision = payload.getLong("revision"),
            deviceId = payload.optionalString("deviceId"),
            panelBase = payload.optionalString("panelBase"),
            installSecret = payload.optionalString("installSecret"),
            installGeneration = payload.optionalLong("installGeneration"),
            active = payload.optionalObject("active")?.let(::credentialFromJson),
            previous = payload.optionalObject("previous")?.let(::credentialFromJson),
            pending = payload.optionalObject("pending")?.let(::pendingFromJson),
            capability = payload.optionalObject("capability")?.let(::capabilityFromJson),
            reservation = payload.optionalObject("reservation")?.let(::reservationFromJson),
            cleanupCredential = payload.optionalObject("cleanupCredential")?.let(::credentialFromJson),
            logoutState = payload.optionalObject("logoutState")?.let(::logoutFromJson),
            ownerScope = payload.optionalObject("ownerScope")?.let(NativeOwnerScope::fromJson),
            ownerOperation = payload.optionalObject("ownerOperation")?.let(NativeOwnerOperation::fromJson),
            ownerAttempt = payload.optLong("ownerAttempt", 0),
            ownerCancelEpoch = payload.optionalLong("ownerCancelEpoch"),
            requiresFreshProvision = payload.optBoolean("requiresFreshProvision", false),
        ).also(::validate)
    }

    fun validate(envelope: BackgroundCredentialEnvelope) {
        require(envelope.formatVersion == BACKGROUND_CREDENTIAL_FORMAT)
        require(envelope.revision >= 0)
        require(envelope.ownerAttempt >= 0)
        envelope.ownerCancelEpoch?.let { require(it >= 0) }
        envelope.ownerOperation?.let {
            require(it.scope == envelope.ownerScope && it.attempt == envelope.ownerAttempt)
        }
        envelope.deviceId?.let { require(normalizeDeviceId(it) == it) }
        envelope.panelBase?.let { require(normalizePanelBase(it) == it) }
        envelope.installSecret?.let(::requireSecret)
        envelope.installGeneration?.let { require(it > 0) }
        envelope.active?.let { validateCredential(envelope, it) }
        envelope.previous?.let { validateCredential(envelope, it) }
        envelope.cleanupCredential?.let { validateCredential(envelope, it) }
        envelope.pending?.let {
            requireSecret(it.token)
            require(it.stagedExpiresAtUnix > 0 && it.tokenGeneration > 0)
            requireSafeValue(it.prepareOperationId)
            requireSafeValue(it.activationOperationId)
            require(it.contractVersion > 0)
        }
        envelope.capability?.let {
            require(it.revision >= 0 && it.expiresAtUnix > 0)
            require(!it.enabled || it.revision > 0)
        }
        envelope.reservation?.let {
            requireSafeValue(it.mutationId)
            requireSafeValue(it.activationOperationId)
            normalizeDeviceId(it.deviceId)
            require(it.deviceId == envelope.deviceId)
            require(it.expiresAtUnix > 0)
        }
        envelope.logoutState?.let {
            requireSafeValue(it.operationId)
            require(it.installGeneration > 0)
            require(it.installGeneration == envelope.installGeneration || envelope.replacingFinalizedLogout)
        }
        if (envelope.revision == 0L) require(envelope == BackgroundCredentialEnvelope())
        if (envelope.installSecret != null) require(envelope.installGeneration != null)
        if (envelope.active != null || envelope.previous != null || envelope.pending != null ||
            envelope.reservation != null || envelope.cleanupCredential != null ||
            envelope.logoutState != null
        ) {
            require(envelope.deviceId != null && envelope.panelBase != null)
        }
        envelope.pending?.let { pending ->
            val reservation = requireNotNull(envelope.reservation)
            require(envelope.installSecret != null)
            require(pending.prepareOperationId == reservation.mutationId)
            require(pending.activationOperationId == reservation.activationOperationId)
        }
        if (envelope.reservation != null) {
            require(envelope.installSecret != null)
        }
        if (envelope.previous != null) require(envelope.active != null)
        if (envelope.logoutState?.phase == BackgroundLogoutPhase.PENDING) {
            require(envelope.active == null && envelope.previous == null)
            require(envelope.installSecret != null)
            if (envelope.pending == null) require(envelope.reservation == null)
        }
        if (envelope.logoutState?.phase == BackgroundLogoutPhase.FINALIZED) {
            require(envelope.active == null && envelope.previous == null)
            require(envelope.cleanupCredential == null)
            if (!envelope.replacingFinalizedLogout) {
                require(envelope.pending == null)
                require(envelope.installSecret == null && envelope.reservation == null)
            }
        }
    }

    fun normalizeDeviceId(value: String): String = UUID.fromString(value).toString()

    fun normalizePanelBase(value: String): String {
        val normalized = value.trim().trimEnd('/')
        val uri = URI(normalized)
        require(uri.scheme.equals("https", ignoreCase = true))
        require(!uri.host.isNullOrBlank())
        require(uri.userInfo == null && uri.query == null && uri.fragment == null)
        return normalized
    }

    fun requireSafeValue(value: String) {
        require(value.isNotBlank() && value.length <= 512 && !value.contains('\u0000'))
    }

    private fun requireSecret(value: String) {
        require(value.isNotBlank() && value.length <= 4096 && !value.contains('\u0000'))
    }

    private fun validateCredential(envelope: BackgroundCredentialEnvelope, value: BackgroundCredential) {
        require(normalizeDeviceId(value.deviceId) == value.deviceId)
        require(normalizePanelBase(value.panelBase) == value.panelBase)
        require(value.deviceId == envelope.deviceId && value.panelBase == envelope.panelBase)
        requireSecret(value.token)
        require(value.expiresAtUnix > 0)
    }

    private fun credentialToJson(value: BackgroundCredential) = JSONObject().apply {
        put("deviceId", value.deviceId); put("panelBase", value.panelBase)
        put("token", value.token); put("expiresAtUnix", value.expiresAtUnix)
    }

    private fun credentialFromJson(payload: JSONObject) = BackgroundCredential(
        normalizeDeviceId(payload.getString("deviceId")),
        normalizePanelBase(payload.getString("panelBase")),
        payload.getString("token"), payload.getLong("expiresAtUnix"),
    )

    private fun pendingToJson(value: BackgroundPendingToken) = JSONObject().apply {
        put("token", value.token); put("stagedExpiresAtUnix", value.stagedExpiresAtUnix)
        put("tokenGeneration", value.tokenGeneration); put("prepareOperationId", value.prepareOperationId)
        put("activationOperationId", value.activationOperationId); put("contractVersion", value.contractVersion)
    }

    private fun pendingFromJson(payload: JSONObject) = BackgroundPendingToken(
        payload.getString("token"), payload.getLong("stagedExpiresAtUnix"),
        payload.getLong("tokenGeneration"), payload.getString("prepareOperationId"),
        payload.getString("activationOperationId"), payload.getInt("contractVersion"),
    )

    private fun capabilityToJson(value: BackgroundCapabilitySnapshot) = JSONObject().apply {
        put("revision", value.revision); put("enabled", value.enabled); put("expiresAtUnix", value.expiresAtUnix)
        put("reserveEnabled", value.reserveEnabled)
        value.dns46Dot?.let { put("dns46Dot", it.toJson()) }
    }

    private fun capabilityFromJson(payload: JSONObject) = BackgroundCapabilitySnapshot(
        payload.getLong("revision"), payload.getBoolean("enabled"), payload.getLong("expiresAtUnix"),
        payload.optBoolean("reserveEnabled", false),
        payload.optionalObject("dns46Dot")?.let(Dns46DotMetadata::fromJson),
    )

    private fun reservationToJson(value: BackgroundMutationReservation) = JSONObject().apply {
        put("mutationId", value.mutationId); put("deviceId", value.deviceId); put("expiresAtUnix", value.expiresAtUnix)
        put("activationOperationId", value.activationOperationId)
    }

    private fun reservationFromJson(payload: JSONObject) = BackgroundMutationReservation(
        payload.getString("mutationId"), payload.getString("activationOperationId"),
        normalizeDeviceId(payload.getString("deviceId")),
        payload.getLong("expiresAtUnix"),
    )

    private fun logoutToJson(value: BackgroundLogoutState) = JSONObject().apply {
        put("operationId", value.operationId); put("installGeneration", value.installGeneration)
        put("phase", value.phase.wireName)
    }

    private fun logoutFromJson(payload: JSONObject) = BackgroundLogoutState(
        payload.getString("operationId"), payload.getLong("installGeneration"),
        BackgroundLogoutPhase.fromWireName(payload.getString("phase")),
    )

    private fun JSONObject.optionalObject(name: String): JSONObject? =
        if (has(name) && !isNull(name)) getJSONObject(name) else null
    private fun JSONObject.optionalString(name: String): String? =
        if (has(name) && !isNull(name)) getString(name) else null
    private fun JSONObject.optionalLong(name: String): Long? =
        if (has(name) && !isNull(name)) getLong(name) else null
}

internal class BackgroundCredentialStore(
    private val backend: EncryptedRecordBackend,
    private val nowMillis: () -> Long = System::currentTimeMillis,
    private val logoutGeneration: ((Long, String) -> Long)? = null,
) {
    private val gate = Any()
    // The executor captures provenance once; it cannot acquire a newer revision
    // after a network wait and thereby turn a stale response into a fresh write.
    private val capturedOwnerOperation = ThreadLocal<NativeOwnerOperation?>()

    fun <T> withOwnerOperation(operation: NativeOwnerOperation, work: () -> T): T {
        val previous = capturedOwnerOperation.get()
        capturedOwnerOperation.set(operation)
        return try { work() } finally { capturedOwnerOperation.set(previous) }
    }

    fun beginProvisionOperation(
        request: BackgroundUiProvisionRequest,
        operation: NativeOwnerOperation,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> =
        beginOwnerOperation(request.expectedRevision, operation, false, request)

    fun beginOwnerOperation(
        expectedRevision: Long,
        operation: NativeOwnerOperation,
        requireExistingScope: Boolean,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> =
        beginOwnerOperation(expectedRevision, operation, requireExistingScope, null)

    private fun beginOwnerOperation(
        expectedRevision: Long,
        operation: NativeOwnerOperation,
        requireExistingScope: Boolean,
        provision: BackgroundUiProvisionRequest?,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            if (operation.expiresAtUnixMs <= nowMillis() ||
                (current.ownerCancelEpoch?.let { operation.scope.authEpoch <= it } == true) ||
                current.logoutState?.phase == BackgroundLogoutPhase.PENDING
            ) throw MutationFailure("background_owner_cancelled")
            val hasCredentials = current.deviceId != null || current.installSecret != null ||
                current.active != null || current.pending != null || current.cleanupCredential != null
            val finalizedClean = (current.logoutState?.phase == BackgroundLogoutPhase.FINALIZED ||
                (current.logoutState == null && current.ownerCancelEpoch != null)) &&
                current.installSecret == null && current.active == null && current.previous == null &&
                current.pending == null && current.reservation == null && current.cleanupCredential == null &&
                (current.ownerScope == null || operation.scope.authEpoch > current.ownerScope.authEpoch)
            // Only the owner-authenticated provisioning path can adopt legacy
            // records. Recovery/rotation cannot infer ownership from a token.
            val legacyProvision = provision != null && provision.ownerScope == operation.scope &&
                provision.deviceId == operation.scope.deviceId && current.deviceId == provision.deviceId &&
                current.panelBase == provision.panelBase && provision.accessToken.isNotBlank() &&
                provision.installSecret.isNotBlank() &&
                (current.installSecret == null || current.installSecret == provision.installSecret) &&
                current.ownerScope == null && current.ownerOperation == null && current.ownerAttempt == 0L &&
                current.ownerCancelEpoch == null && current.logoutState == null &&
                current.previous == null && current.pending == null && current.reservation == null &&
                current.cleanupCredential == null && current.active?.let {
                    it.ownerScope == null && it.deviceId == provision.deviceId && it.panelBase == provision.panelBase
                } == true
            // Older containers rotated family on resume. The common owner may
            // authorize its exact predecessor or a retained target namespace
            // before the completed other-slot hop, only through bearer provisioning.
            // Unfinished mutations remain durable for the provision dispatcher;
            // logout and cleanup state remain fenced.
            val unissued = current.installSecret == null && current.active == null && current.previous == null &&
                current.pending == null && current.reservation == null && current.cleanupCredential == null
            val successorProvision = provision != null && provision.ownerScope == operation.scope &&
                current.ownerScope?.let {
                    operation.scope.isSuccessorOf(it, operation.provisionPredecessor)
                } == true &&
                provision.deviceId == operation.scope.deviceId && (unissued || current.deviceId == provision.deviceId) &&
                ((unissued && current.panelBase == null) || current.panelBase == provision.panelBase) && provision.accessToken.isNotBlank() &&
                provision.installSecret.isNotBlank() && (unissued || current.installSecret == provision.installSecret) &&
                // A completed earlier logout remains fenced after a new login.
                // Only the newer authenticated epoch may advance its runtime scope.
                current.ownerCancelEpoch?.let { operation.scope.authEpoch > it } != false &&
                (current.logoutState == null || unissued) && current.cleanupCredential == null &&
                (current.active != null || unissued)
            // Logout in the other slot revokes this retained token without
            // rewriting its namespace. A strictly newer authenticated login
            // may re-enrol it, but never replay old recovery or unfinished work.
            val newLoginProvision = provision != null && provision.ownerScope == operation.scope &&
                current.ownerScope?.let {
                    operation.scope.authEpoch > it.authEpoch && operation.scope.deviceId == it.deviceId &&
                        operation.scope.slot == it.slot && operation.scope.runtimeVersion == it.runtimeVersion &&
                        operation.scope.runtimeContractVersion == it.runtimeContractVersion &&
                        operation.scope.sessionGeneration > it.sessionGeneration
                } == true &&
                operation.provisionPredecessor?.let {
                    it.authEpoch == operation.scope.authEpoch && it.deviceId == operation.scope.deviceId &&
                        it.slot != operation.scope.slot && it.sessionGeneration == operation.scope.sessionGeneration - 1 &&
                        it.sessionGeneration > requireNotNull(current.ownerScope).sessionGeneration
                } == true &&
                provision.deviceId == operation.scope.deviceId && current.deviceId == provision.deviceId &&
                current.panelBase == provision.panelBase && provision.accessToken.isNotBlank() &&
                provision.installSecret.isNotBlank() && current.installSecret == provision.installSecret &&
                current.logoutState == null && current.cleanupCredential == null &&
                current.pending == null && current.reservation == null && current.active != null
            if (current.ownerScope != operation.scope &&
                (requireExistingScope || (!finalizedClean && !legacyProvision && !successorProvision && !newLoginProvision &&
                    (current.ownerScope != null || hasCredentials)))
            ) throw MutationFailure("background_owner_scope_mismatch")
            if (current.ownerOperation == operation) return@mutate current
            if (operation.attempt <= current.ownerAttempt) throw MutationFailure("background_owner_cancelled")
            current.copy(revision = current.revision.incrementRevision(), ownerScope = operation.scope,
                ownerOperation = operation, ownerAttempt = operation.attempt,
                requiresFreshProvision = current.requiresFreshProvision || legacyProvision || successorProvision || newLoginProvision,
                // Retain the proof for owner-checked recovery/cleanup, but force
                // bearer reprovision instead of treating it as a fresh token.
                // Completed other-slot admission in a new login retired the
                // old token. It cannot authorize cleanup for this new login if
                // fresh issuance fails; any new staged issuance stays durable.
                previous = if (newLoginProvision) null else current.previous,
                active = if (newLoginProvision) null else if (legacyProvision || successorProvision) {
                    current.active?.copy(expiresAtUnix = 1)
                } else current.active)
        }
    }

    fun cancelOwnerOperation(operation: NativeOwnerOperation): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        when (val result = readLocked()) {
            is CredentialStoreResult.Failure -> result
            is CredentialStoreResult.Success -> {
                val current = result.value
                if (current.ownerOperation != operation) result
                else persist(current.copy(revision = current.revision.incrementRevision(), ownerOperation = null))
            }
        }
    }

    fun fenceOwnerLogout(cancelEpoch: Long): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        when (val result = readLocked()) {
            is CredentialStoreResult.Failure -> result
            is CredentialStoreResult.Success -> {
                val current = result.value
                if (cancelEpoch < 0 || current.ownerScope?.let { it.authEpoch >= cancelEpoch } == true ||
                    current.ownerCancelEpoch?.let { it > cancelEpoch } == true) {
                    CredentialStoreResult.Failure("background_owner_cancelled")
                } else if (current.ownerCancelEpoch == cancelEpoch && current.ownerOperation == null) result
                else persist(current.copy(revision = current.revision.incrementRevision(),
                    ownerCancelEpoch = cancelEpoch, ownerOperation = null))
            }
        }
    }

    fun read(): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        readLocked()
    }

    fun configure(
        expectedRevision: Long,
        provision: BackgroundCredentialProvision,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            if (current.logoutState?.phase == BackgroundLogoutPhase.PENDING) {
                throw MutationFailure("background_credential_logout_pending")
            }
            if (current.reservation != null) {
                throw MutationFailure("background_credential_mutation_in_progress")
            }
            val deviceId = BackgroundCredentialEnvelopeCodec.normalizeDeviceId(provision.deviceId)
            val panelBase = BackgroundCredentialEnvelopeCodec.normalizePanelBase(provision.panelBase)
            val capability = conservativeBackgroundCapability(
                current.capability,
                provision.capability,
            )
            current.copy(
                revision = current.revision.incrementRevision(),
                deviceId = deviceId,
                panelBase = panelBase,
                installSecret = provision.installSecret,
                installGeneration = provision.installGeneration,
                active = BackgroundCredential(
                    deviceId, panelBase, provision.token, provision.expiresAtUnix,
                ),
                requiresFreshProvision = false,
                previous = null,
                pending = null,
                capability = capability,
                reservation = null,
                cleanupCredential = null,
                logoutState = null,
            )
        }
    }

    fun importLegacy(
        credential: BackgroundCredential,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        when (val currentResult = readLocked()) {
            is CredentialStoreResult.Failure -> currentResult
            is CredentialStoreResult.Success -> {
                if (currentResult.value.revision != 0L) {
                    currentResult
                } else {
                    val normalized = credential.copy(
                        deviceId = BackgroundCredentialEnvelopeCodec.normalizeDeviceId(
                            credential.deviceId,
                        ),
                        panelBase = BackgroundCredentialEnvelopeCodec.normalizePanelBase(
                            credential.panelBase,
                        ),
                    )
                    persist(
                        BackgroundCredentialEnvelope(
                            revision = 1,
                            deviceId = normalized.deviceId,
                            panelBase = normalized.panelBase,
                            active = normalized,
                        ),
                    )
                }
            }
        }
    }

    fun reserveProvision(
        expectedRevision: Long,
        provision: BackgroundCredentialProvisionReservation,
        mutationId: String,
        activationOperationId: String,
        expiresAtUnix: Long,
        nowUnix: Long,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            if (current.logoutState?.phase == BackgroundLogoutPhase.PENDING) {
                throw MutationFailure("background_credential_logout_pending")
            }
            if (current.pending != null || current.reservation != null) {
                throw MutationFailure("background_credential_mutation_in_progress")
            }
            val deviceId = BackgroundCredentialEnvelopeCodec.normalizeDeviceId(
                provision.deviceId,
            )
            val panelBase = BackgroundCredentialEnvelopeCodec.normalizePanelBase(
                provision.panelBase,
            )
            val capability = conservativeBackgroundCapability(
                current.capability,
                provision.capability,
            )
            if (!capability.enabled ||
                capability.expiresAtUnix <= nowUnix
            ) {
                throw MutationFailure("background_credential_capability_unavailable")
            }
            val replacesDevice = current.deviceId != null &&
                (current.deviceId != deviceId || current.panelBase != panelBase)
            BackgroundCredentialEnvelopeCodec.requireSafeValue(mutationId)
            BackgroundCredentialEnvelopeCodec.requireSafeValue(activationOperationId)
            require(expiresAtUnix > nowUnix)
            current.logoutState?.let { logout ->
                require(logout.phase == BackgroundLogoutPhase.FINALIZED)
                if (provision.installGeneration != Math.addExact(logout.installGeneration, 1)) {
                    throw MutationFailure("background_credential_generation_conflict")
                }
            }
            current.copy(
                revision = current.revision.incrementRevision(),
                deviceId = deviceId,
                panelBase = panelBase,
                installSecret = provision.installSecret,
                installGeneration = provision.installGeneration,
                active = current.active.takeUnless { replacesDevice },
                previous = current.previous.takeUnless { replacesDevice },
                // This is a new bearer-issued mutation under the admitted owner.
                // Resuming an old reservation does not enter reserveProvision.
                requiresFreshProvision = false,
                capability = capability,
                reservation = BackgroundMutationReservation(
                    mutationId,
                    activationOperationId,
                    deviceId,
                    expiresAtUnix,
                ),
            )
        }
    }

    fun replaceLegacyCredential(
        expectedRevision: Long,
        credential: BackgroundCredential,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            val normalized = credential.copy(
                deviceId = BackgroundCredentialEnvelopeCodec.normalizeDeviceId(
                    credential.deviceId,
                ),
                panelBase = BackgroundCredentialEnvelopeCodec.normalizePanelBase(
                    credential.panelBase,
                ),
            )
            current.copy(
                revision = current.revision.incrementRevision(),
                deviceId = normalized.deviceId,
                panelBase = normalized.panelBase,
                active = normalized,
                previous = null,
                pending = null,
                reservation = null,
                cleanupCredential = null,
                logoutState = null,
            )
        }
    }

    fun clear(
        expectedRevision: Long,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            if (current.logoutState != null) {
                throw MutationFailure("background_credential_logout_pending")
            }
            current.copy(
                revision = current.revision.incrementRevision(),
                installSecret = null,
                active = null,
                previous = null,
                pending = null,
                capability = null,
                reservation = null,
                cleanupCredential = null,
                logoutState = null,
            )
        }
    }

    fun reserveMutation(
        expectedRevision: Long,
        mutationId: String,
        deviceId: String,
        expiresAtUnix: Long,
        nowUnix: Long,
        activationOperationId: String = mutationId,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = false) { current ->
            requireMutationReady(current)
            if (current.logoutState?.phase == BackgroundLogoutPhase.PENDING) throw MutationFailure(
                "background_credential_logout_pending",
            )
            val capability = current.capability
            if (capability == null || !capability.enabled || capability.expiresAtUnix <= nowUnix) {
                throw MutationFailure("background_credential_capability_unavailable")
            }
            val normalizedDeviceId = BackgroundCredentialEnvelopeCodec.normalizeDeviceId(deviceId)
            if (normalizedDeviceId != current.deviceId) {
                throw MutationFailure("background_credential_device_mismatch")
            }
            current.reservation?.let { existing ->
                if (existing.mutationId != mutationId ||
                    existing.activationOperationId != activationOperationId
                ) {
                    if (current.pending != null || existing.expiresAtUnix > nowUnix) {
                        throw MutationFailure("background_credential_mutation_in_progress")
                    }
                }
            }
            BackgroundCredentialEnvelopeCodec.requireSafeValue(mutationId)
            BackgroundCredentialEnvelopeCodec.requireSafeValue(activationOperationId)
            require(expiresAtUnix > nowUnix)
            current.copy(
                reservation = BackgroundMutationReservation(
                    mutationId, activationOperationId, normalizedDeviceId, expiresAtUnix,
                ),
            )
        }
    }

    fun replaceUncommittedReservation(
        expectedRevision: Long,
        previousMutationId: String,
        mutationId: String,
        activationOperationId: String,
        expiresAtUnix: Long,
        nowUnix: Long,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = false) { current ->
            requireMutationReady(current)
            if (current.pending != null) {
                throw MutationFailure("background_credential_mutation_in_progress")
            }
            val reservation = current.reservation
                ?: throw MutationFailure("background_credential_mutation_conflict")
            if (reservation.mutationId != previousMutationId) {
                throw MutationFailure("background_credential_mutation_conflict")
            }
            val capability = current.capability
            if (capability == null || !capability.enabled || capability.expiresAtUnix <= nowUnix) {
                throw MutationFailure("background_credential_capability_unavailable")
            }
            BackgroundCredentialEnvelopeCodec.requireSafeValue(mutationId)
            BackgroundCredentialEnvelopeCodec.requireSafeValue(activationOperationId)
            require(expiresAtUnix > nowUnix)
            current.copy(
                reservation = BackgroundMutationReservation(
                    mutationId,
                    activationOperationId,
                    requireNotNull(current.deviceId),
                    expiresAtUnix,
                ),
            )
        }
    }

    fun cancelUncommittedReservation(
        expectedRevision: Long,
        capability: BackgroundCapabilitySnapshot,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            if (current.pending != null) {
                throw MutationFailure("background_credential_mutation_in_progress")
            }
            current.reservation
                ?: throw MutationFailure("background_credential_mutation_conflict")
            current.capability?.let { existing ->
                require(capability.revision >= existing.revision)
            }
            val effectiveCapability = conservativeBackgroundCapability(
                current.capability,
                capability,
            )
            current.copy(
                revision = current.revision.incrementRevision(),
                capability = effectiveCapability,
                reservation = null,
            )
        }
    }

    fun savePendingToken(
        expectedRevision: Long,
        mutationId: String,
        pending: BackgroundPendingToken,
        @Suppress("UNUSED_PARAMETER")
        nowUnix: Long,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = false) { current ->
            requireMutationReady(current)
            if (current.logoutState?.phase == BackgroundLogoutPhase.PENDING) throw MutationFailure(
                "background_credential_logout_pending",
            )
            val reservation = current.reservation
                ?: throw MutationFailure("background_credential_mutation_conflict")
            if (reservation.mutationId != mutationId ||
                pending.prepareOperationId != reservation.mutationId ||
                pending.activationOperationId != reservation.activationOperationId
            ) {
                throw MutationFailure("background_credential_mutation_conflict")
            }
            current.copy(pending = pending)
        }
    }

    fun updateCapability(
        expectedRevision: Long,
        capability: BackgroundCapabilitySnapshot,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            current.capability?.let { existing ->
                require(capability.revision >= existing.revision)
            }
            val effectiveCapability = conservativeBackgroundCapability(
                current.capability,
                capability,
            )
            current.copy(
                revision = current.revision.incrementRevision(),
                capability = effectiveCapability,
            )
        }
    }

    fun pendingActivation(
        @Suppress("UNUSED_PARAMETER") nowUnix: Long,
    ): CredentialStoreResult<BackgroundPendingToken> = synchronized(gate) {
        when (val currentResult = readLocked()) {
            is CredentialStoreResult.Failure -> currentResult
            is CredentialStoreResult.Success -> {
                val current = currentResult.value
                when {
                    current.logoutState?.phase == BackgroundLogoutPhase.PENDING -> CredentialStoreResult.Failure(
                        "background_credential_logout_pending",
                    )
                    current.pending == null -> CredentialStoreResult.Failure(
                        "background_credential_pending_absent",
                    )
                    else -> CredentialStoreResult.Success(current.pending)
                }
            }
        }
    }

    fun promotePending(
        expectedRevision: Long,
        activationOperationId: String,
        activeExpiresAtUnix: Long,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            if (current.logoutState?.phase == BackgroundLogoutPhase.PENDING) throw MutationFailure(
                "background_credential_logout_pending",
            )
            val pending = current.pending
                ?: throw MutationFailure("background_credential_pending_absent")
            if (pending.activationOperationId != activationOperationId) {
                throw MutationFailure("background_credential_mutation_conflict")
            }
            require(activeExpiresAtUnix > 0)
            val active = current.active
            val deviceId = current.deviceId
                ?: throw MutationFailure("background_credential_device_mismatch")
            val panelBase = current.panelBase
                ?: throw MutationFailure("background_credential_device_mismatch")
            current.copy(
                revision = current.revision.incrementRevision(),
                active = BackgroundCredential(
                    deviceId = deviceId,
                    panelBase = panelBase,
                    token = pending.token,
                    expiresAtUnix = if (current.requiresFreshProvision) 1 else activeExpiresAtUnix,
                ),
                previous = active,
                pending = null,
                reservation = null,
                logoutState = null,
            )
        }
    }

    fun discardNotApplied(
        expectedRevision: Long,
        activationOperationId: String,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            if (current.logoutState?.phase == BackgroundLogoutPhase.PENDING) throw MutationFailure(
                "background_credential_logout_pending",
            )
            val pending = current.pending
                ?: throw MutationFailure("background_credential_pending_absent")
            if (pending.activationOperationId != activationOperationId) {
                throw MutationFailure("background_credential_mutation_conflict")
            }
            current.copy(
                revision = current.revision.incrementRevision(),
                pending = null,
                reservation = null,
            )
        }
    }

    fun beginLogout(
        expectedRevision: Long,
        operationId: String,
        installGeneration: Long,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            beginLogoutTransition(current, operationId, installGeneration)
        }
    }

    fun beginLogoutCurrent(
        operationId: String,
    ): CredentialStoreResult<BackgroundLogoutBegin> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is CredentialStoreResult.Failure) {
            return@synchronized CredentialStoreResult.Failure(currentResult.code)
        }
        val current = (currentResult as CredentialStoreResult.Success).value
        // A receipt for generation N cannot acknowledge Logout of N+1.
        // Settle its pending activation under a new logout, or return NotOwned
        // for an uncommitted prepare so the common owner performs cleanup.
        if (current.logoutState != null && !current.replacingFinalizedLogout) {
            return@synchronized CredentialStoreResult.Success(
                BackgroundLogoutBegin.Owned(current),
            )
        }
        return@synchronized try {
            val nativeCanRevoke = current.active != null || current.pending != null ||
                current.cleanupCredential != null
            val next = if (nativeCanRevoke) {
                beginLogoutTransition(
                    current.copy(logoutState = null),
                    operationId,
                    current.installGeneration
                        ?: throw MutationFailure("background_credential_unavailable"),
                )
            } else {
                current.copy(
                    revision = current.revision.incrementRevision(),
                    installSecret = null,
                    active = null,
                    previous = null,
                    pending = null,
                    capability = null,
                    reservation = null,
                    cleanupCredential = null,
                    logoutState = null,
                )
            }
            when (val persisted = if (next == current) {
                CredentialStoreResult.Success(current)
            } else {
                persist(next)
            }) {
                is CredentialStoreResult.Success -> CredentialStoreResult.Success(
                    if (nativeCanRevoke) {
                        BackgroundLogoutBegin.Owned(persisted.value)
                    } else {
                        BackgroundLogoutBegin.NotOwned(persisted.value)
                    },
                )
                is CredentialStoreResult.Failure -> persisted
            }
        } catch (failure: MutationFailure) {
            CredentialStoreResult.Failure(failure.code)
        } catch (_: Throwable) {
            CredentialStoreResult.Failure("background_credential_invalid")
        }
    }

    /** Only the caller's confirmed operation_id_conflict authorizes a new receipt identity. */
    fun reissueRejectedLogout(
        expectedRevision: Long,
        rejectedOperationId: String,
        replacementOperationId: String,
        panelGenerationFloor: Long? = null,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            val logout = current.logoutState
                ?: throw MutationFailure("background_credential_logout_absent")
            if (logout.phase != BackgroundLogoutPhase.PENDING ||
                logout.operationId != rejectedOperationId || replacementOperationId == rejectedOperationId ||
                current.pending != null) {
                throw MutationFailure("background_credential_mutation_conflict")
            }
            BackgroundCredentialEnvelopeCodec.requireSafeValue(replacementOperationId)
            val allocate = logoutGeneration
                ?: throw MutationFailure("background_generation_unavailable")
            val floor = maxOf(current.installGeneration ?: 0, logout.installGeneration, panelGenerationFloor ?: 0)
            val generation = allocate(floor, "logout:${current.deviceId}:$replacementOperationId")
            require(generation > floor)
            current.copy(revision = current.revision.incrementRevision(), installGeneration = generation,
                logoutState = logout.copy(operationId = replacementOperationId, installGeneration = generation))
        }
    }

    /** Confirm the exact replay tuple on disk: a failed commit may have changed only the cache. */
    fun persistPendingLogout(
        expectedRevision: Long,
        operationId: String,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        val result = readLocked()
        if (result is CredentialStoreResult.Failure) return@synchronized result
        val current = (result as CredentialStoreResult.Success).value
        if (current.revision != expectedRevision) {
            return@synchronized CredentialStoreResult.Failure("background_credential_revision_conflict")
        }
        if (current.logoutState?.phase != BackgroundLogoutPhase.PENDING ||
            current.logoutState.operationId != operationId) {
            return@synchronized CredentialStoreResult.Failure("background_credential_mutation_conflict")
        }
        persist(current)
    }

    fun finalizeLogout(
        expectedRevision: Long,
        operationId: String,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            val logout = current.logoutState
                ?: throw MutationFailure("background_credential_logout_absent")
            if (logout.operationId != operationId) {
                throw MutationFailure("background_credential_mutation_conflict")
            }
            if (logout.phase == BackgroundLogoutPhase.FINALIZED) return@mutate current
            if (current.pending != null) {
                throw MutationFailure("background_credential_activation_pending")
            }
            current.copy(
                revision = current.revision.incrementRevision(),
                installSecret = null,
                active = null,
                previous = null,
                pending = null,
                capability = null,
                reservation = null,
                cleanupCredential = null,
                logoutState = logout.copy(phase = BackgroundLogoutPhase.FINALIZED),
            )
        }
    }

    fun resolveLogoutPendingActivation(
        expectedRevision: Long,
        logoutOperationId: String,
        activationOperationId: String,
        activeExpiresAtUnix: Long?,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> = synchronized(gate) {
        mutate(expectedRevision, advancesRevision = true) { current ->
            val logout = current.logoutState
                ?: throw MutationFailure("background_credential_logout_absent")
            if (logout.phase != BackgroundLogoutPhase.PENDING ||
                logout.operationId != logoutOperationId
            ) {
                throw MutationFailure("background_credential_mutation_conflict")
            }
            val pending = current.pending
                ?: throw MutationFailure("background_credential_pending_absent")
            if (pending.activationOperationId != activationOperationId) {
                throw MutationFailure("background_credential_mutation_conflict")
            }
            val selectedCredential = activeExpiresAtUnix?.let { expiresAtUnix ->
                require(expiresAtUnix > 0)
                BackgroundCredential(
                    deviceId = current.deviceId
                        ?: throw MutationFailure("background_credential_device_mismatch"),
                    panelBase = current.panelBase
                        ?: throw MutationFailure("background_credential_device_mismatch"),
                    token = pending.token,
                    expiresAtUnix = expiresAtUnix,
                )
            } ?: current.cleanupCredential
            current.copy(
                revision = current.revision.incrementRevision(),
                pending = null,
                reservation = null,
                cleanupCredential = selectedCredential,
            )
        }
    }

    private fun beginLogoutTransition(
        current: BackgroundCredentialEnvelope,
        operationId: String,
        installGeneration: Long,
    ): BackgroundCredentialEnvelope {
        BackgroundCredentialEnvelopeCodec.requireSafeValue(operationId)
        require(installGeneration > 0)
        current.logoutState?.let { existing ->
            if (existing.operationId == operationId &&
                existing.installGeneration == installGeneration
            ) {
                return current
            }
            throw MutationFailure("background_credential_logout_pending")
        }
        val generation = logoutGeneration?.invoke(maxOf(installGeneration, current.installGeneration ?: 0),
            "logout:${current.deviceId}:$operationId") ?: installGeneration
        require(generation >= installGeneration)
        val phase = BackgroundLogoutPhase.PENDING
        return current.copy(
            revision = current.revision.incrementRevision(),
            installSecret = current.installSecret,
            active = null,
            previous = null,
            pending = current.pending,
            capability = null,
            reservation = current.reservation.takeIf { current.pending != null },
            cleanupCredential = current.active ?: current.cleanupCredential,
            installGeneration = generation,
            logoutState = BackgroundLogoutState(operationId, generation, phase),
        )
    }

    private fun mutate(
        expectedRevision: Long,
        advancesRevision: Boolean,
        transform: (BackgroundCredentialEnvelope) -> BackgroundCredentialEnvelope,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> {
        val currentResult = readLocked()
        if (currentResult is CredentialStoreResult.Failure) return currentResult
        val current = (currentResult as CredentialStoreResult.Success).value
        if (current.revision != expectedRevision) {
            return CredentialStoreResult.Failure("background_credential_revision_conflict")
        }
        return try {
            val next = transform(current)
            if (next == current) return CredentialStoreResult.Success(current)
            val expectedNext = if (advancesRevision) current.revision + 1 else current.revision
            if (next.revision != expectedNext) {
                return CredentialStoreResult.Failure("background_credential_revision_invalid")
            }
            persist(next)
        } catch (failure: MutationFailure) {
            CredentialStoreResult.Failure(failure.code)
        } catch (_: Throwable) {
            CredentialStoreResult.Failure("background_credential_invalid")
        }
    }

    private fun readLocked(): CredentialStoreResult<BackgroundCredentialEnvelope> {
        val plaintext = try {
            backend.read()
        } catch (_: Throwable) {
            return CredentialStoreResult.Failure("background_credential_read_failed")
        } ?: return if (capturedOwnerOperation.get() != null) {
            CredentialStoreResult.Failure("background_owner_cancelled")
        } else CredentialStoreResult.Success(BackgroundCredentialEnvelope())
        return try {
            val current = BackgroundCredentialEnvelopeCodec.decode(plaintext)
            val captured = capturedOwnerOperation.get()
            if (captured != null && (current.ownerOperation != captured ||
                    captured.expiresAtUnixMs <= nowMillis() ||
                    current.ownerCancelEpoch?.let { captured.scope.authEpoch <= it } == true)) {
                CredentialStoreResult.Failure("background_owner_cancelled")
            } else CredentialStoreResult.Success(current)
        } catch (_: Throwable) {
            CredentialStoreResult.Failure("background_credential_corrupt")
        } finally {
            plaintext.fill(0)
        }
    }

    private fun persist(
        envelope: BackgroundCredentialEnvelope,
    ): CredentialStoreResult<BackgroundCredentialEnvelope> {
        val plaintext = try {
            BackgroundCredentialEnvelopeCodec.encode(envelope)
        } catch (_: Throwable) {
            return CredentialStoreResult.Failure("background_credential_invalid")
        }
        return try {
            if (backend.write(plaintext)) CredentialStoreResult.Success(envelope)
            else CredentialStoreResult.Failure("background_credential_write_failed")
        } catch (_: Throwable) {
            CredentialStoreResult.Failure("background_credential_write_failed")
        } finally {
            plaintext.fill(0)
        }
    }

    private fun requireMutationReady(envelope: BackgroundCredentialEnvelope) {
        if (envelope.deviceId == null || envelope.panelBase == null ||
            envelope.installSecret == null
        ) {
            throw MutationFailure("background_credential_unavailable")
        }
    }

    private fun Long.incrementRevision(): Long {
        if (this == Long.MAX_VALUE) throw MutationFailure(
            "background_credential_revision_exhausted",
        )
        return this + 1
    }

    private class MutationFailure(val code: String) : RuntimeException(code)

    companion object {
        fun save(context: Context, credential: BackgroundCredential) {
            val store = AndroidBackgroundCredentialStores.open(context)
            val current = when (val result = store.read()) {
                is CredentialStoreResult.Success -> result.value
                is CredentialStoreResult.Failure -> error(result.code)
            }
            val saved = if (current.revision == 0L) {
                store.importLegacy(credential)
            } else {
                store.replaceLegacyCredential(current.revision, credential)
            }
            check(saved is CredentialStoreResult.Success) {
                (saved as CredentialStoreResult.Failure).code
            }
        }

        fun load(context: Context): BackgroundCredential? =
            when (val result = AndroidBackgroundCredentialStores.open(context).read()) {
                is CredentialStoreResult.Success -> result.value.active
                is CredentialStoreResult.Failure -> null
            }

        fun clear(context: Context): Boolean {
            val store = AndroidBackgroundCredentialStores.open(context)
            val current = when (val result = store.read()) {
                is CredentialStoreResult.Success -> result.value
                is CredentialStoreResult.Failure -> return false
            }
            if (current.revision == 0L) return true
            return store.clear(current.revision) is CredentialStoreResult.Success
        }

        fun clearInvalidCredential(context: Context): Boolean {
            val store = AndroidBackgroundCredentialStores.open(context)
            val current = when (val result = store.read()) {
                is CredentialStoreResult.Success -> result.value
                is CredentialStoreResult.Failure -> return false
            }
            if (current.pending != null || current.reservation != null ||
                current.logoutState != null
            ) {
                return true
            }
            if (current.revision == 0L) return true
            return store.clear(current.revision) is CredentialStoreResult.Success
        }
    }
}

private const val BACKGROUND_PREFERENCES = "nelomai-background-credential"
private const val BACKGROUND_LEGACY_CIPHERTEXT = "ciphertext"
private const val BACKGROUND_LEGACY_IV = "iv"
private const val BACKGROUND_RECORD = "encrypted-envelope-v3"
private const val BACKGROUND_KEY_ALIAS = "nelomai-background-credential"

internal class AndroidLegacyBackgroundCredentialReader(context: Context) {
    private val preferences = context.applicationContext.getSharedPreferences(
        BACKGROUND_PREFERENCES,
        Context.MODE_PRIVATE,
    )

    fun read(): BackgroundCredential? {
        val encodedCiphertext = preferences.getString(BACKGROUND_LEGACY_CIPHERTEXT, null)
            ?: return null
        val encodedIv = preferences.getString(BACKGROUND_LEGACY_IV, null) ?: return null
        var plaintext: ByteArray? = null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                androidEnvelopeSecretKey(BACKGROUND_KEY_ALIAS),
                GCMParameterSpec(128, Base64.decode(encodedIv, Base64.NO_WRAP)),
            )
            plaintext = cipher.doFinal(Base64.decode(encodedCiphertext, Base64.NO_WRAP))
            val payload = JSONObject(plaintext.toString(Charsets.UTF_8))
            require(payload.getInt("format") == 2)
            BackgroundCredential(
                deviceId = BackgroundCredentialEnvelopeCodec.normalizeDeviceId(
                    payload.getString("deviceId"),
                ),
                panelBase = BackgroundCredentialEnvelopeCodec.normalizePanelBase(
                    payload.getString("panelBase"),
                ),
                token = payload.getString("token"),
                expiresAtUnix = payload.getLong("expiresAtUnix"),
            )
        } catch (_: Throwable) {
            null
        } finally {
            plaintext?.fill(0)
        }
    }
}

internal object AndroidBackgroundCredentialStores {
    @Volatile
    private var instance: BackgroundCredentialStore? = null

    fun open(context: Context): BackgroundCredentialStore = instance ?: synchronized(this) {
        instance ?: create(context.applicationContext).also { instance = it }
    }

    private fun create(context: Context): BackgroundCredentialStore {
        val store = BackgroundCredentialStore(
            AndroidSecureEnvelopeBackend(
                context = context,
                preferenceName = BACKGROUND_PREFERENCES,
                recordName = BACKGROUND_RECORD,
                keyAlias = BACKGROUND_KEY_ALIAS,
            ),
            logoutGeneration = { minimum, key ->
                requireNotNull(AndroidInstallGenerations.reserve(context, minimum, key))
            },
        )
        // Legacy import is owned by the locked common migration before any
        // engine loads; a runtime must never fall back to another namespace.
        return store
    }

    internal fun resetForTests() = synchronized(this) {
        instance = null
    }
}
