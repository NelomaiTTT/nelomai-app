package ru.nelomai.tunnel

import android.content.Context
import org.json.JSONObject
import java.util.UUID

/** Container compatibility for the stable contract-v1 credential store. Run in
 * :vpn, before constructing its engine, so no old executor or preferences cache
 * can race this one-record handoff. No stable artifact is patched or rebuilt. */
object StableBackgroundProvision {
    /** Reserve before any immutable engine can cache the namespace, including status/quick Start. */
    fun prepareEngine(
        context: Context,
        version: String,
        sessionGeneration: Long? = null,
        authenticatedEpoch: Long? = null,
        authenticatedGeneration: Long? = null,
        authenticatedDevice: String? = null,
        allowLogoutCleanup: Boolean = true,
    ) {
        require(version.length in 1..128 && version.all { it.isLetterOrDigit() || it in ".-+_" })
        val name = "runtime.stable.state.$version.nelomai-background-credential"
        prepareEngine(AndroidSecureEnvelopeBackend(context, name, "encrypted-envelope-v3", name, scoped = false),
            sessionGeneration, authenticatedEpoch = authenticatedEpoch,
            authenticatedGeneration = authenticatedGeneration, authenticatedDevice = authenticatedDevice,
            allowLogoutCleanup = allowLogoutCleanup) {
            minimum -> requireNotNull(AndroidInstallGenerations.reserve(context, minimum, generationKey(version)))
        }
    }

    internal fun prepareEngine(
        backend: EncryptedRecordBackend,
        sessionGeneration: Long? = null,
        checkDeadline: () -> Unit = {},
        authenticatedEpoch: Long? = null,
        authenticatedGeneration: Long? = null,
        authenticatedDevice: String? = null,
        allowLogoutCleanup: Boolean = true,
        reserve: (Long) -> Long,
    ) {
        val current = readEnvelope(backend)
        // An early service command must not open the old authenticated namespace.
        // Cleanup receipts and an unissued namespace still use the existing paths.
        val retainedGeneration = current.ownerScope?.sessionGeneration
        check(sessionGeneration == null || retainedGeneration == null ||
            retainedGeneration >= sessionGeneration || current.installSecret == null || current.logoutState != null
        ) { "background_generation_unprepared" }
        val logout = current.logoutState
        val superseded = canSupersedePendingLogout(current, authenticatedEpoch, authenticatedDevice)
        if (logout?.phase == BackgroundLogoutPhase.PENDING && !superseded) {
            check(allowLogoutCleanup || authenticatedEpoch != null) { "background_generation_unprepared" }
            return
        }
        val emptyFinalized = logout?.phase == BackgroundLogoutPhase.FINALIZED && current.installSecret == null
        val afterCancel = authenticatedEpoch != null &&
            current.ownerCancelEpoch?.let { authenticatedEpoch > it } != false
        val retained = current.ownerScope
        val currentUnissuedLogin = afterCancel && retained != null && authenticatedEpoch == retained.authEpoch &&
            authenticatedGeneration == retained.sessionGeneration
        val retired = superseded || emptyFinalized || (hasUnownedLogout(current) && !currentUnissuedLogin)
        val newLogin = afterCancel &&
            (retained == null || requireNotNull(authenticatedEpoch) > retained.authEpoch || currentUnissuedLogin)
        if (retired && !newLogin) {
            check(allowLogoutCleanup) { "background_generation_unprepared" }
            return
        }
        checkDeadline()
        val floor = current.installGeneration ?: 0
        val minimum = if (superseded || emptyFinalized) {
            Math.addExact(maxOf(floor, requireNotNull(logout).installGeneration), 1)
        } else floor
        val generation = reserve(minimum)
        require(generation >= minimum)
        val changed = current.installGeneration != generation || logout != null
        // Confirm the projection durably before allowing the engine to load.
        // An interrupted new-login activation keeps its exact mutation IDs.
        val prepared = if (retired) retireEnrollment(current, generation)
            else current.copy(revision = if (changed) Math.addExact(current.revision, 1) else current.revision,
                installGeneration = generation, logoutState = null)
        val encoded = BackgroundCredentialEnvelopeCodec.encode(prepared)
        try {
            checkDeadline()
            check(backend.write(encoded)) { "background_credential_persist_failed" }
        } finally { encoded.fill(0) }
    }

    private fun generationKey(version: String) = "stable:$version"

    fun prepare(context: Context, request: String, engineLoaded: Boolean, confirmedLogin: Boolean = false): Boolean {
        require(request.toByteArray().size <= 65536)
        // The dispatcher has matched this owner identity to the selected runtime.
        // Use that exact namespace, never a release number baked into the container.
        val operation = NativeOwnerOperation.fromJson(
            JSONObject(JSONObject(request).getString("owner_operation")))
        val scope = operation.scope
        val checkDeadline = { check(operation.expiresAtUnixMs > System.currentTimeMillis()) }
        require(scope.slot == "stable" && scope.runtimeContractVersion == 1L)
        val name = "runtime.stable.state.${scope.runtimeVersion}.nelomai-background-credential"
        val backend = AndroidSecureEnvelopeBackend(context, name, "encrypted-envelope-v3", name, scoped = false)
        val reserve = { minimum: Long ->
            requireNotNull(AndroidInstallGenerations.reserve(context, minimum, generationKey(scope.runtimeVersion)))
        }
        // Provision can be the first call in a fresh process, before any status or Start.
        if (!engineLoaded && confirmedLogin && canSupersedePendingLogout(readEnvelope(backend), scope.authEpoch, scope.deviceId)) {
            prepareEngine(backend, checkDeadline = checkDeadline, authenticatedEpoch = scope.authEpoch,
                authenticatedGeneration = scope.sessionGeneration, authenticatedDevice = scope.deviceId, reserve = reserve)
        } else {
            if (!prepare(backend, request, engineLoaded, System::currentTimeMillis)) return false
            if (!engineLoaded) prepareEngine(backend, checkDeadline = checkDeadline, reserve = reserve)
        }
        return prepareGeneration(backend, request, engineLoaded, checkDeadline) { minimum, key, allowNew ->
            AndroidInstallGenerations.reserve(context, minimum, key, allowNew)
        }
    }

    internal fun prepareGeneration(backend: EncryptedRecordBackend, request: String,
        engineLoaded: Boolean, checkDeadline: () -> Unit = {}, reserve: (Long, String, Boolean) -> Long?): Boolean {
        val input = JSONObject(request)
        val operation = NativeOwnerOperation.fromJson(JSONObject(input.getString("owner_operation")))
        val scope = operation.scope
        require(scope.slot == "stable" && scope.runtimeContractVersion == 1L)
        require(input.getString("device_id") == scope.deviceId)
        require(input.getString("access_token").isNotBlank() && input.getString("install_secret").isNotBlank())
        val bytes = backend.read()
        val current = try { bytes?.let(BackgroundCredentialEnvelopeCodec::decode) ?: BackgroundCredentialEnvelope() }
            finally { bytes?.fill(0) }
        require(current.logoutState?.phase != BackgroundLogoutPhase.PENDING)
        val finalized = current.logoutState?.phase == BackgroundLogoutPhase.FINALIZED
        val emptyNotOwned = hasUnownedLogout(current) &&
            current.ownerScope?.let { scope.authEpoch > it.authEpoch } != false
        val retired = finalized || emptyNotOwned
        require(retired || current.deviceId == null || current.deviceId == scope.deviceId)
        require(current.installSecret == null || current.installSecret == input.getString("install_secret"))
        require(current.ownerCancelEpoch?.let { scope.authEpoch > it } != false)
        if (retired) {
            require(current.installSecret == null && current.pending == null && current.reservation == null)
            // Old stable may have admitted this login before its bearer
            // issuance failed, while still retaining the prior FINALIZED marker.
            val currentUnissuedLogin = current.ownerCancelEpoch?.let { scope.authEpoch > it } == true &&
                current.ownerScope?.let { scope == it || scope.isSuccessorOf(it, operation.provisionPredecessor) } == true
            require(current.ownerScope == null || scope.authEpoch > current.ownerScope.authEpoch || currentUnissuedLogin)
        }
        val floor = maxOf(current.installGeneration ?: 0, current.logoutState?.installGeneration ?: 0)
        val minimum = if (finalized) Math.addExact(floor, 1) else floor
        checkDeadline()
        val generation = reserve(minimum, generationKey(scope.runtimeVersion), !engineLoaded)
        check(generation != null) { "background_generation_unprepared" }
        if (!retired && current.installGeneration == generation) return true
        // FINALIZED fences credentials, not legacy foreground Start. An engine
        // may already own a live tunnel: defer counter migration until its normal
        // idle process recycle instead of asking the owner to force-kill :vpn.
        check(!engineLoaded) { "background_generation_unprepared" }
        // Retire the completed identity as an empty enrollment. Native admission
        // binds the new owner later; interruption/logout before that stays
        // recoverable. Preserve the generation and attempt/cancel fences.
        val prepared = if (retired) retireEnrollment(current, generation)
            else current.copy(revision = Math.addExact(current.revision, 1), installGeneration = generation)
        val encoded = BackgroundCredentialEnvelopeCodec.encode(prepared)
        try {
            checkDeadline()
            check(backend.write(encoded)) { "background_credential_persist_failed" }
        } finally { encoded.fill(0) }
        return true
    }

    private fun readEnvelope(backend: EncryptedRecordBackend): BackgroundCredentialEnvelope {
        val bytes = backend.read()
        return try { bytes?.let(BackgroundCredentialEnvelopeCodec::decode) ?: BackgroundCredentialEnvelope() }
            finally { bytes?.fill(0) }
    }

    private fun canSupersedePendingLogout(
        current: BackgroundCredentialEnvelope, epoch: Long?, device: String?,
    ): Boolean {
        val cancelled = current.ownerCancelEpoch ?: return false
        val oldOwner = current.ownerScope ?: return false
        // Confirmed password Login on the same panel device revokes its previous
        // normal tokens and discards staged issuance. Preserve other cleanup proofs.
        return current.logoutState?.phase == BackgroundLogoutPhase.PENDING &&
            oldOwner.slot == "stable" && oldOwner.authEpoch < cancelled &&
            epoch != null && epoch > cancelled && device != null &&
            device == current.deviceId && device == oldOwner.deviceId
    }

    private fun hasUnownedLogout(current: BackgroundCredentialEnvelope): Boolean =
        current.logoutState == null && current.ownerCancelEpoch != null &&
            (current.ownerScope != null || current.deviceId != null) &&
            current.installSecret == null && current.active == null && current.previous == null &&
            current.pending == null && current.reservation == null && current.cleanupCredential == null

    private fun retireEnrollment(current: BackgroundCredentialEnvelope, generation: Long) =
        current.copy(revision = Math.addExact(current.revision, 1), installGeneration = generation,
            logoutState = null, deviceId = null, panelBase = null, ownerScope = null, ownerOperation = null,
            installSecret = null, active = null, previous = null, pending = null, reservation = null,
            cleanupCredential = null, requiresFreshProvision = true)

    /** A loaded engine defers namespace mutation until its normal idle exit. */
    internal fun prepare(backend: EncryptedRecordBackend, request: String,
        engineLoaded: Boolean, nowMillis: Long): Boolean =
        prepare(backend, request, engineLoaded) { nowMillis }

    internal fun prepare(backend: EncryptedRecordBackend, request: String,
        engineLoaded: Boolean, currentTimeMillis: () -> Long): Boolean {
        require(request.toByteArray().size <= 65536)
        val input = JSONObject(request)
        val owner = JSONObject(input.getString("owner_operation"))
        val operation = NativeOwnerOperation.fromJson(owner)
        val scope = operation.scope
        require(scope.slot == "stable" && scope.runtimeContractVersion == 1L)
        require(operation.expiresAtUnixMs > currentTimeMillis())
        val raw = backend.read() ?: return true
        val current = try { BackgroundCredentialEnvelopeCodec.decode(raw) } finally { raw.fill(0) }
        val retained = current.ownerScope ?: return true // immutable legacy adoption owns this case
        if (retained == scope) return true
        // Authorize a newer login here; generation preparation retires the
        // completed marker before the immutable engine reads its counter.
        if ((current.logoutState?.phase == BackgroundLogoutPhase.FINALIZED ||
            (current.logoutState == null && current.ownerCancelEpoch?.let { scope.authEpoch > it } == true)) &&
            current.installSecret == null && current.active == null && current.previous == null &&
            current.pending == null && current.reservation == null && current.cleanupCredential == null &&
            (scope.authEpoch > retained.authEpoch ||
                (current.logoutState?.phase == BackgroundLogoutPhase.FINALIZED &&
                    current.ownerCancelEpoch?.let { scope.authEpoch > it } == true &&
                    scope.isSuccessorOf(retained, operation.provisionPredecessor)))) return true
        val source = requireNotNull(operation.provisionPredecessor)
        val proof = owner.getJSONObject("provision_predecessor")
        require(source.authEpoch == scope.authEpoch && source.deviceId == scope.deviceId &&
            source.sessionGeneration == scope.sessionGeneration - 1)
        require(retained.slot == scope.slot && retained.runtimeVersion == scope.runtimeVersion &&
            retained.runtimeContractVersion == scope.runtimeContractVersion)
        val sameSlot = source.slot == scope.slot
        if (sameSlot) {
            require(proof.optString("decision") == "cancel" && source.runtimeVersion == scope.runtimeVersion &&
                source.containerVersion == scope.containerVersion &&
                source.runtimeContractVersion == scope.runtimeContractVersion &&
                source.family == scope.family && retained.family == scope.family && retained.authEpoch == scope.authEpoch &&
                retained.sessionGeneration <= source.sessionGeneration)
        } else {
            require(source.slot == "latest" && retained.sessionGeneration < source.sessionGeneration)
        }
        val newLogin = scope.authEpoch > retained.authEpoch && scope.deviceId == retained.deviceId
        require(scope.isSuccessorOf(retained, source) || newLogin)
        val unissued = current.deviceId == null && current.panelBase == null && current.installSecret == null &&
            current.active == null && current.previous == null && current.pending == null &&
            current.reservation == null && current.cleanupCredential == null && current.logoutState == null
        require((unissued || current.deviceId == scope.deviceId) && input.getString("device_id") == scope.deviceId)
        require(unissued || current.panelBase == "https://nelomai.ru")
        require(input.getString("access_token").isNotBlank())
        require(unissued || (current.installSecret != null && current.installSecret == input.getString("install_secret")))
        require(operation.attempt > current.ownerAttempt)
        require(current.ownerCancelEpoch?.let { scope.authEpoch > it } != false &&
            current.logoutState == null && current.cleanupCredential == null)
        require(!newLogin || (current.pending == null && current.reservation == null))
        if (sameSlot || current.pending != null || current.reservation != null) {
            // These IDs come only from the protected common owner's exact CLEAN
            // receipt + completed resume. That server transaction revokes all
            // old normal tokens and staged issuance. A local slot change, timeout
            // or predecessor scope alone does not authorize dropping a mutation.
            for (field in listOf("reconcile_operation_id", "resume_operation_id")) {
                val id = proof.optString(field)
                require(UUID.fromString(id).toString() == id)
            }
        }
        check(!engineLoaded) { "background_generation_unprepared" }
        // Only after physical engine exit can no late old HTTP executor write
        // its revoked result. Retire the confirmed old projections atomically;
        // immutable stable must provision again with the current bearer.
        val prepared = current.copy(revision = Math.addExact(current.revision, 1),
            ownerScope = if (unissued) null else scope, ownerOperation = null, active = null, previous = null,
            pending = null, reservation = null)
        val bytes = BackgroundCredentialEnvelopeCodec.encode(prepared)
        try {
            require(operation.expiresAtUnixMs > currentTimeMillis())
            check(backend.write(bytes)) { "background_credential_persist_failed" }
        } finally { bytes.fill(0) }
        return true
    }
}
