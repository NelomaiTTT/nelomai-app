//! A latest Android runtime can be replaced before its logout reaches the
//! broker. Keep only the original, nonsecret scope across that replacement.
use super::*;
use crate::{
    host::{HostRequestV1, HostResponseV1},
    selection::{atomic_nonsecret_write, read_optional_bounded},
};
use std::{
    fs, io,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::sync::{Mutex, MutexGuard};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogoutIntent {
    scope: ScopeStamp,
    confirmed: bool,
}

pub(super) enum LastLogout {
    Idle,
    TimedOut(ScopeStamp, Instant),
    Completed,
}

pub(super) struct AndroidLogout {
    path: PathBuf,
    gate: Mutex<LastLogout>,
    generation: AtomicU64,
    clear_quick_plan: Box<dyn Fn(Instant) -> Result<(), PrivateError> + Send + Sync>,
}

impl AndroidLogout {
    #[cfg(all(test, unix))]
    pub(super) async fn hold_admission(&self) -> impl Drop + '_ {
        self.gate.lock().await
    }

    // Clicks and startup recovery use different entry points but serialize
    // on this gate. A waiter only shares a timeout for the same saved intent.
    async fn enter(
        &self,
        queued: u64,
    ) -> Result<(MutexGuard<'_, LastLogout>, Option<LogoutIntent>), PrivateError> {
        let guard = self.gate.lock().await;
        let intent = self.load()?;
        if self.generation.load(Ordering::Acquire) != queued
            && intent.as_ref().is_some_and(
                |intent| matches!(&*guard, LastLogout::TimedOut(scope, _) if scope == &intent.scope),
            )
        {
            return Err(PrivateError::Timeout);
        }
        Ok((guard, intent))
    }

    fn track(
        &self,
        last: &mut LastLogout,
        scope: ScopeStamp,
        result: Result<bool, PrivateError>,
    ) -> Result<bool, PrivateError> {
        *last = match result {
            Err(PrivateError::Timeout) => {
                LastLogout::TimedOut(scope, Instant::now() + Duration::from_secs(1))
            }
            Ok(true) => LastLogout::Completed,
            _ => LastLogout::Idle,
        };
        self.generation.fetch_add(1, Ordering::Release);
        result
    }

    pub(super) fn pending(&self) -> bool {
        // Never queue a passive scheduler behind admission while holding
        // lifecycle. A failed read leaves the journal for a later tick.
        let Ok(_guard) = self.gate.try_lock() else {
            return true;
        };
        !matches!(self.load(), Ok(None))
    }

    fn load(&self) -> Result<Option<LogoutIntent>, PrivateError> {
        read_optional_bounded(&self.path, MAX_FRAME_BYTES)
            .map_err(|_| PrivateError::RecoveryRequired)?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(|_| PrivateError::RecoveryRequired))
            .transpose()
    }

    fn save(&self, intent: &LogoutIntent) -> Result<(), PrivateError> {
        let bytes = serde_json::to_vec(intent).map_err(|_| PrivateError::Protocol)?;
        atomic_nonsecret_write(&self.path, &bytes).map_err(|_| PrivateError::RecoveryRequired)
    }

    fn retire(&self) -> Result<(), PrivateError> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(PrivateError::RecoveryRequired),
        }
    }

    fn finish(&self, mut intent: LogoutIntent, deadline: Instant) -> Result<(), PrivateError> {
        if !intent.confirmed {
            intent.confirmed = true;
            self.save(&intent)?;
        }
        if Instant::now() >= deadline {
            return Err(PrivateError::Timeout);
        }
        (self.clear_quick_plan)(deadline)?;
        if Instant::now() >= deadline {
            return Err(PrivateError::Timeout);
        }
        self.retire()
    }

    pub(super) fn check_login(&self) -> Result<(), PrivateError> {
        // A replacement Login must not overtake confirmed logout cleanup.
        if self.load()?.is_some() {
            return Err(PrivateError::RecoveryRequired);
        }
        Ok(())
    }
}

impl PrivateRuntimeAuthClient {
    pub fn enable_android_logout_recovery(
        &mut self,
        path: PathBuf,
        clear_quick_plan: impl Fn(Instant) -> Result<(), PrivateError> + Send + Sync + 'static,
    ) {
        self.android_logout = Some(AndroidLogout {
            path,
            gate: Mutex::new(LastLogout::Idle),
            generation: AtomicU64::new(0),
            clear_quick_plan: Box::new(clear_quick_plan),
        });
    }

    pub(super) async fn logout_android(
        &self,
        recovery: &AndroidLogout,
    ) -> Result<(), PrivateError> {
        let replay_deadline = Instant::now() + REQUEST_BUDGET;
        let queued = recovery.generation.load(Ordering::Acquire);
        // Unlike a passive check, a new Logout must still record its intent
        // if a preceding Login finishes while this click waits for the gate.
        let (mut guard, source) = recovery.enter(queued).await?;
        if let Some(source) = source {
            return self
                .replay_android_logout(recovery, source, &mut guard, replay_deadline)
                .await?
                .then_some(())
                .ok_or(PrivateError::Cancelled);
        }
        // Only a click already queued behind the completed Stop can join it.
        // Another explicit Logout must still fence requests on LoggedOut.
        if recovery.generation.load(Ordering::Acquire) != queued
            && matches!(*guard, LastLogout::Completed)
        {
            return Ok(());
        }
        let deadline = Instant::now() + REQUEST_BUDGET;
        let source = self.stamp(deadline).await?.ok_or(PrivateError::Cancelled)?;
        let intent = LogoutIntent {
            scope: source.clone(),
            confirmed: false,
        };
        recovery.save(&intent)?;
        let result = self
            .send_logout(Some(intent.scope.clone()), deadline)
            .await
            .and_then(|()| recovery.finish(intent, deadline))
            .map(|()| true);
        recovery.track(&mut guard, source, result).map(|_| ())
    }

    /// True when the original logout was completed, including owner readiness.
    pub fn recover_pending_android_logout(
        &self,
    ) -> impl std::future::Future<Output = Result<bool, PrivateError>> + '_ {
        // Capture at creation, before RuntimeStartup serializes readiness.
        // Read the durable scope only under the gate, after that wait.
        let queued = self
            .android_logout
            .as_ref()
            .map(|recovery| (recovery, recovery.generation.load(Ordering::Acquire)));
        async move {
            let Some((recovery, queued)) = queued else {
                return Ok(false);
            };
            let deadline = Instant::now() + REQUEST_BUDGET;
            let (mut guard, source) = timeout_at(deadline, recovery.enter(queued))
                .await
                .map_err(|_| PrivateError::Timeout)??;
            let Some(source) = source else {
                return Ok(false);
            };
            // Both the scheduler wake and the UI bootstrap can be created
            // after track(). Let the first retry interval elapse. A new
            // explicit Logout or Login can still proceed immediately.
            if matches!(&*guard, LastLogout::TimedOut(scope, retry_at)
                if scope == &source.scope && Instant::now() < *retry_at)
            {
                return Err(PrivateError::Timeout);
            }
            match self
                .replay_android_logout(recovery, source, &mut guard, deadline)
                .await
            {
                // The scope or a writer lease can change while this replay is in
                // flight. Re-observe the saved intent on the next readiness pass.
                Err(PrivateError::Cancelled) => Err(PrivateError::RecoveryRequired),
                result => result,
            }
        }
    }

    /// Permit the broker's existing same-account recovery for an unknown
    /// password outcome. Keep replay serialized until that explicit Login
    /// finishes. A rejected Login leaves the original intent intact.
    pub(super) async fn prepare_android_login<'a>(
        &self,
        recovery: &'a AndroidLogout,
    ) -> Result<Option<MutexGuard<'a, LastLogout>>, PrivateError> {
        // Login is a new intent. Recheck the journal even when a queued
        // background Logout timed out before this password submission.
        let deadline = Instant::now() + REQUEST_BUDGET;
        let mut guard = timeout_at(deadline, recovery.gate.lock())
            .await
            .map_err(|_| PrivateError::Timeout)?;
        let Some(intent) = recovery.load()? else {
            // An intervening Login needs its own cancellation fence.
            *guard = LastLogout::Idle;
            return Ok(None);
        };
        match self
            .replay_android_logout(recovery, intent, &mut guard, deadline)
            .await
        {
            Ok(_) => {
                *guard = LastLogout::Idle;
                Ok(None)
            }
            Err(PrivateError::OutcomeUnknown) => Ok(Some(guard)),
            Err(error) => Err(error),
        }
    }

    async fn replay_android_logout(
        &self,
        recovery: &AndroidLogout,
        intent: LogoutIntent,
        last: &mut LastLogout,
        deadline: Instant,
    ) -> Result<bool, PrivateError> {
        // Gate, State and replay share one request budget. The owner reserves
        // one margin for its reply and one for the child's Stop confirmation.
        // A waiter with no room for both must not dispatch another operation.
        if deadline.saturating_duration_since(Instant::now()) <= AUTH_REPLY_MARGIN * 2 {
            return Err(PrivateError::Timeout);
        }
        let scope = intent.scope.clone();
        let result = self
            .replay_android_logout_locked(recovery, intent, deadline)
            .await;
        recovery.track(last, scope, result)
    }

    async fn replay_android_logout_locked(
        &self,
        recovery: &AndroidLogout,
        intent: LogoutIntent,
        deadline: Instant,
    ) -> Result<bool, PrivateError> {
        let AuthResponseV1::State { stamp, state } =
            self.request(AuthRequestV1::State, deadline).await?
        else {
            return Err(PrivateError::Protocol);
        };

        if stamp != intent.scope && !stamp.follows_logout_of(&intent.scope) {
            recovery.retire()?;
            return Ok(false);
        }

        if state == RuntimeAuthState::AuthenticationOutcomeUnknown {
            return Err(PrivateError::OutcomeUnknown);
        }

        if deadline.saturating_duration_since(Instant::now()) <= AUTH_REPLY_MARGIN * 2 {
            return Err(PrivateError::Timeout);
        }
        if intent.confirmed {
            if state != RuntimeAuthState::LoggedOut {
                return Err(PrivateError::RecoveryRequired);
            }
            match self
                .owner_request_until(HostRequestV1::RuntimeReady, deadline)
                .await?
            {
                HostResponseV1::Done => {}
                _ => return Err(PrivateError::Protocol),
            }
        } else {
            // A signed-out observation alone is not a physical Stop ACK.
            // The existing fenced Logout on LoggedOut repeats local cleanup
            // without making another revocation HTTP request.
            self.send_logout(Some(stamp), deadline).await?;
        }
        recovery.finish(intent, deadline)?;
        Ok(true)
    }
}
