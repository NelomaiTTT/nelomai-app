use super::{transport::*, *};
use crate::host::{LegacyLogoutChild, LegacyRuntimeRecords};
use crate::{AuthBroker, BrokerAuthState, BrokerError, LocalAuthStop, RuntimeClientProfile};
use async_trait::async_trait;
use nelomai_client_api::{LoginRequest, RuntimeTarget};
use nelomai_client_core::{CoreError, RuntimeAuthProvider};
use nelomai_client_storage::BrokerRequestV1;
use nelomai_contracts::{Bootstrap, ConnectionIntentCapability, Platform, RuntimeSlot};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, Semaphore};

/// Trusted native/desktop dispatcher in the owner only. Protected requests and
/// callback credentials terminate here; runtime sees action/status/access only.
#[async_trait]
pub trait PrivateBackgroundDispatcher: Send + Sync {
    /// Platform-specific data normally added on the first upload, after seal.
    /// No new IPC request from the runtime is accepted for this operation.
    async fn stop_report_attachment(
        &self,
        _report: &nelomai_client_api::DiagnosticUploadRequest,
    ) -> Option<String> {
        None
    }
    async fn cleanup_push(&self) -> Result<(), BrokerError> {
        Err(BrokerError::RecoveryRequired)
    }
    /// Existing owner/native cleanup handoff, never a runtime-provided ticket.
    async fn prepare_revocation(&self, cancel_epoch: u64) -> Result<(), BrokerError>;
    #[cfg(target_os = "android")]
    async fn prepare_stable_reentry(
        &self,
        _request: crate::NativeAuthRequest,
    ) -> Result<(), crate::NativeAuthFailure> {
        Err(crate::NativeAuthFailure::NotIssued)
    }
    async fn start_route(&self) -> Option<NonZeroU64> {
        None
    }
    async fn read_start_bootstrap(
        &self,
        _access: &AccessSnapshot,
        _deadline: Instant,
    ) -> Option<Bootstrap> {
        None
    }
    async fn dispatch_observed_provision(
        &self,
        request: crate::NativeAuthRequest,
        _observed: Option<ConnectionIntentCapability>,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure> {
        self.dispatch(request, BackgroundAction::Provision).await
    }
    async fn dispatch(
        &self,
        request: crate::NativeAuthRequest,
        action: BackgroundAction,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure>;
}

/// Opaque association minted by the trusted launcher after file verification
/// and actual child endpoint transfer. There is deliberately no production
/// hash/PID constructor: Task9 must implement that verified factory.
pub struct LaunchBinding {
    target: RuntimeTarget,
    incarnation: String,
}
impl LaunchBinding {
    pub(crate) fn from_common_host(target: RuntimeTarget, incarnation: String) -> Self {
        Self {
            target,
            incarnation,
        }
    }
    #[cfg(test)]
    pub(super) fn fixture(target: RuntimeTarget, incarnation: &str) -> Self {
        Self {
            target,
            incarnation: incarnation.into(),
        }
    }
}

// Single-use evidence on this admitted channel only. Do not retain the bearer
// or a full bootstrap. Only Common's own authenticated read populates this.
struct StartObservation {
    stamp: ScopeStamp,
    token: [u8; 32],
    route: NonZeroU64,
    request: [u8; 32],
    device: String,
    capability: Option<ConnectionIntentCapability>,
    expires: Instant,
}
pub struct RemoteOwner {
    start_observation: Mutex<Option<StartObservation>>,
    binding: LaunchBinding,
    profile: RuntimeClientProfile,
    pub(super) outbox: Arc<Outbox>,
    acks: Arc<Pending<(ControlAckV1, Instant)>>,
    incoming: Mutex<Option<mpsc::Receiver<(FrameV1, Instant)>>>,
    pub(super) logins: Mutex<HashMap<u64, (ScopeStamp, Option<BrokerRequestV1>)>>,
    background: Option<Arc<dyn PrivateBackgroundDispatcher>>,
    commands: Option<Arc<dyn crate::host::PrivateOwnerCommands>>,
}
#[cfg(test)]
pub(super) fn queued_frames(owner: &RemoteOwner) -> usize {
    owner.incoming.lock().unwrap().as_ref().unwrap().len()
}

#[cfg(test)]
pub(super) fn acknowledge_test_control(owner: &RemoteOwner, id: u64, ack: ControlAckV1) {
    owner
        .acks
        .finish(id, (ack, Instant::now() + REQUEST_BUDGET))
        .unwrap();
}
struct LoginAssociation<'a> {
    owner: &'a RemoteOwner,
    id: u64,
}
struct AdmissionLease<'a> {
    owner: &'a RemoteOwner,
    lease: PreparedLease,
    granted: bool,
}

struct RemoteCleanupLease {
    outbox: Arc<Outbox>,
    lease: PreparedLease,
}
impl Drop for RemoteCleanupLease {
    fn drop(&mut self) {
        let result = self.outbox.id().and_then(|id| {
            self.outbox.enqueue(
                FrameV1::new(
                    id,
                    MessageV1::Control(ControlV1::Abort {
                        lease: self.lease.clone(),
                    }),
                ),
                Instant::now() + REQUEST_BUDGET,
            )
        });
        if result.is_err() {
            self.outbox.close();
        }
    }
}
impl Drop for AdmissionLease<'_> {
    fn drop(&mut self) {
        if !self.granted {
            let result = self.owner.outbox.id().and_then(|id| {
                self.owner.outbox.enqueue(
                    FrameV1::new(
                        id,
                        MessageV1::Control(ControlV1::Abort {
                            lease: self.lease.clone(),
                        }),
                    ),
                    Instant::now() + REQUEST_BUDGET,
                )
            });
            if result.is_err() {
                self.owner.outbox.close();
            }
        }
    }
}
impl Drop for LoginAssociation<'_> {
    fn drop(&mut self) {
        if let Ok(mut logins) = self.owner.logins.lock() {
            logins.remove(&self.id);
        }
    }
}
struct ClientLoginAssociation<'a> {
    pending: &'a Mutex<Option<u64>>,
    id: Option<u64>,
}
impl Drop for ClientLoginAssociation<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            if let Ok(mut pending) = self.pending.lock() {
                if *pending == Some(id) {
                    *pending = None;
                }
            }
        }
    }
}
pub struct OwnerService {
    outbox: Arc<Outbox>,
}
impl Drop for OwnerService {
    fn drop(&mut self) {
        self.outbox.close();
    }
}
impl Drop for RemoteOwner {
    fn drop(&mut self) {
        self.outbox.close();
    }
}

// Android can suspend the owner while a tile session is being adopted.
// Drain only correlated background replies. Never extend the deadline for
// work, use late access, retry a refresh, or accept an unanswered request.
fn tile_reply_can_drain(request: &AuthRequestV1) -> bool {
    use crate::host::{HostRequestV1, UpdateCheckReason, UpdateRequestV2};
    matches!(
        request,
        AuthRequestV1::State
            | AuthRequestV1::AccessToken { stale: None, .. }
            | AuthRequestV1::BackgroundCredential {
                action: BackgroundAction::Status,
                ..
            }
            | AuthRequestV1::Owner {
                // Startup also replays durable push cleanup. Let the caller
                // retire its reply, never dispatch or confirm expired work.
                request: HostRequestV1::RuntimeStatus | HostRequestV1::PushCleanup
            }
            | AuthRequestV1::Owner {
                request: HostRequestV1::UpdateV2 {
                    request: UpdateRequestV2::Status {}
                        | UpdateRequestV2::Check {
                            reason: UpdateCheckReason::Startup
                                | UpdateCheckReason::Foreground
                                | UpdateCheckReason::Timer,
                        },
                },
            }
    )
}

// Shared absolute bound for draining a reply and retiring an issued provision.
// Work, ticket validity and authorization still expire at their original deadlines.
fn drain_deadline(deadline: Instant) -> Instant {
    deadline + AUTH_REPLY_MARGIN * 2
}

fn provision_request(request: &AuthRequestV1) -> bool {
    matches!(
        request,
        AuthRequestV1::BackgroundCredential {
            action: BackgroundAction::Provision | BackgroundAction::ProvisionStart { .. },
            ..
        }
    )
}

fn can_start_after_eof(request: &AuthRequestV1) -> bool {
    matches!(
        request,
        AuthRequestV1::Logout { .. }
            | AuthRequestV1::Owner {
                request: crate::host::HostRequestV1::RuntimeRestart
            }
    )
}

fn owns_completion(request: &AuthRequestV1, platform: Platform) -> bool {
    can_start_after_eof(request)
        || (matches!(platform, Platform::Windows | Platform::Linux)
            && matches!(
                request,
                AuthRequestV1::Owner {
                    request: crate::host::HostRequestV1::RuntimeSelect { .. }
                        | crate::host::HostRequestV1::RuntimeReady
                        | crate::host::HostRequestV1::RuntimeCancel
                }
            ))
}

impl RemoteOwner {
    pub fn is_connected(&self) -> bool {
        !self.outbox.is_closed()
    }
    pub(crate) fn is_android_stable(&self) -> bool {
        self.profile.platform == Platform::Android
            && self.binding.target.runtime_slot == nelomai_contracts::RuntimeSlot::Stable
    }
    pub fn new<S>(
        stream: S,
        binding: LaunchBinding,
        profile: RuntimeClientProfile,
    ) -> Result<Arc<Self>, PrivateError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new_with_background(stream, binding, profile, None)
    }
    pub fn new_with_background<S>(
        stream: S,
        binding: LaunchBinding,
        profile: RuntimeClientProfile,
        background: Option<Arc<dyn PrivateBackgroundDispatcher>>,
    ) -> Result<Arc<Self>, PrivateError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new_with_owner(stream, binding, profile, background, None)
    }
    pub fn new_with_owner<S>(
        stream: S,
        binding: LaunchBinding,
        profile: RuntimeClientProfile,
        background: Option<Arc<dyn PrivateBackgroundDispatcher>>,
        commands: Option<Arc<dyn crate::host::PrivateOwnerCommands>>,
    ) -> Result<Arc<Self>, PrivateError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        binding
            .target
            .identity(None)
            .map_err(|_| PrivateError::Protocol)?;
        if binding.incarnation.is_empty() || binding.incarnation.len() > 128 {
            return Err(PrivateError::Protocol);
        }
        let (outbox, incoming) = connect(stream);
        Ok(Arc::new(Self {
            binding,
            profile,
            outbox,
            acks: Arc::new(Pending::default()),
            incoming: Mutex::new(Some(incoming)),
            logins: Mutex::new(HashMap::new()),
            start_observation: Mutex::new(None),
            background,
            commands,
        }))
    }
    pub fn revoke_peer(&self) {
        self.outbox.close();
    }
    fn live(&self, deadline: Instant) -> Result<(), PrivateError> {
        if self.outbox.is_closed() {
            return Err(PrivateError::Closed);
        }
        if Instant::now() >= deadline {
            return Err(PrivateError::Timeout);
        }
        Ok(())
    }
    pub(super) async fn control(
        &self,
        control: ControlV1,
        deadline: Instant,
    ) -> Result<ControlAckV1, PrivateError> {
        self.live(deadline)?;
        let mut lifetime = RequestLifetime {
            outbox: self.outbox.clone(),
            complete: false,
        };
        let id = self.outbox.id()?;
        let receiver = self.acks.insert(id, deadline, None)?;
        let check_scope = self.android_auth_io_deadline(deadline).is_some()
            && matches!(control, ControlV1::CheckScope { .. });
        let ack_deadline = if check_scope {
            drain_deadline(deadline)
        } else {
            deadline
        };
        self.outbox.enqueue_until(
            FrameV1::new(id, MessageV1::Control(control)),
            deadline,
            ack_deadline,
            check_scope.then(|| self.acks.clone()),
        )?;
        let mut cancel = self.outbox.cancellation();
        let ((result, frame_deadline), delivered) = tokio::select! { biased;
            _ = closed(&mut cancel) => Err(PrivateError::Closed),
            result = timeout_at(ack_deadline, receiver) => result.map_err(|_| {
                self.outbox.close_with_reason("request_timeout");
                PrivateError::Timeout
            })?.map_err(|_| PrivateError::Closed),
        }?;
        // A ready receiver can win timeout_at after suspension. Check when
        // the reader actually delivered the correlated frame.
        if check_scope && delivered >= ack_deadline {
            self.outbox.close_with_reason("request_timeout");
            return Err(PrivateError::Timeout);
        }
        // A decoded ACK may have waited in the queue past its own
        // shorter wire budget even while the original control is live.
        if Instant::now() >= deadline.min(frame_deadline)
            && self.android_auth_io_deadline(deadline).is_some()
        {
            // A correlated but late CheckScope is a refusal, never a grant.
            // Missing ACKs and expired mutating controls still close the peer.
            lifetime.complete =
                check_scope && matches!(result, ControlAckV1::Done | ControlAckV1::Error { .. });
            return Err(PrivateError::Timeout);
        }
        if matches!(&result, ControlAckV1::Prepared { lease } if lease.request != id || lease.incarnation != self.binding.incarnation)
        {
            return Err(PrivateError::Protocol);
        }
        lifetime.complete = true;
        match result {
            ControlAckV1::Error { error } => Err(error),
            ack => Ok(ack),
        }
    }
    fn enqueue_revoke(&self) {
        // Saturation closes the peer but cannot suppress the broker's stop or
        // revocation HTTP. This synchronous callback deliberately cannot fail.
        let result = self.outbox.id().and_then(|id| {
            self.outbox.enqueue(
                FrameV1::new(id, MessageV1::Control(ControlV1::Revoke)),
                Instant::now() + REQUEST_BUDGET,
            )
        });
        if result.is_err() {
            self.outbox.close();
        }
    }
    pub fn serve(self: &Arc<Self>, broker: Arc<AuthBroker>) -> Result<OwnerService, PrivateError> {
        let mut incoming = self
            .incoming
            .lock()
            .map_err(|_| PrivateError::Closed)?
            .take()
            .ok_or(PrivateError::Protocol)?;
        let owner = self.clone();
        let mut cancel = self.outbox.cancellation();
        tokio::spawn(async move {
            // The peer can observe a reply before its owner task returns.
            // Buffer at most one replacement per active request. Never wait
            // for a slot in the reader: an ACK behind it may free that slot.
            let mut waiting = std::collections::VecDeque::new();
            let mut operations = tokio::task::JoinSet::new();
            // Accepted owner operations that can intentionally stop runtime
            // must retain bounded cleanup after the resulting peer EOF.
            let mut continuations = tokio::task::JoinSet::new();
            loop {
                let full = operations.len() + continuations.len() >= MAX_PENDING;
                let (frame, deadline) = tokio::select! { biased;
                    _ = closed(&mut cancel) => break,
                    Some(_) = operations.join_next(), if !operations.is_empty() => continue,
                    Some(_) = continuations.join_next(), if !continuations.is_empty() => continue,
                    _ = std::future::ready(()), if !full && !waiting.is_empty() => {
                        waiting.pop_front().expect("nonempty owner queue")
                    },
                    frame = incoming.recv() => match frame { Some(frame) => frame, None => break },
                };
                let latest = owner.android_auth_io_deadline(deadline).is_some();
                let can_drain = latest
                    && match &frame.message {
                        MessageV1::Request(request) => {
                            tile_reply_can_drain(request) || provision_request(request)
                        }
                        // control() checks the original deadline and rejects late ACKs.
                        MessageV1::Ack(_) => true,
                        _ => false,
                    };
                let error_deadline = if can_drain {
                    drain_deadline(deadline)
                } else {
                    deadline
                };
                if Instant::now() >= error_deadline {
                    break;
                }
                if Instant::now() >= deadline && matches!(frame.message, MessageV1::Request(_)) {
                    // Decoded before suspension, never dispatched. Retire the id
                    // with an error without executing the expired request.
                    if owner
                        .outbox
                        .enqueue(
                            FrameV1::new(
                                frame.id,
                                MessageV1::Response(AuthResponseV1::Error {
                                    error: PrivateError::Timeout,
                                }),
                            ),
                            error_deadline,
                        )
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                if full && matches!(frame.message, MessageV1::Request(_)) {
                    if waiting.len() >= MAX_PENDING {
                        break;
                    }
                    waiting.push_back((frame, deadline));
                    continue;
                }
                match frame.message {
                    MessageV1::Ack(ack) => {
                        if owner.acks.finish(frame.id, (ack, deadline)).is_err() {
                            break;
                        }
                    }
                    MessageV1::Request(request) => {
                        let drain_scope =
                            can_drain && !matches!(request, AuthRequestV1::Owner { .. });
                        let owns_completion = owns_completion(&request, owner.profile.platform);
                        let owner = owner.clone();
                        let broker = broker.clone();
                        let task = async move {
                            // Logout has durable pending proof and is safe to retry.
                            // Return its timeout while the IPC reply can still be
                            // delivered; sharing the wire deadline would close the
                            // entire auth channel before the user can retry. Keep
                            // fail-closed cancellation for dropped requests/I/O.
                            let work_deadline = if drain_scope {
                                // Let the pending scope check or ticket settle. The
                                // handler itself always receives the original bound.
                                error_deadline
                            } else if matches!(request, AuthRequestV1::Logout { .. }) {
                                deadline
                                    - Duration::from_secs(1)
                                        .min(deadline.saturating_duration_since(Instant::now()) / 4)
                            } else {
                                deadline
                            };
                            let result = timeout_at(
                                work_deadline,
                                owner.request(&broker, frame.id, request, deadline),
                            )
                            .await;
                            let result = result.unwrap_or(Err(PrivateError::Timeout));
                            if let Err(error) = result {
                                let _ = owner.outbox.enqueue(
                                    FrameV1::new(
                                        frame.id,
                                        MessageV1::Response(AuthResponseV1::Error { error }),
                                    ),
                                    error_deadline,
                                );
                            }
                        };
                        if owns_completion {
                            continuations.spawn(task);
                        } else {
                            operations.spawn(task);
                        }
                    }
                    _ => break,
                }
            }
            owner.outbox.close();
            owner.acks.clear();
            operations.abort_all();
            while operations.join_next().await.is_some() {}
            while continuations.join_next().await.is_some() {}
        });
        Ok(OwnerService {
            outbox: self.outbox.clone(),
        })
    }
    pub(super) async fn prepare(&self, deadline: Instant) -> Result<PreparedLease, PrivateError> {
        match self
            .control(
                ControlV1::Prepare {
                    incarnation: self.binding.incarnation.clone(),
                },
                deadline,
            )
            .await?
        {
            ControlAckV1::Prepared { lease } if lease.incarnation == self.binding.incarnation => {
                Ok(lease)
            }
            _ => Err(PrivateError::Protocol),
        }
    }
    async fn commit_and_grant(
        &self,
        broker: &AuthBroker,
        access: AccessSnapshot,
        lease: PreparedLease,
        reply_to: Option<u64>,
        deadline: Instant,
    ) -> Result<(), PrivateError> {
        self.check_target(&access)?;
        let scope = scope(&access);
        match self
            .control(
                ControlV1::CommitAdmission {
                    lease: lease.clone(),
                    scope: scope.clone(),
                },
                deadline,
            )
            .await?
        {
            ControlAckV1::Committed => {}
            _ => return Err(PrivateError::Protocol),
        }
        self.grant_committed(broker, access, lease, reply_to, deadline)
            .await
    }

    async fn grant_committed(
        &self,
        broker: &AuthBroker,
        access: AccessSnapshot,
        lease: PreparedLease,
        reply_to: Option<u64>,
        deadline: Instant,
    ) -> Result<(), PrivateError> {
        self.check_target(&access)?;
        let scope = scope(&access);
        broker
            .with_current_access(&access, || {
                // Only lock-free checks and bounded synchronous enqueue occur in
                // this closure. The child still holds guards and CLOSED latch.
                self.live(deadline).map_err(|_| BrokerError::Cancelled)?;
                let response = reply_to.map(|id| {
                    (
                        id,
                        AuthResponseV1::Access {
                            stamp: ScopeStamp::from_access(&access),
                            access: access.clone(),
                        },
                    )
                });
                let id = self.outbox.id().map_err(|_| BrokerError::Cancelled)?;
                self.outbox
                    .enqueue(
                        FrameV1::new(
                            id,
                            MessageV1::Control(ControlV1::Grant {
                                lease,
                                scope,
                                response: Box::new(response),
                            }),
                        ),
                        deadline,
                    )
                    .map_err(|_| BrokerError::Cancelled)
            })
            .await
            .map_err(broker_error)
    }

    pub(crate) async fn runtime_cleanup_handoff(
        &self,
        source: &crate::TransitionSourceSnapshot,
        legacy: Option<&dyn LegacyRuntimeRecords>,
    ) -> Result<crate::RuntimeCleanupHandoff, PrivateError> {
        let deadline = Instant::now() + REQUEST_BUDGET;
        let lease = self.prepare(deadline).await?;
        let held = RemoteCleanupLease {
            outbox: self.outbox.clone(),
            lease: lease.clone(),
        };
        let source_scope = source.identity().map(|identity| RuntimeAuthScope {
            auth_epoch: source.auth_epoch(),
            family: source.family().into(),
            identity: identity.clone(),
        });
        if source_scope.is_none()
            && Self::legacy_cleanup_target(self.profile.platform, &self.binding.target)
        {
            legacy
                .ok_or(PrivateError::RecoveryRequired)?
                .check_unscoped_source(None)
                .map_err(broker_error)?;
        }
        let snapshot = if let Some(scope) = source_scope.as_ref().filter(|scope| {
            Self::legacy_cleanup_target(self.profile.platform, &self.binding.target)
                && (scope.identity.slot != self.binding.target.runtime_slot
                    || scope.identity.runtime_version != self.binding.target.runtime_version)
        }) {
            // The selected legacy child holds writer quiescence but cannot
            // decode the retained latest record. Common only reads it here.
            self.live(deadline)?;
            legacy
                .ok_or(PrivateError::RecoveryRequired)?
                .snapshot(scope)
                .map_err(broker_error)?
        } else {
            match self
                .control(
                    ControlV1::CleanupSourceSnapshot {
                        lease,
                        scope: source_scope,
                    },
                    deadline,
                )
                .await?
            {
                ControlAckV1::CleanupSnapshot { snapshot } => snapshot,
                _ => return Err(PrivateError::Protocol),
            }
        };
        if !source.matches_runtime_scope(snapshot.auth_scope.as_ref())
            || source.identity().is_some_and(|identity| {
                identity.slot != snapshot.slot
                    || identity.runtime_version != snapshot.runtime_version
            })
        {
            return Err(PrivateError::RecoveryRequired);
        }
        Ok(crate::RuntimeCleanupHandoff::remote(snapshot, held))
    }

    pub(crate) fn legacy_cleanup_target(platform: Platform, target: &RuntimeTarget) -> bool {
        platform != Platform::Android
            && target.runtime_slot == nelomai_contracts::RuntimeSlot::Stable
            && target.runtime_version == "0.3.11"
    }

    pub(crate) async fn complete_runtime_cleanup(
        &self,
        broker: &AuthBroker,
        snapshot: &nelomai_client_storage::RuntimeCleanupSnapshotV1,
        access: &AccessSnapshot,
        legacy: Option<&dyn LegacyRuntimeRecords>,
    ) -> Result<(), PrivateError> {
        self.check_target(access)?;
        let deadline = Instant::now() + REQUEST_BUDGET;
        let lease = self.prepare(deadline).await?;
        let mut held = AdmissionLease {
            owner: self,
            lease: lease.clone(),
            granted: false,
        };
        let scope = scope(access);
        let legacy_target =
            Self::legacy_cleanup_target(self.profile.platform, &self.binding.target);
        let retained = legacy_target
            && (snapshot.slot != self.binding.target.runtime_slot
                || snapshot.runtime_version != self.binding.target.runtime_version);
        if legacy_target && snapshot.auth_scope.is_none() {
            legacy
                .ok_or(PrivateError::RecoveryRequired)?
                .check_unscoped_source(retained.then_some(snapshot))
                .map_err(broker_error)?;
        }
        let legacy = if retained {
            Some(legacy.ok_or(PrivateError::RecoveryRequired)?)
        } else {
            None
        };
        let wire_snapshot = if let Some(legacy) = legacy {
            // Stable only knows its own namespace. Bind its exact empty
            // record under the child lease before Common completes the
            // previously stopped retained source. No admission is granted yet.
            legacy
                .prepare_retained_cleanup(snapshot, &scope)
                .map_err(broker_error)?
        } else {
            snapshot.clone()
        };
        match self
            .control(
                ControlV1::CompleteCleanup {
                    lease: lease.clone(),
                    snapshot: wire_snapshot,
                    scope,
                },
                deadline,
            )
            .await?
        {
            ControlAckV1::Committed => {}
            _ => return Err(PrivateError::Protocol),
        }
        if let Some(legacy) = legacy {
            broker
                .with_current_access(access, || {
                    self.live(deadline).map_err(|_| BrokerError::Cancelled)?;
                    legacy.complete_cleanup(snapshot)
                })
                .await
                .map_err(broker_error)?;
        }
        self.grant_committed(broker, access.clone(), lease, None, deadline)
            .await?;
        held.granted = true;
        Ok(())
    }
    /// Explicit startup/control admission. Read-only state/access never binds a
    /// missing runtime scope. The actual child record is the only full writer.
    pub async fn admit_empty_current(&self, broker: &AuthBroker) -> Result<(), PrivateError> {
        self.admit_current_after(broker, Instant::now() + REQUEST_BUDGET, || Ok(()))
            .await
    }
    pub(crate) async fn admit_current_after(
        &self,
        broker: &AuthBroker,
        deadline: Instant,
        finish: impl FnOnce() -> Result<(), PrivateError> + Send,
    ) -> Result<(), PrivateError> {
        timeout_at(deadline, async {
            // RuntimeReady is also used by UI retries. Keep an already admitted
            // exact scope live while schedulers have access requests in flight.
            let observed = broker.observe().await.map_err(broker_error)?;
            let current = observed.access.ok_or(PrivateError::RecoveryRequired)?;
            self.check_target(&current)?;
            match self
                .control(
                    ControlV1::CheckScope {
                        scope: scope(&current),
                    },
                    deadline,
                )
                .await
            {
                Ok(ControlAckV1::Done) => {
                    return broker
                        .with_current_access_scope(&current, || {
                            self.live(deadline).map_err(|_| BrokerError::Cancelled)?;
                            finish().map_err(|_| BrokerError::RecoveryRequired)
                        })
                        .await
                        .map_err(broker_error);
                }
                Err(PrivateError::RecoveryRequired) => {}
                Err(error) => return Err(error),
                Ok(_) => return Err(PrivateError::Protocol),
            }
            let lease = self.prepare(deadline).await?;
            let mut held = AdmissionLease {
                owner: self,
                lease: lease.clone(),
                granted: false,
            };
            let observation = broker.observe().await.map_err(broker_error)?;
            let access = observation.access.ok_or(PrivateError::RecoveryRequired)?;
            broker
                .with_current_access(&access, || {
                    finish().map_err(|_| BrokerError::RecoveryRequired)
                })
                .await
                .map_err(broker_error)?;
            self.commit_and_grant(broker, access, lease, None, deadline)
                .await?;
            held.granted = true;
            Ok(())
        })
        .await
        .map_err(|_| PrivateError::Timeout)?
    }
    fn check_target(&self, access: &AccessSnapshot) -> Result<(), PrivateError> {
        if RuntimeTarget::from_identity(access.identity()) == self.binding.target {
            Ok(())
        } else {
            Err(PrivateError::Cancelled)
        }
    }
    pub(crate) async fn recover_logout(
        &self,
        broker: &AuthBroker,
        coordinator: &crate::SwitchCoordinator,
        legacy: Option<&dyn LegacyRuntimeRecords>,
        deadline: Instant,
    ) -> Result<(), PrivateError> {
        let io_deadline = self.android_auth_io_deadline(deadline);
        let control_deadline = io_deadline.unwrap_or(deadline);
        // Only observation/lock acquisition is cancellable here. Once native
        // cleanup is dispatched, retain the original deadline for its proof.
        let recovery_deadline = deadline - AUTH_REPLY_MARGIN;
        let _execution = timeout_at(recovery_deadline, coordinator.lock_logout_cleanup())
            .await
            .map_err(|_| PrivateError::RecoveryRequired)?;
        let Some(receipt) = timeout_at(recovery_deadline, broker.completed_runtime_logout())
            .await
            .map_err(|_| PrivateError::RecoveryRequired)?
            .map_err(broker_error)?
        else {
            return Ok(());
        };
        let hold = |lease| AdmissionLease {
            owner: self,
            lease,
            granted: false,
        };
        let mut held = hold(self.prepare(control_deadline).await?);
        broker
            .stop_runtime_logout_cleanup(&receipt, io_deadline)
            .await
            .map_err(broker_error)?;
        let interrupted = timeout_at(
            recovery_deadline,
            coordinator.check_logout_covers_pending_switch(&receipt),
        )
        .await
        .map_err(|_| PrivateError::RecoveryRequired)?
        .map_err(|_| PrivateError::RecoveryRequired)?;
        // Resume can bind the target before the source clear reaches disk.
        // The covered switch has two records, but Logout V1 names only the target.
        if let Some((snapshot, identity)) = interrupted
            .as_ref()
            .zip(receipt.source.identity.as_ref())
            .filter(|(snapshot, identity)| {
                matches!(
                    (
                        snapshot.slot,
                        snapshot.runtime_version.as_str(),
                        identity.slot,
                        identity.runtime_version.as_str(),
                    ),
                    (RuntimeSlot::Latest, "0.5.3", RuntimeSlot::Stable, "0.5.2")
                        | (RuntimeSlot::Stable, "0.5.2", RuntimeSlot::Latest, "0.5.3")
                )
            })
        {
            if RuntimeTarget::from_identity(identity) != self.binding.target
                || !snapshot.auth_scope.as_ref().is_some_and(|source| {
                    source.family == receipt.source.family
                        && source.auth_epoch == receipt.source.auth_epoch
                })
            {
                return Err(PrivateError::RecoveryRequired);
            }
            let cleanup = ControlV1::CompleteCleanup {
                lease: held.lease.clone(),
                snapshot: snapshot.clone(),
                scope: RuntimeAuthScope {
                    identity: identity.clone(),
                    family: receipt.source.family.clone(),
                    auth_epoch: receipt.source.auth_epoch,
                },
            };
            if !matches!(
                self.control(cleanup, control_deadline).await?,
                ControlAckV1::Committed
            ) {
                return Err(PrivateError::RecoveryRequired);
            }
            // A committed lease cannot accept Logout. Abort without granting
            // access, then reacquire under the original lock and deadline.
            drop(held);
            held = hold(self.prepare(control_deadline).await?);
        }
        self.complete_logout_under_lease(
            broker,
            held.lease.clone(),
            &receipt,
            interrupted.as_ref(),
            legacy,
            control_deadline,
        )
        .await?;
        coordinator
            .retire_logout_journal(&receipt)
            .await
            .map_err(|_| PrivateError::RecoveryRequired)?;
        broker
            .finish_runtime_logout_cleanup(&receipt)
            .await
            .map_err(broker_error)
    }
    fn android_auth_io_deadline(&self, deadline: Instant) -> Option<Instant> {
        (self.profile.platform == Platform::Android
            && self.binding.target.runtime_slot == nelomai_contracts::RuntimeSlot::Latest)
            .then(|| deadline - AUTH_REPLY_MARGIN)
    }

    pub(super) async fn complete_logout_under_lease(
        &self,
        broker: &AuthBroker,
        lease: PreparedLease,
        receipt: &nelomai_client_storage::CompletedRuntimeLogoutV1,
        interrupted: Option<&nelomai_client_storage::RuntimeCleanupSnapshotV1>,
        legacy: Option<&dyn LegacyRuntimeRecords>,
        deadline: Instant,
    ) -> Result<(), PrivateError> {
        let legacy = if Self::legacy_cleanup_target(self.profile.platform, &self.binding.target) {
            Some(legacy.ok_or(PrivateError::RecoveryRequired)?)
        } else {
            None
        };
        let (child, retained) = if let Some(legacy) = legacy {
            let plan = broker
                .with_completed_runtime_logout(receipt, || {
                    self.live(deadline - AUTH_REPLY_MARGIN)
                        .map_err(|_| BrokerError::Cancelled)?;
                    legacy.prepare_logout(receipt, interrupted)
                })
                .await
                .map_err(broker_error)?;
            (plan.child, plan.retained)
        } else {
            (LegacyLogoutChild::Complete(receipt.clone()), Vec::new())
        };
        match child {
            LegacyLogoutChild::Complete(receipt) => {
                if !matches!(
                    self.control(ControlV1::CompleteLogout { lease, receipt }, deadline)
                        .await?,
                    ControlAckV1::Done
                ) {
                    return Err(PrivateError::RecoveryRequired);
                }
            }
            LegacyLogoutChild::Verify(expected) => {
                if !matches!(
                    self.control(
                        ControlV1::CleanupSourceSnapshot {
                            lease,
                            scope: expected.auth_scope.clone(),
                        },
                        deadline,
                    )
                    .await?,
                    ControlAckV1::CleanupSnapshot { snapshot } if snapshot == expected
                ) {
                    return Err(PrivateError::RecoveryRequired);
                }
            }
        }
        if let Some(legacy) = legacy {
            broker
                .with_completed_runtime_logout(receipt, || {
                    self.live(deadline - AUTH_REPLY_MARGIN)
                        .map_err(|_| BrokerError::Cancelled)?;
                    for snapshot in &retained {
                        legacy.complete_cleanup(snapshot)?;
                    }
                    Ok(())
                })
                .await
                .map_err(broker_error)?;
        }
        Ok(())
    }

    async fn enqueue_current_state(
        &self,
        broker: &AuthBroker,
        access: &AccessSnapshot,
        frame: FrameV1,
        deadline: Instant,
        reply_deadline: Instant,
    ) -> Result<(), PrivateError> {
        broker
            .with_current_access_scope(access, || {
                self.live(deadline).map_err(|_| BrokerError::Cancelled)?;
                self.outbox
                    .enqueue_until(frame, deadline, reply_deadline, None)
                    .map_err(|_| BrokerError::Cancelled)
            })
            .await
            .map_err(broker_error)
    }

    pub(super) async fn request(
        &self,
        broker: &AuthBroker,
        id: u64,
        request: AuthRequestV1,
        deadline: Instant,
    ) -> Result<(), PrivateError> {
        // A switch may keep running after it closes its own peer, but must
        // enter the owner while that peer is still live.
        if !can_start_after_eof(&request) {
            self.live(deadline)?;
        }
        // The writer may retire a queued read with a refusal. Dispatch and
        // acceptance still use the original deadline.
        let reply_deadline = if self.android_auth_io_deadline(deadline).is_some()
            && tile_reply_can_drain(&request)
        {
            drain_deadline(deadline)
        } else {
            deadline
        };
        let response = match request {
            AuthRequestV1::Owner { request } => {
                let commands = self
                    .commands
                    .as_ref()
                    .ok_or(PrivateError::RecoveryRequired)?;
                let response = commands
                    .dispatch(&self.binding.target, request, deadline)
                    .await?;
                self.live(deadline)?;
                AuthResponseV1::Owner { response }
            }
            AuthRequestV1::State => {
                let (stamp, observation) = broker.observe_stamped().await.map_err(broker_error)?;
                let state = match observation.state {
                    BrokerAuthState::Active => {
                        let access = observation
                            .access
                            .as_ref()
                            .ok_or(PrivateError::RecoveryRequired)?;
                        self.check_target(access)?;
                        if matches!(
                            self.control(
                                ControlV1::CheckScope {
                                    scope: scope(access)
                                },
                                deadline
                            )
                            .await,
                            Ok(ControlAckV1::Done)
                        ) {
                            return self
                                .enqueue_current_state(
                                    broker,
                                    access,
                                    FrameV1::new(
                                        id,
                                        MessageV1::Response(AuthResponseV1::State {
                                            stamp,
                                            state: RuntimeAuthState::Active,
                                        }),
                                    ),
                                    deadline,
                                    reply_deadline,
                                )
                                .await;
                        } else {
                            RuntimeAuthState::RecoveryRequired
                        }
                    }
                    BrokerAuthState::LoggedOut => RuntimeAuthState::LoggedOut,
                    BrokerAuthState::LogoutPending => RuntimeAuthState::LogoutPending,
                    BrokerAuthState::RecoveryRequired => RuntimeAuthState::RecoveryRequired,
                    BrokerAuthState::AuthenticationOutcomeUnknown => {
                        RuntimeAuthState::AuthenticationOutcomeUnknown
                    }
                };
                AuthResponseV1::State { stamp, state }
            }
            AuthRequestV1::Login {
                stamp,
                request,
                supports_login_rejection,
            } => {
                let stamp = stamp.ok_or(PrivateError::Cancelled)?;
                let fence = broker
                    .capture_stamped_login_fence(Some(&stamp))
                    .await
                    .map_err(broker_error)?;
                if let Some(commands) = &self.commands {
                    if timeout_at(
                        deadline - AUTH_REPLY_MARGIN,
                        broker.recover_desktop_logout(),
                    )
                    .await
                    .map_err(|_| PrivateError::Timeout)?
                    .map_err(broker_error)?
                    {
                        commands
                            .dispatch(
                                &self.binding.target,
                                crate::host::HostRequestV1::RuntimeReady,
                                deadline,
                            )
                            .await?;
                    }
                }
                {
                    let mut logins = self.logins.lock().map_err(|_| PrivateError::Closed)?;
                    if logins.len() >= MAX_PENDING || logins.contains_key(&id) {
                        return Err(PrivateError::Cancelled);
                    }
                    logins.insert(id, (stamp, None));
                }
                let _association = LoginAssociation { owner: self, id };
                let lease = self.prepare(deadline).await?;
                let mut held = AdmissionLease {
                    owner: self,
                    lease: lease.clone(),
                    granted: false,
                };
                self.live(deadline)?;
                if let Some(commands) = &self.commands {
                    commands.check_fenced_login()?;
                }
                let request = LoginRequest {
                    login: request.login,
                    password: request.password,
                    device_name: request.device_name,
                    install_secret: broker.owned_install_secret().map_err(broker_error)?,
                    platform: self.profile.platform,
                    platform_version: self.profile.platform_version.clone(),
                    architecture: self.profile.architecture.clone(),
                    app_version: self.binding.target.container_version.clone(),
                };
                // Return a slow Login before the channel's own deadline. A
                // cancelled password request retains its durable unknown-outcome
                // ticket; it must not also retire the usable owner channel.
                let access = timeout_at(
                    deadline - AUTH_REPLY_MARGIN,
                    broker.login_fenced_with_ticket(
                        &request,
                        &self.binding.target,
                        &fence,
                        self.commands.is_some(),
                        || self.live(deadline).map_err(|_| BrokerError::Cancelled),
                        |ticket| {
                            // Lock order is broker state -> peer map. Logout clones
                            // from the map and drops it BEFORE acquiring broker state.
                            if let Ok(mut logins) = self.logins.lock() {
                                if let Some((_, pending)) = logins.get_mut(&id) {
                                    *pending = Some(ticket.clone());
                                }
                            }
                        },
                    ),
                )
                .await
                .unwrap_or(Err(BrokerError::Timeout));
                let access = match access {
                    Ok(access) => access,
                    Err(error) => {
                        if supports_login_rejection {
                            if let BrokerError::Api(api) = &error {
                                if let Some(reason) =
                                    nelomai_client_api::LoginRejection::from_error(api)
                                {
                                    self.outbox.enqueue(
                                        FrameV1::new(
                                            id,
                                            MessageV1::Response(AuthResponseV1::LoginRejected {
                                                reason,
                                            }),
                                        ),
                                        deadline,
                                    )?;
                                    return Ok(());
                                }
                            }
                        }
                        return Err(broker_error(error));
                    }
                };
                self.commit_and_grant(broker, access, lease, Some(id), deadline)
                    .await?;
                held.granted = true;
                return Ok(());
            }
            AuthRequestV1::AccessToken { stamp, stale } => {
                let stamp = stamp.ok_or(PrivateError::Cancelled)?;
                let auth_deadline = deadline - AUTH_REPLY_MARGIN;
                let (observed_stamp, observation) =
                    timeout_at(auth_deadline, broker.observe_access_stamped())
                        .await
                        .map_err(|_| PrivateError::RefreshPending)?
                        .map_err(broker_error)?;
                if observation.state == BrokerAuthState::LoggedOut {
                    self.live(deadline)?;
                    // A completed logout has no token by design, not because
                    // protected storage needs recovery. Preserve that state so
                    // bootstrap can show sign-in without granting any access.
                    return self.outbox.enqueue_until(
                        FrameV1::new(
                            id,
                            MessageV1::Response(AuthResponseV1::State {
                                stamp: observed_stamp,
                                state: RuntimeAuthState::LoggedOut,
                            }),
                        ),
                        deadline,
                        reply_deadline,
                        None,
                    );
                }
                let current = match observation.access {
                    Some(access) => access,
                    None => timeout_at(auth_deadline, broker.pending_refresh_access())
                        .await
                        .map_err(|_| PrivateError::RefreshPending)?
                        .map_err(broker_error)?,
                };
                self.check_target(&current)?;
                if stamp != ScopeStamp::from_access(&current) {
                    return Err(PrivateError::Cancelled);
                }
                if !matches!(
                    self.control(
                        ControlV1::CheckScope {
                            scope: scope(&current)
                        },
                        deadline
                    )
                    .await?,
                    ControlAckV1::Done
                ) {
                    return Err(PrivateError::Protocol);
                }
                self.live(deadline)?;
                // This bounds issuance waits and BOTH possible recoverable
                // refresh HTTP calls together. A dropped HTTP outcome retains
                // its durable pending ticket; it never retries an ordinary old
                // refresh proof or grants access after the request's deadline.
                let mut legacy_started = false;
                let access = timeout_at(
                    auth_deadline,
                    broker.access_token_fenced_checked(
                        &stamp,
                        stale.as_ref(),
                        &mut legacy_started,
                        || self.live(auth_deadline).map_err(|_| BrokerError::Cancelled),
                    ),
                )
                .await
                .map_err(|_| {
                    // A timed-out ordinary refresh requires native recovery.
                    // Queue waits and replayable desktop tickets stay pending.
                    if legacy_started {
                        PrivateError::RecoveryRequired
                    } else {
                        PrivateError::RefreshPending
                    }
                })?
                .map_err(|error| match error {
                    BrokerError::Timeout
                    | BrokerError::Api(
                        nelomai_client_api::ClientApiError::Transport(_)
                        | nelomai_client_api::ClientApiError::ControlTransportUnavailable,
                    ) if legacy_started => PrivateError::RecoveryRequired,
                    // A proxy can lose the response after rotation. Respect
                    // explicit backoff and never reinterpret a client rejection.
                    BrokerError::Api(
                        nelomai_client_api::ClientApiError::Api {
                            status,
                            retry_after_seconds: None,
                            ..
                        }
                        | nelomai_client_api::ClientApiError::InvalidErrorResponse {
                            status,
                            retry_after_seconds: None,
                        },
                    ) if legacy_started && status.is_server_error() => {
                        PrivateError::RecoveryRequired
                    }
                    other => broker_error(other),
                })?;
                self.check_target(&access)?;
                if !matches!(
                    self.control(
                        ControlV1::CheckScope {
                            scope: scope(&access)
                        },
                        deadline
                    )
                    .await?,
                    ControlAckV1::Done
                ) {
                    return Err(PrivateError::Protocol);
                }
                return broker
                    .with_current_access(&access, || {
                        self.live(deadline).map_err(|_| BrokerError::Cancelled)?;
                        self.outbox
                            .enqueue_until(
                                FrameV1::new(
                                    id,
                                    MessageV1::Response(AuthResponseV1::Access {
                                        stamp: ScopeStamp::from_access(&access),
                                        access: access.clone(),
                                    }),
                                ),
                                deadline,
                                reply_deadline,
                                None,
                            )
                            .map_err(|_| BrokerError::Cancelled)
                    })
                    .await
                    .map_err(broker_error);
            }
            AuthRequestV1::Logout {
                stamp,
                cancel_login_request,
            } => {
                let stamp = stamp.ok_or(PrivateError::Cancelled)?;
                let pending = {
                    let logins = self.logins.lock().map_err(|_| PrivateError::Closed)?;
                    cancel_login_request
                        .and_then(|id| logins.get(&id))
                        .filter(|(original, _)| original == &stamp)
                        .and_then(|(_, ticket)| ticket.clone())
                };
                let io_deadline = self.android_auth_io_deadline(deadline);
                let logout =
                    broker.logout_pending_login_fenced(&stamp, pending.as_ref(), io_deadline);
                let result = if io_deadline.is_some() {
                    // Let the broker persist any HTTP confirmation after its
                    // parallel I/O deadlines, then reserve time for the reply.
                    timeout_at(deadline - AUTH_REPLY_MARGIN / 2, logout)
                        .await
                        .map_err(|_| PrivateError::Timeout)?
                } else {
                    logout.await
                };
                result.map_err(broker_error)?;
                if !broker.completes_logout_locally() {
                    if let Some(commands) = &self.commands {
                        commands
                            .dispatch(
                                &self.binding.target,
                                crate::host::HostRequestV1::RuntimeReady,
                                deadline,
                            )
                            .await?;
                    }
                }
                AuthResponseV1::Done
            }
            AuthRequestV1::BackgroundCredential { stamp, action } => {
                let stamp = stamp.ok_or(PrivateError::Cancelled)?;
                // The queue and broker snapshot share the same deadline as
                // native work. Don't spend the reply margin waiting for them.
                let provision_until = matches!(
                    action,
                    BackgroundAction::Provision | BackgroundAction::ProvisionStart { .. }
                )
                .then(|| self.android_auth_io_deadline(deadline))
                .flatten();
                // Recover may rotate credentials. Keep the durable ticket on timeout,
                // but leave time to abort admission and reply before the IPC peer expires.
                let recovery_deadline = if matches!(action, BackgroundAction::Recover) {
                    self.android_auth_io_deadline(deadline)
                } else {
                    None
                };
                // A background Provision can start after AccessToken but before
                // ReadStartBootstrap. Its pending ticket temporarily hides the
                // snapshot. Wait within this request's budget, then validate the
                // original stamp and child scope against the settled owner.
                let (current, observation) = if matches!(
                    action,
                    BackgroundAction::Status | BackgroundAction::ReadStartBootstrap
                ) {
                    timeout_at(
                        deadline - AUTH_REPLY_MARGIN,
                        broker.observe_access_stamped(),
                    )
                    .await
                    .map_err(|_| PrivateError::RefreshPending)?
                } else if let Some(limit) = recovery_deadline.or(provision_until) {
                    timeout_at(limit, broker.observe_stamped())
                        .await
                        .map_err(|_| PrivateError::Timeout)?
                } else {
                    broker.observe_stamped().await
                }
                .map_err(broker_error)?;
                if current != stamp {
                    return Err(PrivateError::Cancelled);
                }
                let expected_scope = stamp.runtime_scope().map_err(broker_error)?;
                if RuntimeTarget::from_identity(&expected_scope.identity) != self.binding.target {
                    return Err(PrivateError::Cancelled);
                }
                let mut recovery_lease = if matches!(action, BackgroundAction::Recover) {
                    Some(AdmissionLease {
                        owner: self,
                        lease: self.prepare(deadline).await?,
                        granted: false,
                    })
                } else {
                    None
                };
                let validation = match &recovery_lease {
                    Some(held) => ControlV1::ValidateScope {
                        lease: held.lease.clone(),
                        scope: expected_scope,
                    },
                    None => ControlV1::CheckScope {
                        scope: expected_scope,
                    },
                };
                if !matches!(
                    self.control(validation, deadline).await?,
                    ControlAckV1::Done
                ) {
                    return Err(PrivateError::Protocol);
                }
                if matches!(action, BackgroundAction::Status) {
                    let frame = FrameV1::new(
                        id,
                        MessageV1::Response(AuthResponseV1::State {
                            stamp,
                            state: match observation.state {
                                BrokerAuthState::Active => RuntimeAuthState::Active,
                                BrokerAuthState::LoggedOut => RuntimeAuthState::LoggedOut,
                                BrokerAuthState::LogoutPending => RuntimeAuthState::LogoutPending,
                                BrokerAuthState::AuthenticationOutcomeUnknown => {
                                    RuntimeAuthState::AuthenticationOutcomeUnknown
                                }
                                BrokerAuthState::RecoveryRequired => {
                                    RuntimeAuthState::RecoveryRequired
                                }
                            },
                        }),
                    );
                    if let Some(access) = observation.access.as_ref() {
                        return self
                            .enqueue_current_state(broker, access, frame, deadline, reply_deadline)
                            .await;
                    }
                    self.live(deadline)?;
                    return self
                        .outbox
                        .enqueue_until(frame, deadline, reply_deadline, None);
                }
                let native = self
                    .background
                    .as_ref()
                    .ok_or(PrivateError::RecoveryRequired)?;
                let previous = self
                    .start_observation
                    .lock()
                    .map_err(|_| PrivateError::Closed)?
                    .take();
                if matches!(action, BackgroundAction::ReadStartBootstrap) {
                    let access = observation.access.as_ref().ok_or(PrivateError::Cancelled)?;
                    let until = (Instant::now() + Duration::from_millis(1500))
                        .min(deadline - AUTH_REPLY_MARGIN);
                    let read = timeout_at(until, async {
                        let route = native.start_route().await?;
                        let response = native.read_start_bootstrap(access, until).await?;
                        (native.start_route().await == Some(route)
                            && !response.request_id.is_empty())
                        .then_some((route, response))
                    })
                    .await
                    .ok()
                    .flatten();
                    let empty = || {
                        FrameV1::new(
                            id,
                            MessageV1::Response(AuthResponseV1::StartBootstrap { bootstrap: None }),
                        )
                    };
                    let (frame, receipt) = if let Some((route, value)) = read {
                        let receipt = StartObservation {
                            stamp,
                            token: Sha256::digest(access.access_token()).into(),
                            route,
                            request: Sha256::digest(&value.request_id).into(),
                            device: value.device.id.clone(),
                            capability: value.capabilities.clone(),
                            expires: Instant::now() + Duration::from_secs(2),
                        };
                        let frame = FrameV1::new(
                            id,
                            MessageV1::Response(AuthResponseV1::StartBootstrap {
                                bootstrap: Some(Box::new(value)),
                            }),
                        );
                        if validate_frame_size(&frame).is_ok() {
                            (frame, Some(receipt))
                        } else {
                            (empty(), None)
                        }
                    } else {
                        (empty(), None)
                    };
                    let sent = broker
                        .with_current_access(access, || {
                            self.live(deadline).map_err(|_| BrokerError::Cancelled)?;
                            *self
                                .start_observation
                                .lock()
                                .map_err(|_| BrokerError::RecoveryRequired)? = receipt;
                            Ok(self.outbox.enqueue(frame, deadline))
                        })
                        .await;
                    return match sent {
                        Ok(result) => result,
                        // The optional read lost a race with token refresh. Only
                        // the empty reply may cross that change, and only while
                        // the same owner scope and IPC channel are still live.
                        Err(BrokerError::Cancelled) => broker
                            .with_current_access_scope(access, || {
                                self.live(deadline).map_err(|_| BrokerError::Cancelled)?;
                                Ok(self.outbox.enqueue(empty(), deadline))
                            })
                            .await
                            .map_err(broker_error)?,
                        Err(error) => Err(broker_error(error)),
                    };
                }
                let settle_until = if provision_until.is_some() {
                    drain_deadline(deadline)
                } else {
                    recovery_deadline.unwrap_or(deadline)
                };
                let recovered = broker
                    .native_auth_until(
                        |access| {
                            if ScopeStamp::from_access(access) != stamp {
                                return Err(BrokerError::Cancelled);
                            }
                            self.live(deadline).map_err(|_| BrokerError::Cancelled)
                        },
                        |mut request| async move {
                            if matches!(
                                action,
                                BackgroundAction::Provision
                                    | BackgroundAction::ProvisionStart { .. }
                            ) {
                                // Provision cannot rotate owner auth. Bound its network/native
                                // work BEFORE the IPC deadline so the broker can clear this
                                // ticket and return an error without killing the runtime channel.
                                // Pass the earlier expiry to native too: late callbacks must
                                // not persist credentials after this attempt has expired.
                                let dispatch_deadline = provision_until
                                    .unwrap_or_else(|| deadline - Duration::from_secs(1));
                                let margin = settle_until - dispatch_deadline;
                                if Instant::now() >= dispatch_deadline {
                                    return Err(crate::NativeAuthFailure::NotIssued);
                                }
                                request.expires_at_unix_ms = request
                                    .expires_at_unix_ms
                                    .saturating_sub(margin.as_millis() as u64);
                                timeout_at(dispatch_deadline, async {
                                    if let (
                                        BackgroundAction::ProvisionStart { request: id },
                                        Some(old),
                                    ) = (action, previous)
                                    {
                                        let route = tokio::time::timeout(
                                            Duration::from_millis(50),
                                            native.start_route(),
                                        )
                                        .await
                                        .ok()
                                        .flatten();
                                        if old.request == id
                                            && Some(old.route) == route
                                            && old.stamp == ScopeStamp::from_access(&request.access)
                                            && old.token
                                                == <[u8; 32]>::from(Sha256::digest(
                                                    request.access.access_token(),
                                                ))
                                            && request.ticket.device_id.as_deref()
                                                == Some(old.device.as_str())
                                            && Instant::now() < old.expires
                                        {
                                            return native
                                                .dispatch_observed_provision(
                                                    request,
                                                    old.capability,
                                                )
                                                .await;
                                        }
                                    }
                                    native.dispatch(request, BackgroundAction::Provision).await
                                })
                                .await
                                .unwrap_or(Err(crate::NativeAuthFailure::OutcomeUnknown))
                            } else {
                                // A recovery may rotate refresh credentials; its unknown
                                // outcome must retain the original durable recovery fence.
                                native.dispatch(request, action).await
                            }
                        },
                        matches!(action, BackgroundAction::Recover),
                        provision_until,
                        settle_until,
                    )
                    .await;
                // The original wire deadline still governs successful replies.
                if provision_until.is_some() && Instant::now() >= deadline {
                    return Err(PrivateError::Timeout);
                }
                let access = match recovered {
                    Ok(access) => access,
                    Err(error) => {
                        // A known-not-issued native refusal clears its ticket,
                        // but Prepare also closed the child latch. Restore only
                        // this unchanged, active scope before the caller tries
                        // ordinary refresh. Unknown outcomes remain fenced.
                        if matches!(error, BrokerError::RecoveryRequired) {
                            if let Some(held) = recovery_lease.as_mut() {
                                let current = broker.observe().await.map_err(broker_error)?;
                                if let Some(access) = current
                                    .access
                                    .filter(|access| ScopeStamp::from_access(access) == stamp)
                                {
                                    self.commit_and_grant(
                                        broker,
                                        access,
                                        held.lease.clone(),
                                        None,
                                        deadline,
                                    )
                                    .await?;
                                    held.granted = true;
                                }
                            }
                        }
                        return Err(broker_error(error));
                    }
                };
                if let Some(held) = recovery_lease.as_mut() {
                    self.commit_and_grant(broker, access, held.lease.clone(), Some(id), deadline)
                        .await?;
                    held.granted = true;
                    return Ok(());
                }
                return broker
                    .with_current_access(&access, || {
                        self.live(deadline).map_err(|_| BrokerError::Cancelled)?;
                        self.outbox
                            .enqueue(
                                FrameV1::new(
                                    id,
                                    MessageV1::Response(AuthResponseV1::Access {
                                        stamp: ScopeStamp::from_access(&access),
                                        access: access.clone(),
                                    }),
                                ),
                                deadline,
                            )
                            .map_err(|_| BrokerError::Cancelled)
                    })
                    .await
                    .map_err(broker_error);
            }
        };
        self.live(deadline)?;
        self.outbox.enqueue_until(
            FrameV1::new(id, MessageV1::Response(response)),
            deadline,
            reply_deadline,
            None,
        )
    }
}
#[async_trait]
impl LocalAuthStop for RemoteOwner {
    async fn prepare_revocation(&self, cancel_epoch: u64) -> Result<(), BrokerError> {
        match &self.background {
            Some(native) => native.prepare_revocation(cancel_epoch).await,
            None => Ok(()),
        }
    }
    fn revoke_runtime(&self) {
        self.enqueue_revoke();
    }
    async fn stop_local(&self) -> Result<(), BrokerError> {
        match self
            .control(ControlV1::Stop, Instant::now() + REQUEST_BUDGET)
            .await
        {
            Ok(ControlAckV1::Done) => Ok(()),
            _ => Err(BrokerError::RecoveryRequired),
        }
    }
    async fn stop_local_until(&self, deadline: Instant) -> Result<(), BrokerError> {
        match self.control(ControlV1::Stop, deadline).await {
            Ok(ControlAckV1::Done) => Ok(()),
            Err(PrivateError::Timeout) => Err(BrokerError::Timeout),
            _ => Err(BrokerError::RecoveryRequired),
        }
    }
}

impl RemoteOwner {
    pub(crate) async fn stop_local_for_transition(&self) -> Result<(), BrokerError> {
        match self
            .control(
                ControlV1::StopForTransition,
                Instant::now() + REQUEST_BUDGET,
            )
            .await
        {
            Ok(ControlAckV1::Done) => Ok(()),
            _ => Err(BrokerError::RecoveryRequired),
        }
    }
}

#[derive(Default)]
struct CachedScopeStamp {
    value: Option<ScopeStamp>,
    invalidation_generation: u64,
}

/// Local diagnostic stages, never added to the private wire protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateLoginStage {
    State,
    Request,
    Admission,
    Response,
}
type LoginFailureObserver = Box<dyn Fn(PrivateLoginStage, PrivateError) + Send + Sync>;

pub struct PrivateRuntimeAuthClient {
    outbox: Arc<Outbox>,
    pending: Arc<Pending<AuthResponseV1>>,
    request_slots: Semaphore,
    stamp: Mutex<CachedScopeStamp>,
    send_gate: tokio::sync::Mutex<()>,
    pub(super) pending_login: Mutex<Option<u64>>,
    child: Arc<ChildAdmission>,
    login_failure_observer: Option<LoginFailureObserver>,
    #[cfg(any(target_os = "android", test))]
    pub(super) android_logout: Option<android_logout::AndroidLogout>,
}
impl Drop for PrivateRuntimeAuthClient {
    fn drop(&mut self) {
        self.child.close();
        self.outbox.close();
    }
}
impl PrivateRuntimeAuthClient {
    #[cfg(test)]
    pub(super) fn response_delivered(&self, id: u64) -> bool {
        !self.pending.contains(id)
    }

    /// Local fixed diagnostic code only; never exposes private frame contents.
    pub async fn wait_for_channel_close(&self) -> &'static str {
        let mut receiver = self.outbox.cancellation();
        closed(&mut receiver).await;
        let reason = (*receiver.borrow()).unwrap_or("local_close");
        reason
    }
    /// Receives only closed enums, not requests, credentials, or server prose.
    pub fn with_login_failure_observer(
        mut self,
        observer: impl Fn(PrivateLoginStage, PrivateError) + Send + Sync + 'static,
    ) -> Self {
        self.login_failure_observer = Some(Box::new(observer));
        self
    }
    fn login_error(&self, stage: PrivateLoginStage, error: PrivateError) -> CoreError {
        if let Some(observer) = &self.login_failure_observer {
            observer(stage, error);
        }
        core_error(error)
    }
    pub async fn owner_request(
        &self,
        request: crate::host::HostRequestV1,
    ) -> Result<crate::host::HostResponseV1, PrivateError> {
        self.owner_request_until(request, Instant::now() + REQUEST_BUDGET)
            .await
    }
    pub(super) async fn owner_request_until(
        &self,
        request: crate::host::HostRequestV1,
        deadline: Instant,
    ) -> Result<crate::host::HostResponseV1, PrivateError> {
        match self
            .request(AuthRequestV1::Owner { request }, deadline)
            .await?
        {
            AuthResponseV1::Owner { response } => Ok(response),
            _ => Err(PrivateError::Protocol),
        }
    }
    pub async fn background(
        &self,
        action: BackgroundAction,
    ) -> Result<AuthResponseV1, PrivateError> {
        let deadline = Instant::now() + REQUEST_BUDGET;
        let stamp = self.stamp(deadline).await?;
        self.request(
            AuthRequestV1::BackgroundCredential { stamp, action },
            deadline,
        )
        .await
    }
    pub fn new<S>(stream: S, child: Arc<ChildAdmission>, stop: Arc<dyn LocalAuthStop>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (outbox, mut incoming) = connect(stream);
        let pending = Arc::new(Pending::default());
        let client_box = outbox.clone();
        let client_pending = pending.clone();
        let client_child = child.clone();
        let mut cancel = outbox.cancellation();
        tokio::spawn(async move {
            let mut controls = tokio::task::JoinSet::new();
            let mut confirmed_logout = false;
            let mut observed_logout = false;
            let mut transition_stop = false;
            let mut peer_eof = false;
            // Causal history, not the current admission latch: an attempted
            // Prepare retires State evidence even before Access/Grant, and
            // expiry cannot make a delayed State authoritative again.
            let mut admission_seen = false;
            let mut expiry = tokio::time::interval(Duration::from_millis(10));
            loop {
                let (frame, deadline) = tokio::select! { biased;
                    _ = closed(&mut cancel) => {
                        peer_eof = matches!(*cancel.borrow(), Some("peer_eof" | "peer_write_closed"));
                        break;
                    },
                    _ = expiry.tick() => { client_child.expire(); continue; },
                    Some(_) = controls.join_next(), if !controls.is_empty() => continue,
                    frame = incoming.recv() => match frame {
                        Some(frame) => frame,
                        None => {
                            peer_eof = matches!(*cancel.borrow(), Some("peer_eof" | "peer_write_closed"));
                            break;
                        }
                    },
                };
                // A decoded frame can expire behind a synchronous CheckScope.
                // A second scope check can only be refused, never performed.
                let expired = Instant::now() >= deadline;
                let scope_check = cfg!(any(target_os = "android", test))
                    && matches!(
                        &frame.message,
                        MessageV1::Control(ControlV1::CheckScope { .. })
                    );
                if expired
                    && !scope_check
                    && !(matches!(&frame.message, MessageV1::Response(_))
                        && client_pending.can_drain_reply(frame.id))
                {
                    break;
                }
                match frame.message {
                    MessageV1::Response(response) => {
                        // Retire late replies before they can influence admission
                        // or establish logout evidence for a subsequent EOF.
                        if expired
                            || (!matches!(response, AuthResponseV1::Error { .. })
                                && !client_pending.live(frame.id))
                        {
                            if client_pending
                                .finish(
                                    frame.id,
                                    AuthResponseV1::Error {
                                        error: PrivateError::Timeout,
                                    },
                                )
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                        if let AuthResponseV1::Access { stamp, access } = &response {
                            if *stamp != ScopeStamp::from_access(access) {
                                break;
                            }
                            if let Err(error) = client_child.check(&scope(access)) {
                                if error != PrivateError::RecoveryRequired {
                                    break;
                                }
                                // Prepare/Revoke can overtake the owner's checked
                                // reply. Never deliver access without admission,
                                // but let recovery finish on this same channel.
                                // Unknown/duplicate replies still close the peer.
                                if client_pending
                                    .finish(frame.id, AuthResponseV1::Error { error })
                                    .is_err()
                                {
                                    break;
                                }
                                continue;
                            }
                            confirmed_logout = false;
                            observed_logout = false;
                            admission_seen = true;
                        } else if !admission_seen
                            && matches!(
                                &response,
                                AuthResponseV1::State {
                                    state: RuntimeAuthState::LoggedOut,
                                    ..
                                }
                            )
                        {
                            observed_logout = true;
                        }
                        // After admission begins, ordered Revoke/Stop controls,
                        // not delayed State, establish logout.
                        if client_pending.finish(frame.id, response).is_err() {
                            break;
                        }
                    }
                    MessageV1::Control(control) => {
                        // The latest Android child returns a bounded error
                        // before the owner's control deadline. A missing ACK
                        // still closes the transport through RequestLifetime.
                        let reply_deadline = if cfg!(any(target_os = "android", test)) {
                            deadline - AUTH_REPLY_MARGIN / 2
                        } else {
                            deadline
                        };
                        let ack_deadline = if scope_check {
                            drain_deadline(deadline)
                        } else {
                            deadline
                        };
                        let ack = match control {
                            ControlV1::Prepare { incarnation } => {
                                if controls.len() >= MAX_PENDING {
                                    break;
                                }
                                // Cleanup Prepare must retain explicit logout;
                                // a new admission must retire mere observation.
                                observed_logout = false;
                                admission_seen = true;
                                let child = client_child.clone();
                                let outbox = client_box.clone();
                                controls.spawn(async move {
                                    let ack = match timeout_at(
                                        reply_deadline,
                                        child.prepare(frame.id, &incarnation, deadline),
                                    )
                                    .await
                                    .unwrap_or(Err(PrivateError::Timeout))
                                    {
                                        Ok(lease) => ControlAckV1::Prepared { lease },
                                        Err(error) => ControlAckV1::Error { error },
                                    };
                                    let _ = outbox.enqueue(
                                        FrameV1::new(frame.id, MessageV1::Ack(ack)),
                                        deadline,
                                    );
                                });
                                continue;
                            }
                            ControlV1::CommitAdmission { lease, scope } => client_child
                                .commit(&lease, &scope)
                                .map(|()| ControlAckV1::Committed),
                            ControlV1::ValidateScope { lease, scope } => client_child
                                .validate_held_scope(&lease, &scope)
                                .map(|()| ControlAckV1::Done),
                            ControlV1::Grant {
                                lease,
                                scope: granted,
                                response,
                            } => {
                                if let Some((_, AuthResponseV1::Access { stamp, access })) =
                                    &*response
                                {
                                    if *stamp != ScopeStamp::from_access(access)
                                        || scope(access) != granted
                                    {
                                        break;
                                    }
                                } else if response.is_some() {
                                    break;
                                }
                                if client_child.grant(&lease, &granted).is_err() {
                                    break;
                                }
                                confirmed_logout = false;
                                observed_logout = false;
                                transition_stop = false;
                                admission_seen = true;
                                if let Some((reply_to, response)) = *response {
                                    if client_pending.finish(reply_to, response).is_err() {
                                        break;
                                    }
                                }
                                continue;
                            }
                            ControlV1::Abort { lease } => {
                                client_child.abort(&lease);
                                continue;
                            }
                            ControlV1::Revoke => {
                                confirmed_logout = true;
                                client_child.revoke();
                                continue;
                            }
                            ControlV1::CheckScope { scope } => {
                                let checked = if expired {
                                    Err(PrivateError::Timeout)
                                } else {
                                    client_child.check(&scope)
                                };
                                if scope_check && Instant::now() >= deadline {
                                    // The synchronous record read can outlive its budget
                                    // in Binder. Only a refusal may use the owner's
                                    // existing CheckScope reply window.
                                    Err(PrivateError::Timeout)
                                } else {
                                    checked.map(|()| ControlAckV1::Done)
                                }
                            }
                            ControlV1::CleanupSourceSnapshot { lease, scope } => client_child
                                .cleanup_snapshot_for(&lease, scope.as_ref())
                                .map(|snapshot| ControlAckV1::CleanupSnapshot { snapshot }),
                            ControlV1::CompleteCleanup {
                                lease,
                                snapshot,
                                scope,
                            } => client_child
                                .complete_cleanup(&lease, &snapshot, &scope)
                                .map(|()| ControlAckV1::Committed),
                            ControlV1::CompleteLogout { lease, receipt } => client_child
                                .complete_logout(&lease, &receipt)
                                .map(|()| ControlAckV1::Done),
                            ControlV1::Stop => {
                                confirmed_logout = true;
                                if controls.len() >= MAX_PENDING {
                                    break;
                                }
                                let stop = stop.clone();
                                let outbox = client_box.clone();
                                controls.spawn(async move {
                                    let ack =
                                        match timeout_at(reply_deadline, stop.stop_local()).await {
                                            Ok(Ok(())) => ControlAckV1::Done,
                                            Ok(Err(_)) => ControlAckV1::Error {
                                                error: PrivateError::RecoveryRequired,
                                            },
                                            Err(_) => ControlAckV1::Error {
                                                error: PrivateError::Timeout,
                                            },
                                        };
                                    let _ = outbox.enqueue(
                                        FrameV1::new(frame.id, MessageV1::Ack(ack)),
                                        deadline,
                                    );
                                });
                                continue;
                            }
                            ControlV1::StopForTransition => {
                                transition_stop = true;
                                #[cfg(not(target_os = "android"))]
                                client_child.mark_transition_stop();
                                if controls.len() >= MAX_PENDING {
                                    break;
                                }
                                let stop = stop.clone();
                                let outbox = client_box.clone();
                                controls.spawn(async move {
                                    let ack = match timeout_at(
                                        reply_deadline,
                                        stop.stop_local_for_transition(),
                                    )
                                    .await
                                    {
                                        Ok(Ok(())) => ControlAckV1::Done,
                                        _ => ControlAckV1::Error {
                                            error: PrivateError::RecoveryRequired,
                                        },
                                    };
                                    let _ = outbox.enqueue(
                                        FrameV1::new(frame.id, MessageV1::Ack(ack)),
                                        deadline,
                                    );
                                });
                                continue;
                            }
                        }
                        .unwrap_or_else(|error| ControlAckV1::Error { error });
                        if client_box
                            .enqueue_until(
                                FrameV1::new(frame.id, MessageV1::Ack(ack)),
                                deadline,
                                ack_deadline,
                                None,
                            )
                            .is_err()
                        {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            client_child.close();
            if peer_eof {
                // Keep stop evidence already decoded by the reader. Ordinary
                // replies cannot grant admission after the transport closes.
                incoming.close();
                while let Some((frame, deadline)) = incoming.recv().await {
                    match frame.message {
                        MessageV1::Control(ControlV1::Revoke | ControlV1::Stop) => {
                            confirmed_logout = true;
                        }
                        MessageV1::Control(ControlV1::StopForTransition) => {
                            transition_stop = true;
                        }
                        MessageV1::Control(ControlV1::Prepare { .. }) => {
                            observed_logout = false;
                            admission_seen = true;
                        }
                        MessageV1::Response(AuthResponseV1::State {
                            state: RuntimeAuthState::LoggedOut,
                            ..
                        }) if !admission_seen
                            && Instant::now() < deadline
                            && client_pending.live(frame.id) =>
                        {
                            observed_logout = true
                        }
                        MessageV1::Response(_) | MessageV1::Control(_) => {}
                        _ => peer_eof = false,
                    }
                }
            }
            client_box.close_with_reason("response_or_control_rejected");
            client_pending.clear();
            controls.abort_all();
            // Revoke UI admission for every channel loss. Only a clean EOF
            // can use the platform's separately supervised VPN policy.
            let _ = timeout_at(Instant::now() + REQUEST_BUDGET, async {
                if confirmed_logout || observed_logout {
                    stop.stop_local().await
                } else if peer_eof && !transition_stop {
                    stop.stop_local_on_peer_eof().await
                } else {
                    stop.stop_local_on_disconnect().await
                }
            })
            .await;
            while controls.join_next().await.is_some() {}
        });
        Self {
            outbox,
            pending,
            request_slots: Semaphore::new(MAX_PENDING),
            stamp: Mutex::new(CachedScopeStamp::default()),
            send_gate: tokio::sync::Mutex::new(()),
            pending_login: Mutex::new(None),
            child,
            login_failure_observer: None,
            #[cfg(any(target_os = "android", test))]
            android_logout: None,
        }
    }
    pub(super) async fn request(
        &self,
        mut request: AuthRequestV1,
        deadline: Instant,
    ) -> Result<AuthResponseV1, PrivateError> {
        let logout_stamp = match &request {
            AuthRequestV1::Logout { stamp, .. } => Some(stamp.clone()),
            _ => None,
        };
        let mutation_stamp = match &request {
            AuthRequestV1::Login { stamp, .. } | AuthRequestV1::Logout { stamp, .. } => {
                Some(stamp.clone())
            }
            _ => None,
        };
        let drain_read = cfg!(any(target_os = "android", test)) && tile_reply_can_drain(&request);
        let reply_deadline = if provision_request(&request) || drain_read {
            drain_deadline(deadline)
        } else {
            deadline
        };
        let scoped_status = matches!(
            &request,
            AuthRequestV1::BackgroundCredential {
                action: BackgroundAction::Status,
                ..
            }
        );
        let cache_generation = self
            .stamp
            .lock()
            .map_err(|_| PrivateError::Closed)?
            .invalidation_generation;
        // Bound local concurrency before allocating an id or arming cancellation.
        // A waiter owns no wire operation. Dropping it must not revoke unrelated
        // grants. Spend at most a quarter of the remaining budget in the queue.
        let mut cancel = self.outbox.cancellation();
        let now = Instant::now();
        let queue_deadline = now + deadline.saturating_duration_since(now) / 4;
        // Preserve dispatch order even when multiple slots become free at once.
        // Release the send gate before waiting for a response.
        let ready = async {
            let send = self.send_gate.lock().await;
            self.request_slots.acquire().await.map(|slot| (send, slot))
        };
        let (send, _slot) = tokio::select! { biased;
            _ = closed(&mut cancel) => return Err(PrivateError::Closed),
            result = timeout_at(queue_deadline, ready) =>
                result.map_err(|_| PrivateError::Timeout)?.map_err(|_| PrivateError::Closed)?,
        };
        // A late poll can see a ready permit before Tokio checks its timer.
        if Instant::now() >= queue_deadline {
            return Err(PrivateError::Timeout);
        }
        let mut lifetime = RequestLifetime {
            outbox: self.outbox.clone(),
            complete: false,
        };
        let (receiver, login_id) = {
            // An earlier Login may have acquired its wire id while Logout
            // was queued. Only that preceding request may be cancelled.
            if let AuthRequestV1::Logout {
                cancel_login_request,
                ..
            } = &mut request
            {
                if cancel_login_request.is_none() {
                    *cancel_login_request = *self
                        .pending_login
                        .lock()
                        .map_err(|_| PrivateError::Closed)?;
                }
            }
            let id = self.outbox.id()?;
            let drain_until = (cfg!(any(target_os = "android", test)) && reply_deadline > deadline)
                .then_some(reply_deadline);
            let receiver = self
                .pending
                .insert(id, deadline, drain_until)
                .inspect_err(|_| {
                    self.outbox.close_with_reason("pending_invariant_failed");
                })?;
            let login_id = if matches!(request, AuthRequestV1::Login { .. }) {
                let mut pending = self
                    .pending_login
                    .lock()
                    .map_err(|_| PrivateError::Closed)?;
                if pending.is_some() {
                    return Err(PrivateError::Cancelled);
                }
                *pending = Some(id);
                Some(id)
            } else {
                None
            };
            let frame = FrameV1::new(id, MessageV1::Request(request));
            #[cfg(any(target_os = "android", test))]
            let frame = if reply_deadline > deadline {
                FrameV1 {
                    deadline_ns: Some(wire_deadline(deadline)?),
                    ..frame
                }
            } else {
                frame
            };
            self.outbox.enqueue(frame, deadline)?;
            (receiver, login_id)
        };
        drop(send);
        let _association = ClientLoginAssociation {
            pending: &self.pending_login,
            id: login_id,
        };
        let (response, delivered) = tokio::select! { biased;
            _ = closed(&mut cancel) => Err(PrivateError::Closed),
            result = timeout_at(reply_deadline, receiver) => result.map_err(|_| {
                self.outbox.close_with_reason("request_timeout");
                PrivateError::Timeout
            })?.map_err(|_| PrivateError::Closed),
        }?;
        // A ready receiver can win timeout_at after suspension. Check when
        // the reader actually delivered the correlated frame.
        if reply_deadline > deadline && delivered >= reply_deadline {
            self.outbox.close_with_reason("request_timeout");
            return Err(PrivateError::Timeout);
        }
        lifetime.complete = true;
        if reply_deadline > deadline
            && Instant::now() >= deadline
            && !matches!(response, AuthResponseV1::Error { .. })
        {
            return Err(PrivateError::Timeout);
        }
        // Login/logout may advance the broker epoch even when they fail.
        // Re-observe before retry, and fence delayed pre-mutation State replies.
        // Discarding cache authority never grants a new scope.
        if let Some(mutation_stamp) = mutation_stamp.filter(|_| {
            matches!(
                &response,
                AuthResponseV1::Error { .. } | AuthResponseV1::LoginRejected { .. }
            )
        }) {
            let mut cache = self.stamp.lock().map_err(|_| PrivateError::Closed)?;
            cache.invalidation_generation = cache
                .invalidation_generation
                .checked_add(1)
                .ok_or(PrivateError::Protocol)?;
            // A late failure may belong to an older request than an already
            // observed/granted login. Invalidate only that failure's source.
            if cache.value == mutation_stamp {
                cache.value = None;
            }
        }
        match response {
            AuthResponseV1::Error { error } => Err(error),
            response => {
                if let AuthResponseV1::State { stamp, .. } | AuthResponseV1::Access { stamp, .. } =
                    &response
                {
                    let mut cache = self.stamp.lock().map_err(|_| PrivateError::Closed)?;
                    // A newly admitted login may complete after an older
                    // logout's Done. Its live writer grant is authoritative;
                    // a delayed State alone must never reopen the old scope.
                    let live_access = match &response {
                        AuthResponseV1::Access { access, .. } => {
                            self.child.check(&scope(access)).is_ok()
                        }
                        AuthResponseV1::State {
                            state: RuntimeAuthState::Active,
                            ..
                        } => {
                            self.child
                                .check(&stamp.runtime_scope().map_err(broker_error)?)?;
                            false
                        }
                        _ => false,
                    };
                    // This status check borrows the caller's existing scope.
                    // Its delayed response must not replace the cached stamp.
                    if !scoped_status
                        && (cache.invalidation_generation == cache_generation || live_access)
                    {
                        cache.value = Some(stamp.clone());
                    }
                }
                if matches!(response, AuthResponseV1::Done) {
                    if let Some(logout_stamp) = logout_stamp {
                        let mut cache = self.stamp.lock().map_err(|_| PrivateError::Closed)?;
                        // Fence replies already in flight, but preserve a newer
                        // login which completed before this logout response.
                        cache.invalidation_generation = cache
                            .invalidation_generation
                            .checked_add(1)
                            .ok_or(PrivateError::Protocol)?;
                        if cache.value == logout_stamp {
                            cache.value = None;
                        }
                    }
                }
                Ok(response)
            }
        }
    }
    pub(super) async fn stamp(
        &self,
        deadline: Instant,
    ) -> Result<Option<ScopeStamp>, PrivateError> {
        let current = self
            .stamp
            .lock()
            .map_err(|_| PrivateError::Closed)?
            .value
            .clone();
        if current.is_some() {
            return Ok(current);
        }
        self.request(AuthRequestV1::State, deadline).await?;
        Ok(self
            .stamp
            .lock()
            .map_err(|_| PrivateError::Closed)?
            .value
            .clone())
    }

    fn check_auth_state_response(
        &self,
        response: AuthResponseV1,
    ) -> Result<RuntimeAuthState, CoreError> {
        let AuthResponseV1::State { state, .. } = response else {
            return Err(core_error(PrivateError::Protocol));
        };
        Ok(state)
    }
}
#[async_trait]
impl nelomai_client_core::RuntimeStartPreflight for PrivateRuntimeAuthClient {
    async fn before_tunnel_start(&self) -> Result<(), CoreError> {
        match self
            .owner_request(crate::host::HostRequestV1::BeforeTunnelStart)
            .await
            .map_err(core_error)?
        {
            crate::host::HostResponseV1::Done => Ok(()),
            _ => Err(core_error(PrivateError::Protocol)),
        }
    }
    fn check_start_barrier(&self) -> Result<(), CoreError> {
        // Called under the core writer gate: no IPC or recovery is permitted.
        let stamp = self
            .stamp
            .lock()
            .map_err(|_| CoreError::AuthRecoveryRequired)?;
        let scope = stamp
            .value
            .as_ref()
            .ok_or(CoreError::AuthRecoveryRequired)?
            .runtime_scope()
            .map_err(|_| CoreError::AuthRecoveryRequired)?;
        self.child.check(&scope).map_err(core_error)
    }
}

#[async_trait]
impl RuntimeAuthProvider for PrivateRuntimeAuthClient {
    async fn start_bootstrap(
        &self,
        access: &AccessSnapshot,
    ) -> Result<Option<Bootstrap>, CoreError> {
        self.child.check(&scope(access)).map_err(core_error)?;
        let reply = self
            .request(
                AuthRequestV1::BackgroundCredential {
                    stamp: Some(ScopeStamp::from_access(access)),
                    action: BackgroundAction::ReadStartBootstrap,
                },
                Instant::now() + REQUEST_BUDGET,
            )
            .await
            .map_err(core_error)?;
        self.child.check(&scope(access)).map_err(core_error)?;
        match reply {
            AuthResponseV1::StartBootstrap { bootstrap } => Ok(bootstrap.map(|v| *v)),
            _ => Err(core_error(PrivateError::Protocol)),
        }
    }
    #[cfg(any(target_os = "android", test))]
    fn logout_recovery_pending(&self) -> bool {
        self.android_logout
            .as_ref()
            .is_some_and(|logout| logout.pending())
    }

    fn is_channel_closed(&self) -> bool {
        self.outbox.is_closed()
    }

    async fn state(&self) -> Result<RuntimeAuthState, CoreError> {
        let response = self
            .request(AuthRequestV1::State, Instant::now() + REQUEST_BUDGET)
            .await
            .map_err(core_error)?;
        self.check_auth_state_response(response)
    }
    async fn state_after_issuance(&self) -> Result<RuntimeAuthState, CoreError> {
        let response = self
            .background(BackgroundAction::Status)
            .await
            .map_err(core_error)?;
        self.check_auth_state_response(response)
    }
    async fn login(&self, request: RuntimeLogin) -> Result<AccessSnapshot, CoreError> {
        #[cfg(any(target_os = "android", test))]
        let unknown_logout = if let Some(recovery) = &self.android_logout {
            self.prepare_android_login(recovery)
                .await
                .map_err(|error| self.login_error(PrivateLoginStage::State, error))?
        } else {
            None
        };
        let deadline = Instant::now() + REQUEST_BUDGET;
        let stamp = self
            .stamp(deadline)
            .await
            .map_err(|error| self.login_error(PrivateLoginStage::State, error))?;
        #[cfg(any(target_os = "android", test))]
        if unknown_logout.is_none() {
            if let Some(recovery) = &self.android_logout {
                recovery
                    .check_login()
                    .map_err(|error| self.login_error(PrivateLoginStage::State, error))?;
            }
        }
        match self
            .request(
                AuthRequestV1::Login {
                    stamp,
                    request,
                    supports_login_rejection: true,
                },
                deadline,
            )
            .await
            .map_err(|error| self.login_error(PrivateLoginStage::Request, error))?
        {
            AuthResponseV1::Access { access, .. } => {
                self.child
                    .check(&scope(&access))
                    .map_err(|error| self.login_error(PrivateLoginStage::Admission, error))?;
                Ok(access)
            }
            AuthResponseV1::LoginRejected { reason } => Err(CoreError::Api(
                nelomai_client_core::CoreApiError::Rejected {
                    code: reason.code().into(),
                    message: "Панель отклонила вход".into(),
                    retry_after_seconds: None,
                },
            )),
            _ => Err(self.login_error(PrivateLoginStage::Response, PrivateError::Protocol)),
        }
    }
    async fn access(&self, stale: Option<&AccessSnapshot>) -> Result<AccessSnapshot, CoreError> {
        let deadline = Instant::now() + REQUEST_BUDGET;
        let stamp = self.stamp(deadline).await.map_err(core_error)?;
        match self
            .request(
                AuthRequestV1::AccessToken {
                    stamp,
                    stale: stale.cloned(),
                },
                deadline,
            )
            .await
            .map_err(|error| match error {
                #[cfg(not(target_os = "android"))]
                PrivateError::RefreshPending => CoreError::AuthRefreshPending,
                _ => core_error(error),
            })? {
            AuthResponseV1::State {
                state: RuntimeAuthState::LoggedOut,
                ..
            } => Err(CoreError::SignedOut),
            AuthResponseV1::Access { access, .. } => {
                self.child.check(&scope(&access)).map_err(core_error)?;
                Ok(access)
            }
            _ => Err(core_error(PrivateError::Protocol)),
        }
    }
    async fn logout(&self) -> Result<(), CoreError> {
        #[cfg(any(target_os = "android", test))]
        if let Some(recovery) = &self.android_logout {
            return self.logout_android(recovery).await.map_err(core_error);
        }

        let deadline = Instant::now() + REQUEST_BUDGET;
        let stamp = self.stamp(deadline).await.map_err(core_error)?;
        self.send_logout(stamp, deadline).await.map_err(core_error)
    }
}

impl PrivateRuntimeAuthClient {
    pub(super) async fn send_logout(
        &self,
        stamp: Option<ScopeStamp>,
        deadline: Instant,
    ) -> Result<(), PrivateError> {
        match self
            .request(
                AuthRequestV1::Logout {
                    stamp,
                    cancel_login_request: None,
                },
                deadline,
            )
            .await?
        {
            AuthResponseV1::Done => Ok(()),
            _ => Err(PrivateError::Protocol),
        }
    }
}
