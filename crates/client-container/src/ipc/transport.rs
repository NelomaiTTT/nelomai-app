use super::*;
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use tokio::sync::{mpsc, oneshot, watch};

// Instant has no portable epoch. Android's CLOCK_MONOTONIC is shared
// by the runtime and broker, including time spent frozen by the OS.
#[cfg(target_os = "android")]
fn monotonic_ns() -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a writable timespec for the duration of this call.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return None;
    }
    u64::try_from(ts.tv_sec)
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(u64::try_from(ts.tv_nsec).ok()?)
}

#[cfg(all(test, not(target_os = "android")))]
fn monotonic_ns() -> Option<u64> {
    static ORIGIN: std::sync::LazyLock<Instant> =
        std::sync::LazyLock::new(|| std::time::Instant::now().into());
    Instant::now()
        .saturating_duration_since(*ORIGIN)
        .as_nanos()
        .try_into()
        .ok()
}

#[cfg(any(target_os = "android", test))]
pub(super) fn wire_deadline(deadline: Instant) -> Result<u64, PrivateError> {
    // Sample the shared clock first so preemption can only shorten the budget.
    let now = monotonic_ns().ok_or(PrivateError::Service)?;
    let left = deadline
        .saturating_duration_since(Instant::now())
        .min(REQUEST_BUDGET);
    now.checked_add(left.as_nanos() as u64)
        .ok_or(PrivateError::Timeout)
}

#[cfg(any(target_os = "android", test))]
fn local_deadline(end: u64) -> Option<Instant> {
    let local = Instant::now();
    let now = monotonic_ns()?;
    if end >= now {
        local.checked_add(Duration::from_nanos(end - now))
    } else {
        local.checked_sub(Duration::from_nanos(now - end))
    }
}

struct Queued {
    frame: FrameV1,
    deadline: Instant,
    drain_until: Instant,
    pending_check: Option<Arc<Pending<(ControlAckV1, Instant)>>>,
}
pub(super) struct Outbox {
    sender: mpsc::Sender<Queued>,
    closed: watch::Sender<Option<&'static str>>,
    next_id: AtomicU64,
}
impl Outbox {
    pub fn close(&self) {
        self.close_with_reason("local_close");
    }
    pub fn close_with_reason(&self, reason: &'static str) {
        // Keep the first cause: both pumps and request guards subsequently close.
        self.closed.send_if_modified(|value| {
            if value.is_some() {
                return false;
            }
            *value = Some(reason);
            true
        });
    }
    pub fn is_closed(&self) -> bool {
        self.closed.borrow().is_some()
    }
    pub fn cancellation(&self) -> watch::Receiver<Option<&'static str>> {
        self.closed.subscribe()
    }
    pub fn id(&self) -> Result<u64, PrivateError> {
        self.next_id
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |old| old.checked_add(1))
            .map_err(|_| {
                self.close_with_reason("request_id_exhausted");
                PrivateError::Closed
            })
    }
    pub fn enqueue(&self, frame: FrameV1, deadline: Instant) -> Result<(), PrivateError> {
        self.enqueue_until(frame, deadline, deadline, None)
    }
    pub fn enqueue_until(
        &self,
        frame: FrameV1,
        deadline: Instant,
        drain_until: Instant,
        pending_check: Option<Arc<Pending<(ControlAckV1, Instant)>>>,
    ) -> Result<(), PrivateError> {
        validate_frame_size(&frame)
            .inspect_err(|_| self.close_with_reason("outgoing_frame_invalid"))?;
        if self.is_closed() {
            return Err(PrivateError::Closed);
        }
        if Instant::now() >= drain_until {
            self.close_with_reason("enqueue_timeout");
            return Err(PrivateError::Timeout);
        }
        self.sender
            .try_send(Queued {
                frame,
                deadline,
                drain_until,
                pending_check,
            })
            .map_err(|_| {
                self.close_with_reason("outbox_full_or_closed");
                PrivateError::Closed
            })
    }
}
pub(super) async fn closed(receiver: &mut watch::Receiver<Option<&'static str>>) {
    loop {
        if receiver.borrow_and_update().is_some() {
            return;
        }
        if receiver.changed().await.is_err() {
            return;
        }
    }
}
/// Drop cancellation closes the channel. This drops partial async socket I/O
/// through the pumps and cannot leave a request eligible for a later grant.
pub(super) struct RequestLifetime {
    pub outbox: Arc<Outbox>,
    pub complete: bool,
}
impl Drop for RequestLifetime {
    fn drop(&mut self) {
        if !self.complete {
            self.outbox.close_with_reason("request_cancelled");
        }
    }
}

pub(super) fn connect<S>(stream: S) -> (Arc<Outbox>, mpsc::Receiver<(FrameV1, Instant)>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, mut receiver) = mpsc::channel::<Queued>(OUTBOX_CAPACITY);
    let (incoming, frames) = mpsc::channel(OUTBOX_CAPACITY);
    let (cancel, _) = watch::channel(None);
    let outbox = Arc::new(Outbox {
        sender,
        closed: cancel,
        next_id: AtomicU64::new(1),
    });
    let (mut read, mut write) = tokio::io::split(stream);
    let reader_box = outbox.clone();
    let mut reader_cancel = outbox.cancellation();
    tokio::spawn(async move {
        loop {
            // Idle channels stay alive. A partial frame gets one 10s budget
            // starting at its first byte, including the rest of its header.
            let first = tokio::select! { biased;
                _ = closed(&mut reader_cancel) => break,
                value = read.read_u8() => match value {
                    Ok(value) => value,
                    Err(error) => {
                        reader_box.close_with_reason(if super::frame_io_error(error) == PrivateError::Closed {
                            "peer_eof"
                        } else { "read_failed" });
                        break;
                    }
                },
            };
            let started = Instant::now();
            let prefix = [first];
            let mut prefixed = prefix.as_slice().chain(&mut read);
            let frame = tokio::select! { biased;
                _ = closed(&mut reader_cancel) => break,
                result = read_frame(&mut prefixed, started + REQUEST_BUDGET) => match result {
                    Ok(frame) => frame,
                    Err(error) => {
                        reader_box.close_with_reason(match error {
                            PrivateError::Closed => "peer_eof",
                            PrivateError::Timeout => "read_frame_timeout",
                            _ => "read_frame_failed",
                        });
                        break;
                    }
                },
            };
            let deadline = started + Duration::from_millis(frame.remaining_ms);
            // On Android the dispatcher already checks the original deadline
            // and the correlated reply window. Let it refuse a complete frame
            // decoded after a pause. A partial read still times out above.
            #[cfg(not(any(target_os = "android", test)))]
            if Instant::now() >= deadline {
                reader_box.close_with_reason("incoming_expired_or_full");
                break;
            }
            // A frame buffered before the first read must not restart work.
            // The owner can still retire its ID within the bounded reply margin.
            #[cfg(any(target_os = "android", test))]
            let deadline = match frame.deadline_ns {
                Some(end) if matches!(frame.message, MessageV1::Request(_)) => {
                    let Some(limit) = local_deadline(end) else {
                        break;
                    };
                    deadline.min(limit)
                }
                Some(_) => break,
                None => deadline,
            };
            if incoming.try_send((frame, deadline)).is_err() {
                reader_box.close_with_reason("incoming_expired_or_full");
                break;
            }
        }
        reader_box.close();
    });
    let writer_box = outbox.clone();
    let mut writer_cancel = outbox.cancellation();
    tokio::spawn(async move {
        loop {
            let item = tokio::select! { biased;
                _ = closed(&mut writer_cancel) => break,
                item = receiver.recv() => match item { Some(item) => item, None => break },
            };
            let Queued {
                mut frame,
                deadline,
                drain_until,
                pending_check,
            } = item;
            let mut started = false;
            let mut result = tokio::select! { biased;
                _ = closed(&mut writer_cancel) => break,
                result = write_frame_inner(&mut write, &mut frame, deadline, &mut started) => result,
            };
            // Only an untouched frame may be replaced by a refusal.
            if result == Err(PrivateError::Timeout)
                && !started
                && deadline < drain_until
                && Instant::now() < drain_until
            {
                frame.message = match frame.message {
                    MessageV1::Response(_) => MessageV1::Response(AuthResponseV1::Error {
                        error: PrivateError::Timeout,
                    }),
                    MessageV1::Ack(_) => MessageV1::Ack(ControlAckV1::Error {
                        error: PrivateError::Timeout,
                    }),
                    MessageV1::Control(ControlV1::CheckScope { .. }) => {
                        // No byte was sent. Refuse this check locally, without
                        // treating a missing peer ACK as a successful reply.
                        let Some(checks) = pending_check else { break };
                        let refusal = ControlAckV1::Error {
                            error: PrivateError::Timeout,
                        };
                        if checks.finish(frame.id, (refusal, deadline)).is_err() {
                            break;
                        }
                        continue;
                    }
                    _ => break,
                };
                result = tokio::select! { biased;
                    _ = closed(&mut writer_cancel) => break,
                    result = write_frame(&mut write, frame, drain_until) => result,
                };
            }
            if let Err(error) = result {
                writer_box.close_with_reason(if error == PrivateError::Closed {
                    "peer_write_closed"
                } else {
                    "write_frame_failed"
                });
                break;
            }
        }
        writer_box.close();
    });
    (outbox, frames)
}

struct PendingReply<T> {
    deadline: Instant,
    drain_until: Option<Instant>,
    sender: oneshot::Sender<(T, Instant)>,
}
pub(super) struct Pending<T> {
    entries: Mutex<HashMap<u64, PendingReply<T>>>,
}
impl<T> Default for Pending<T> {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }
}
impl<T> Pending<T> {
    pub fn insert(
        &self,
        id: u64,
        deadline: Instant,
        drain_until: Option<Instant>,
    ) -> Result<oneshot::Receiver<(T, Instant)>, PrivateError> {
        let mut entries = self.entries.lock().map_err(|_| PrivateError::Closed)?;
        if entries.len() >= MAX_PENDING || entries.contains_key(&id) {
            return Err(PrivateError::Closed);
        }
        let (sender, receiver) = oneshot::channel();
        entries.insert(
            id,
            PendingReply {
                deadline,
                drain_until,
                sender,
            },
        );
        Ok(receiver)
    }
    #[cfg(test)]
    pub fn contains(&self, id: u64) -> bool {
        self.entries.lock().unwrap().contains_key(&id)
    }
    pub fn live(&self, id: u64) -> bool {
        self.entries.lock().is_ok_and(|entries| {
            entries
                .get(&id)
                .is_some_and(|entry| Instant::now() < entry.deadline)
        })
    }
    pub fn can_drain_reply(&self, id: u64) -> bool {
        self.entries.lock().is_ok_and(|entries| {
            entries
                .get(&id)
                .and_then(|entry| entry.drain_until)
                .is_some_and(|until| Instant::now() < until)
        })
    }
    pub fn finish(&self, id: u64, value: T) -> Result<(), PrivateError> {
        self.entries
            .lock()
            .map_err(|_| PrivateError::Closed)?
            .remove(&id)
            .ok_or(PrivateError::Protocol)?
            .sender
            .send((value, Instant::now()))
            .map_err(|_| PrivateError::Cancelled)
    }
    pub fn clear(&self) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.clear();
        }
    }
}

pub(super) fn scope(access: &AccessSnapshot) -> RuntimeAuthScope {
    RuntimeAuthScope {
        auth_epoch: access.auth_epoch(),
        family: access.family().into(),
        identity: access.identity().clone(),
    }
}
pub(super) fn broker_error(error: crate::BrokerError) -> PrivateError {
    use crate::BrokerError;
    match error {
        BrokerError::Cancelled | BrokerError::IdentityMismatch => PrivateError::Cancelled,
        BrokerError::Timeout => PrivateError::Timeout,
        BrokerError::RefreshPending => PrivateError::RefreshPending,
        BrokerError::RefreshRejected => PrivateError::RefreshRejected,
        BrokerError::AuthenticationOutcomeUnknown => PrivateError::OutcomeUnknown,
        BrokerError::AccessUnavailable => PrivateError::AccessUnavailable,
        BrokerError::Api(_) => PrivateError::Service,
        BrokerError::Storage(_) | BrokerError::RecoveryRequired => PrivateError::RecoveryRequired,
    }
}
pub(super) fn core_error(error: PrivateError) -> nelomai_client_core::CoreError {
    use nelomai_client_core::{CoreApiError, CoreError};
    match error {
        #[cfg(target_os = "android")]
        PrivateError::Closed => CoreError::StartCancelled,
        PrivateError::Cancelled => CoreError::StartCancelled,
        #[cfg(not(target_os = "android"))]
        PrivateError::Closed => CoreError::AuthRecoveryRequired,
        PrivateError::OutcomeUnknown => CoreError::AuthenticationOutcomeUnknown,
        PrivateError::AccessUnavailable => CoreError::AccessExpired,
        PrivateError::Timeout | PrivateError::Service | PrivateError::RefreshPending => {
            CoreError::Api(CoreApiError::Retryable)
        }
        PrivateError::Protocol | PrivateError::RecoveryRequired | PrivateError::RefreshRejected => {
            CoreError::AuthRecoveryRequired
        }
    }
}
