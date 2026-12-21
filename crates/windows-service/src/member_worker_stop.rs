//! Timing policy for one retryable close attempt; no resource authority.
#![cfg_attr(not(windows), allow(dead_code))]
use std::{
    io,
    time::{Duration, Instant},
};

#[derive(Debug, thiserror::Error)]
#[error("worker_stop_retry_budget")]
pub(crate) struct RetryWorkerStop;

pub(crate) fn retry_worker_stop(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<RetryWorkerStop>())
}

/// Dynamic WFP session close can wait indefinitely for BFE write admission.
/// Only the original owner polls this one-shot result. Never issue another
/// Close on a numerical handle that Windows might already have recycled.
pub(crate) struct CloseFlight(std::sync::mpsc::Receiver<u32>);

impl CloseFlight {
    pub(crate) fn start(close: impl FnOnce() -> u32 + Send + 'static) -> io::Result<Self> {
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("wfp-close".into())
            .spawn(move || {
                let _ = send.send(close());
            })?;
        Ok(Self(receive))
    }

    pub(crate) fn poll(&self, deadline: Instant) -> io::Result<Option<u32>> {
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(250));
        match self.0.recv_timeout(wait) {
            Ok(status) => Ok(Some(status)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(io::Error::other("wfp_close_unconfirmed"))
            }
        }
    }
}

pub(crate) fn pending_stop(error: Option<io::Error>) -> io::Error {
    error.unwrap_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, RetryWorkerStop))
}

pub(crate) fn graceful_stop_timeout(
    deadline: Instant,
    now: Instant,
    withdrawn: bool,
) -> io::Result<Duration> {
    let rpc = Duration::from_secs(4);
    let remaining = deadline.saturating_duration_since(now);
    if withdrawn && remaining < rpc {
        // No Stop bytes sent: retain original worker/pipe for the next scoped
        // cleanup attempt instead of treating local work as an RPC failure.
        return Err(io::Error::new(io::ErrorKind::WouldBlock, RetryWorkerStop));
    }
    // Without positive DATA withdrawal preserve the existing fail-closed path,
    // including terminal handling of a zero RPC budget. Never retain forwarding.
    Ok(remaining.min(rpc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_close_keeps_one_actual_result_across_stop_attempts() {
        let (release, blocked) = std::sync::mpsc::channel();
        let close = CloseFlight::start(move || blocked.recv().unwrap()).unwrap();
        let now = Instant::now();
        assert_eq!(close.poll(now).unwrap(), None);
        assert!(now.elapsed() < Duration::from_millis(200));
        assert_eq!(close.poll(now + Duration::from_millis(5)).unwrap(), None);
        release.send(0).unwrap();
        assert_eq!(
            close.poll(Instant::now() + Duration::from_secs(2)).unwrap(),
            Some(0)
        );
        assert!(close.poll(Instant::now()).is_err());
    }

    #[test]
    fn native_failure_and_hard_stop_error_are_not_deferrals() {
        let close = CloseFlight::start(|| 5).unwrap();
        assert_eq!(
            close.poll(Instant::now() + Duration::from_secs(2)).unwrap(),
            Some(5)
        );
        assert!(retry_worker_stop(&pending_stop(None)));
        let failure = pending_stop(Some(io::Error::from_raw_os_error(5)));
        assert_eq!(failure.raw_os_error(), Some(5));
        assert!(!retry_worker_stop(&failure));
    }

    #[test]
    fn unconfirmed_data_withdrawal_keeps_fail_closed_timeout_path() {
        let now = Instant::now();
        // No positive DATA deny ACK: do not turn the original terminal path
        // into a retry that leaves a potentially forwarding worker alive.
        assert_eq!(
            graceful_stop_timeout(now, now, false).unwrap(),
            Duration::ZERO
        );
        assert_eq!(
            graceful_stop_timeout(now + Duration::from_secs(2), now, false).unwrap(),
            Duration::from_secs(2)
        );
    }

    #[test]
    fn slow_cleanup_yields_before_graceful_stop_and_fresh_retry_can_send() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(7);
        for elapsed in [
            Duration::from_millis(3001),
            Duration::from_secs(7),
            Duration::from_secs(8),
        ] {
            let mut sent = false;
            let outcome =
                graceful_stop_timeout(deadline, start + elapsed, true).map(|_| sent = true);
            assert!(
                outcome.is_err(),
                "insufficient budget after {elapsed:?} cleanup"
            );
            assert!(
                !sent,
                "pending attempt must retain the original worker/pipe for retry"
            );
        }
        let retry = start + Duration::from_secs(8);
        assert_eq!(
            graceful_stop_timeout(retry + Duration::from_secs(7), retry, true).unwrap(),
            Duration::from_secs(4)
        );
    }

    #[test]
    fn graceful_stop_never_refreshes_attempt_deadline_or_exceeds_rpc_cap() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(7);
        assert_eq!(
            graceful_stop_timeout(deadline, start, true).unwrap(),
            Duration::from_secs(4)
        );
        assert_eq!(
            graceful_stop_timeout(deadline, start + Duration::from_secs(3), true).unwrap(),
            Duration::from_secs(4)
        );
        assert!(graceful_stop_timeout(
            deadline,
            start + Duration::from_secs(3) + Duration::from_nanos(1),
            true
        )
        .is_err());
        assert!(graceful_stop_timeout(deadline, deadline, true).is_err());
        assert!(graceful_stop_timeout(deadline, deadline + Duration::from_secs(1), true).is_err());
    }
}
