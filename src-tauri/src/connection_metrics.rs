use nelomai_client_tunnel::TunnelMetrics;
use serde::Serialize;
use std::collections::VecDeque;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

const PROBE_INTERVAL: Duration = Duration::from_secs(10);
const INITIAL_PROBE_INTERVAL: Duration = Duration::from_secs(1);
const INITIAL_PROBE_SAMPLES: usize = 3;
const PROBE_WINDOW: usize = 12;
const PANEL_FAILURE_THRESHOLD: usize = 3;
const PANEL_PROBE_TTL: Duration = PROBE_INTERVAL.saturating_mul(PANEL_FAILURE_THRESHOLD as u32);
const OBSERVATION_TTL: Duration = Duration::from_secs(15);
#[cfg(any(target_os = "macos", windows, test))]
const STALL_RECOVERY_WINDOW_SECONDS: i64 = 600;
#[cfg(any(target_os = "macos", windows, test))]
const MAX_STALL_RECOVERY_ATTEMPTS: usize = 2;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionMetricsResponse {
    pub received_bytes: u64,
    pub sent_bytes: u64,
    pub latency_ms: Option<u32>,
    pub packet_loss_percent: Option<u8>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub panel_unavailable: bool,
}

#[derive(Default)]
pub(crate) struct ProbeDiagnostics {
    failure_recorded: bool,
}

impl ProbeDiagnostics {
    pub(crate) fn request_id(&self, snapshot_due: bool) -> Option<String> {
        (snapshot_due || !self.failure_recorded).then(|| uuid::Uuid::new_v4().to_string())
    }

    pub(crate) fn should_record(&mut self, snapshot_due: bool, failed: bool) -> bool {
        let first_failure = failed && !std::mem::replace(&mut self.failure_recorded, true);
        snapshot_due || first_failure
    }
}

struct ProbeSample {
    completed_at: Instant,
    latency_ms: Option<u32>,
}

#[derive(Default)]
struct SessionMetrics {
    lease_id: String,
    probe_target: Option<String>,
    received_offset: u64,
    sent_offset: u64,
    previous_received: u64,
    previous_sent: u64,
    received_bytes: u64,
    sent_bytes: u64,
    probes: VecDeque<ProbeSample>,
    awaiting_first_rx: bool,
    last_probe_at: Option<Instant>,
}

#[cfg(any(target_os = "android", test))]
#[derive(Default)]
struct ProbeLease {
    hash: Option<String>,
    suspended_at: Option<Instant>,
}

pub struct ConnectionMetricsTracker {
    session: Mutex<Option<SessionMetrics>>,
    last_observed_at: Mutex<Option<Instant>>,
    #[cfg(any(target_os = "android", test))]
    confirmed_probe_lease: Mutex<ProbeLease>,
}

#[cfg(any(target_os = "macos", windows, test))]
#[derive(Default)]
pub(crate) struct StallRecoveryLimiter {
    lease_id: String,
    attempts: VecDeque<i64>,
}

#[cfg(any(target_os = "macos", windows, test))]
impl StallRecoveryLimiter {
    pub(crate) fn begin_attempt(&mut self, lease_id: &str, now_unix: i64) -> bool {
        if self.lease_id != lease_id {
            self.lease_id = lease_id.to_string();
            self.attempts.clear();
        }
        let cutoff = now_unix.saturating_sub(STALL_RECOVERY_WINDOW_SECONDS);
        while self
            .attempts
            .front()
            .is_some_and(|attempt| *attempt <= cutoff)
        {
            self.attempts.pop_front();
        }
        if self.attempts.len() >= MAX_STALL_RECOVERY_ATTEMPTS {
            return false;
        }
        self.attempts.push_back(now_unix);
        true
    }

    pub(crate) fn cancel_attempt(&mut self, lease_id: &str, attempt_unix: i64) {
        if self.lease_id == lease_id && self.attempts.back().copied() == Some(attempt_unix) {
            self.attempts.pop_back();
        }
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn next_attempt_at_unix(&self, lease_id: &str) -> Option<i64> {
        if self.lease_id != lease_id || self.attempts.len() < MAX_STALL_RECOVERY_ATTEMPTS {
            return None;
        }
        self.attempts
            .front()
            .copied()
            .map(|attempt| attempt.saturating_add(STALL_RECOVERY_WINDOW_SECONDS))
    }

    pub(crate) fn reset(&mut self) {
        self.lease_id.clear();
        self.attempts.clear();
    }
}

impl ConnectionMetricsTracker {
    #[cfg(target_os = "android")]
    pub(crate) async fn android_context(
        &self,
        app: &crate::NativeApplication,
    ) -> Option<nelomai_client_core::ConnectionMetricsContext> {
        let hash = self.confirmed_probe_lease.lock().await.hash.clone();
        app.android_metrics_context(hash.as_deref()).await
    }

    #[cfg(any(target_os = "android", test))]
    pub(crate) async fn active_probe_hash(&self) -> Option<String> {
        let confirmed = self.confirmed_probe_lease.lock().await;
        if confirmed.suspended_at.is_some() {
            return None;
        }
        confirmed.hash.clone()
    }

    #[cfg(any(target_os = "android", test))]
    pub(crate) async fn confirm_probe_lease(
        &self,
        lease_hash: Option<&str>,
        is_current: impl FnOnce() -> bool,
    ) {
        let mut confirmed = self.confirmed_probe_lease.lock().await;
        let expired = confirmed
            .suspended_at
            .is_some_and(|at| at.elapsed() >= OBSERVATION_TTL);
        if confirmed.hash.as_deref() != lease_hash || expired {
            let mut session = self.session.lock().await;
            // A newer foreground observation can finish during either lock wait.
            if !is_current() {
                return;
            }
            if let Some(session) = session.as_mut() {
                session.probe_target = None;
                session.probes.clear();
                session.last_probe_at = None;
            }
            confirmed.hash = lease_hash.map(str::to_owned);
            confirmed.suspended_at = None;
        } else if confirmed.suspended_at.is_some() && is_current() {
            confirmed.suspended_at = None;
        }
    }

    // A missed IPC observation is not a change of active member. Stop probing
    // and hide the samples until the same owner is confirmed again.
    #[cfg(any(target_os = "android", test))]
    pub(crate) async fn suspend_probe_lease(&self, is_current: impl FnOnce() -> bool) {
        let mut confirmed = self.confirmed_probe_lease.lock().await;
        if is_current() {
            confirmed.suspended_at.get_or_insert_with(Instant::now);
        }
    }

    #[cfg(any(target_os = "android", test))]
    pub(crate) async fn android_target(
        &self,
        context: &nelomai_client_core::ConnectionMetricsContext,
    ) -> Option<String> {
        use sha2::{Digest, Sha256};
        let expected = format!("{:x}", Sha256::digest(context.session_id.as_bytes()));
        let confirmed = self.confirmed_probe_lease.lock().await;
        if confirmed.suspended_at.is_some() || confirmed.hash.as_deref() != Some(expected.as_str())
        {
            return None;
        }
        crate::metrics_probe_url(true, context.probe_url.as_deref(), None)
    }

    pub fn new() -> Self {
        Self {
            session: Mutex::new(None),
            last_observed_at: Mutex::new(None),
            #[cfg(any(target_os = "android", test))]
            confirmed_probe_lease: Mutex::new(ProbeLease::default()),
        }
    }

    pub async fn mark_observed(&self) {
        *self.last_observed_at.lock().await = Some(Instant::now());
    }

    pub async fn is_observed(&self) -> bool {
        self.last_observed_at
            .lock()
            .await
            .is_some_and(|observed| observed.elapsed() <= OBSERVATION_TTL)
    }

    pub async fn should_probe(&self, lease_id: &str, target: Option<&str>) -> bool {
        let mut session = self.session.lock().await;
        let current = session.get_or_insert_with(|| SessionMetrics {
            lease_id: lease_id.to_string(),
            ..SessionMetrics::default()
        });
        if current.lease_id != lease_id {
            *current = SessionMetrics {
                lease_id: lease_id.to_string(),
                ..SessionMetrics::default()
            };
        }
        if current.probe_target.as_deref() != target {
            current.probe_target = target.map(str::to_owned);
            current.probes.clear();
            current.awaiting_first_rx = false;
            current.last_probe_at = None;
        }
        let now = Instant::now();
        // Don't spend a whole steady-state interval waiting for the first
        // reply after Windows installs an ordinary Stray route. Bound the
        // extra initial samples even when the panel stays unreachable.
        let interval = if current.probes.len() < INITIAL_PROBE_SAMPLES
            || (current.awaiting_first_rx && current.probes.len() < 2 * INITIAL_PROBE_SAMPLES)
        {
            INITIAL_PROBE_INTERVAL
        } else {
            PROBE_INTERVAL
        };
        let due = current
            .last_probe_at
            .is_none_or(|last| now.duration_since(last) >= interval);
        if due {
            current.last_probe_at = Some(now);
        }
        due
    }

    #[cfg(any(target_os = "android", test))]
    pub(crate) async fn record_android_probe(
        &self,
        counter_key: &str,
        lease: &str,
        target: &str,
        latency: Option<u32>,
    ) {
        let confirmed = self.confirmed_probe_lease.lock().await;
        use sha2::{Digest, Sha256};
        let expected = format!("{:x}", Sha256::digest(lease.as_bytes()));
        if confirmed.suspended_at.is_some() || confirmed.hash.as_deref() != Some(&expected) {
            return;
        }
        let mut session = self.session.lock().await;
        if let Some(current) = session
            .as_mut()
            .filter(|s| s.lease_id == counter_key && s.probe_target.as_deref() == Some(target))
        {
            current.push_probe(latency);
        }
    }

    #[cfg(any(target_os = "android", test))]
    pub async fn record(
        &self,
        lease_id: &str,
        sample: TunnelMetrics,
        probe_result: Option<Option<u32>>,
    ) {
        self.record_sample(lease_id, sample, probe_result, false)
            .await;
    }

    pub(crate) async fn record_sample(
        &self,
        lease_id: &str,
        sample: TunnelMetrics,
        probe_result: Option<Option<u32>>,
        stray_network_error: bool,
    ) {
        let mut session = self.session.lock().await;
        let current = session.get_or_insert_with(|| SessionMetrics {
            lease_id: lease_id.to_string(),
            ..SessionMetrics::default()
        });
        if current.lease_id != lease_id {
            *current = SessionMetrics {
                lease_id: lease_id.to_string(),
                ..SessionMetrics::default()
            };
        }

        if sample.received_bytes < current.previous_received {
            current.received_offset = current
                .received_offset
                .saturating_add(current.previous_received);
        }
        if sample.sent_bytes < current.previous_sent {
            current.sent_offset = current.sent_offset.saturating_add(current.previous_sent);
        }
        current.previous_received = sample.received_bytes;
        current.previous_sent = sample.sent_bytes;
        current.received_bytes = current
            .received_offset
            .saturating_add(sample.received_bytes);
        current.sent_bytes = current.sent_offset.saturating_add(sample.sent_bytes);

        if let Some(latency_ms) = probe_result {
            // Keep every failed check for outage detection. Only a short,
            // consecutive run of network errors before any inbound byte
            // belongs to initial setup. Never erase an established outage.
            let initial = current.probes.is_empty() || current.awaiting_first_rx;
            let pre_rx = initial
                && current.received_bytes == 0
                && stray_network_error
                && latency_ms.is_none();
            if current.awaiting_first_rx
                && !pre_rx
                && (current.received_bytes > 0 || latency_ms.is_some())
                && current
                    .probes
                    .front()
                    .is_some_and(|p| p.completed_at.elapsed() < PANEL_PROBE_TTL)
            {
                current.probes.clear();
            }
            current.awaiting_first_rx = pre_rx;
            current.push_probe(latency_ms);
        }
    }

    #[cfg(any(not(target_os = "android"), test))]
    pub async fn snapshot(&self, lease_id: &str) -> Option<ConnectionMetricsResponse> {
        self.snapshot_for_probe(lease_id, cfg!(target_os = "android"), None)
            .await
    }

    pub(crate) async fn snapshot_for_probe(
        &self,
        lease_id: &str,
        direct_https: bool,
        target: Option<&str>,
    ) -> Option<ConnectionMetricsResponse> {
        let session = self.session.lock().await;
        let current = session
            .as_ref()
            .filter(|session| session.lease_id == lease_id)?;
        Some(current.snapshot(direct_https, target, Instant::now()))
    }

    pub async fn clear(&self) {
        *self.session.lock().await = None;
    }
}

impl SessionMetrics {
    fn push_probe(&mut self, latency_ms: Option<u32>) {
        if self.probes.len() == PROBE_WINDOW {
            self.probes.pop_front();
        }
        self.probes.push_back(ProbeSample {
            completed_at: Instant::now(),
            latency_ms,
        });
    }

    fn snapshot(
        &self,
        direct_https: bool,
        target: Option<&str>,
        now: Instant,
    ) -> ConnectionMetricsResponse {
        // Keep the full loss window, but never mix pre-outage panel latencies
        // into the first fresh result. Android measures a different endpoint.
        let fresh = |probe: &ProbeSample| now.duration_since(probe.completed_at) < PANEL_PROBE_TTL;
        let mut successful = self
            .probes
            .iter()
            .filter(|probe| direct_https || fresh(probe))
            .filter_map(|probe| probe.latency_ms)
            .collect::<Vec<_>>();
        let initial_sample_ready = self.probes.len() >= INITIAL_PROBE_SAMPLES
            && (!direct_https || (target.is_some() && self.probe_target.as_deref() == target));
        // The three fast startup probes must not immediately downgrade status.
        // Skipped measurements never enter the window and cannot count as failures.
        let panel_unavailable = !direct_https
            && successful.is_empty()
            && self.probes.front().is_some_and(|first| !fresh(first))
            && self
                .probes
                .iter()
                .rev()
                .take_while(|probe| probe.latency_ms.is_none())
                .count()
                >= PANEL_FAILURE_THRESHOLD;
        let latency_ms = (initial_sample_ready && !successful.is_empty()).then(|| {
            successful.sort_unstable();
            let middle = successful.len() / 2;
            if successful.len() % 2 == 0 {
                let left = u64::from(successful[middle - 1]);
                let right = u64::from(successful[middle]);
                ((left + right) / 2).min(u64::from(u32::MAX)) as u32
            } else {
                successful[middle]
            }
        });
        let packet_loss_percent = (initial_sample_ready
            && (direct_https || panel_unavailable || !successful.is_empty()))
        .then(|| {
            let lost = self
                .probes
                .iter()
                .filter(|probe| probe.latency_ms.is_none())
                .count();
            ((lost * 100 + self.probes.len() / 2) / self.probes.len()).min(100) as u8
        });
        ConnectionMetricsResponse {
            received_bytes: self.received_bytes,
            sent_bytes: self.sent_bytes,
            latency_ms,
            packet_loss_percent,
            panel_unavailable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_probe_failure_is_recorded_between_snapshots_once_per_session() {
        let mut diagnostics = ProbeDiagnostics::default();
        assert!(diagnostics.should_record(true, false));
        assert!(diagnostics.request_id(false).is_some());
        assert!(!diagnostics.should_record(false, false));
        assert!(diagnostics.request_id(false).is_some());
        assert!(diagnostics.should_record(false, true));
        assert!(diagnostics.request_id(false).is_none());
        assert!(!diagnostics.should_record(false, true));
        assert!(diagnostics.request_id(true).is_some());
        assert!(diagnostics.should_record(true, true));

        let mut next_session = ProbeDiagnostics::default();
        assert!(next_session.request_id(true).is_some());
        assert!(next_session.should_record(true, true));
        assert!(next_session.request_id(false).is_none());
    }

    #[tokio::test]
    async fn aggregates_session_counters_restarts_and_probe_loss() {
        let tracker = ConnectionMetricsTracker::new();
        tracker
            .record(
                "lease",
                TunnelMetrics {
                    received_bytes: 100,
                    sent_bytes: 40,
                    latest_handshake_epoch_millis: None,
                    probe_target: None,
                },
                Some(Some(20)),
            )
            .await;
        tracker
            .record(
                "lease",
                TunnelMetrics {
                    received_bytes: 5,
                    sent_bytes: 2,
                    latest_handshake_epoch_millis: None,
                    probe_target: None,
                },
                Some(None),
            )
            .await;
        tracker
            .record(
                "lease",
                TunnelMetrics {
                    received_bytes: 5,
                    sent_bytes: 2,
                    latest_handshake_epoch_millis: None,
                    probe_target: None,
                },
                Some(Some(22)),
            )
            .await;

        let metrics = tracker.snapshot("lease").await.expect("session metrics");
        assert_eq!(metrics.received_bytes, 105);
        assert_eq!(metrics.sent_bytes, 42);
        assert_eq!(metrics.latency_ms, Some(21));
        assert_eq!(metrics.packet_loss_percent, Some(33));
    }

    #[tokio::test]
    async fn changing_lease_resets_the_session() {
        let tracker = ConnectionMetricsTracker::new();
        tracker
            .record(
                "first",
                TunnelMetrics {
                    received_bytes: 100,
                    ..TunnelMetrics::default()
                },
                None,
            )
            .await;
        tracker
            .record(
                "second",
                TunnelMetrics {
                    received_bytes: 3,
                    ..TunnelMetrics::default()
                },
                None,
            )
            .await;

        assert!(tracker.snapshot("first").await.is_none());
        assert_eq!(tracker.snapshot("second").await.unwrap().received_bytes, 3);
    }

    #[tokio::test]
    async fn android_switch_keeps_counters_but_discards_the_previous_members_probe() {
        use sha2::{Digest, Sha256};
        let tracker = ConnectionMetricsTracker::new();
        let target = "https://node.example/health";
        let mut context = nelomai_client_core::ConnectionMetricsContext {
            traffic_session_id: Some("pair".into()),
            session_id: "lease-a".into(),
            layer: nelomai_contracts::Layer::Tic,
            probe_url: Some(target.into()),
        };
        let hash = |lease: &str| format!("{:x}", Sha256::digest(lease.as_bytes()));
        tracker
            .confirm_probe_lease(Some(&hash("lease-a")), || true)
            .await;
        tracker
            .should_probe(context.android_traffic_key(), Some(target))
            .await;
        for bytes in [500, 60] {
            tracker
                .record(
                    context.android_traffic_key(),
                    TunnelMetrics {
                        received_bytes: bytes,
                        sent_bytes: bytes / 2,
                        ..Default::default()
                    },
                    Some(Some(25)),
                )
                .await;
        }
        context.session_id = "lease-b".into();
        tracker
            .confirm_probe_lease(Some(&hash("lease-b")), || true)
            .await;
        let key = context.android_traffic_key();
        let snap = tracker
            .snapshot_for_probe(key, true, Some(target))
            .await
            .unwrap();
        assert_eq!((snap.received_bytes, snap.sent_bytes), (560, 280));
        assert_eq!(snap.latency_ms, None);
        tracker.should_probe(key, Some(target)).await;
        for _ in 0..3 {
            tracker
                .record_android_probe(key, "lease-a", target, Some(99))
                .await;
        }
        assert_eq!(
            tracker
                .snapshot_for_probe(key, true, Some(target))
                .await
                .unwrap()
                .latency_ms,
            None
        );
        for _ in 0..3 {
            tracker
                .record_android_probe(key, "lease-b", target, Some(11))
                .await;
        }
        tracker
            .record(
                key,
                TunnelMetrics {
                    received_bytes: 90,
                    sent_bytes: 40,
                    ..Default::default()
                },
                None,
            )
            .await;
        let snap = tracker
            .snapshot_for_probe(key, true, Some(target))
            .await
            .unwrap();
        assert_eq!(
            (snap.received_bytes, snap.sent_bytes, snap.latency_ms),
            (590, 290, Some(11))
        );
        context.traffic_session_id = Some("next".into());
        assert!(tracker
            .snapshot_for_probe(context.android_traffic_key(), true, Some(target))
            .await
            .is_none());
    }

    #[tokio::test]
    async fn kotlin_owner_must_confirm_the_context_before_exposing_a_target() {
        let tracker = ConnectionMetricsTracker::new();
        let mut context = nelomai_client_core::ConnectionMetricsContext {
            traffic_session_id: None,
            session_id: "lease-a".into(),
            layer: nelomai_contracts::Layer::Stray,
            probe_url: Some("https://node.example/health".into()),
        };
        assert_eq!(tracker.android_target(&context).await, None);
        tracker
            .confirm_probe_lease(
                Some("cfdd1a8f80ac95cc58a31db8e57a69c78884706daeb1cefeb5b69c304f022486"),
                || true,
            )
            .await;
        assert_eq!(tracker.android_target(&context).await, context.probe_url);
        assert!(
            tracker
                .should_probe("lease-a", context.probe_url.as_deref())
                .await
        );
        for _ in 0..INITIAL_PROBE_SAMPLES {
            tracker
                .record(
                    "lease-a",
                    TunnelMetrics {
                        received_bytes: 555,
                        ..Default::default()
                    },
                    Some(Some(25)),
                )
                .await;
        }
        tracker.confirm_probe_lease(None, || false).await;
        assert_eq!(tracker.android_target(&context).await, context.probe_url);
        assert_eq!(
            tracker
                .snapshot_for_probe("lease-a", true, context.probe_url.as_deref())
                .await
                .unwrap()
                .latency_ms,
            Some(25)
        );
        context.session_id = "lease-b".into();
        assert_eq!(tracker.android_target(&context).await, None);
        assert!(tracker.active_probe_hash().await.is_some());
        tracker.suspend_probe_lease(|| true).await;
        assert!(tracker.active_probe_hash().await.is_none());
        tracker.confirm_probe_lease(None, || true).await;
        context.session_id = "lease-a".into();
        assert_eq!(tracker.android_target(&context).await, None);
        tracker
            .record(
                "lease-a",
                TunnelMetrics {
                    received_bytes: 50,
                    ..Default::default()
                },
                None,
            )
            .await;
        let snapshot = tracker
            .snapshot_for_probe("lease-a", true, context.probe_url.as_deref())
            .await
            .unwrap();
        assert_eq!(snapshot.received_bytes, 605);
        assert_eq!(snapshot.latency_ms, None);
    }

    #[tokio::test]
    async fn transient_android_owner_read_suspends_but_does_not_starve_the_same_lease() {
        let tracker = ConnectionMetricsTracker::new();
        let context = nelomai_client_core::ConnectionMetricsContext {
            traffic_session_id: None,
            session_id: "lease-a".into(),
            layer: nelomai_contracts::Layer::Tic,
            probe_url: Some("https://node.example/health".into()),
        };
        let hash = "cfdd1a8f80ac95cc58a31db8e57a69c78884706daeb1cefeb5b69c304f022486";
        for ms in [50, 80, 60] {
            tracker.confirm_probe_lease(Some(hash), || true).await;
            let target = tracker.android_target(&context).await;
            assert_eq!(target, context.probe_url);
            tracker.should_probe("lease-a", target.as_deref()).await;
            tracker
                .record("lease-a", TunnelMetrics::default(), Some(Some(ms)))
                .await;
            tracker.suspend_probe_lease(|| true).await;
            assert!(tracker.android_target(&context).await.is_none());
            assert!(tracker
                .snapshot_for_probe("lease-a", true, None)
                .await
                .unwrap()
                .latency_ms
                .is_none());
        }
        tracker.confirm_probe_lease(Some(hash), || true).await;
        let snapshot = || tracker.snapshot_for_probe("lease-a", true, context.probe_url.as_deref());
        assert_eq!(snapshot().await.unwrap().latency_ms, Some(60));
        tracker.suspend_probe_lease(|| true).await;
        tracker.confirm_probe_lease(Some("other"), || true).await;
        tracker.confirm_probe_lease(Some(hash), || true).await;
        assert_eq!(snapshot().await.unwrap().latency_ms, None);
    }

    #[tokio::test]
    async fn android_probe_window_is_independent_of_missing_traffic_counters() {
        let tracker = ConnectionMetricsTracker::new();
        let target = "https://node.example/health";
        let hash = "cfdd1a8f80ac95cc58a31db8e57a69c78884706daeb1cefeb5b69c304f022486";
        tracker.confirm_probe_lease(Some(hash), || true).await;
        tracker.should_probe("lease-a", Some(target)).await;
        tracker
            .record(
                "lease-a",
                TunnelMetrics {
                    received_bytes: 555,
                    ..Default::default()
                },
                None,
            )
            .await;
        let snapshot = || tracker.snapshot_for_probe("lease-a", true, Some(target));
        for sample in [Some(80), None, Some(40)] {
            tracker
                .record_android_probe("lease-a", "lease-a", target, sample)
                .await;
        }
        let visible = snapshot().await.unwrap();
        assert_eq!(visible.received_bytes, 555);
        assert_eq!(visible.latency_ms, Some(60));
        assert_eq!(visible.packet_loss_percent, Some(33));
        tracker.suspend_probe_lease(|| true).await;
        tracker
            .record_android_probe("lease-a", "lease-a", target, Some(5))
            .await;
        tracker.confirm_probe_lease(Some(hash), || true).await;
        tracker
            .record_android_probe("lease-a", "lease-b", target, Some(5))
            .await;
        tracker
            .record_android_probe("lease-a", "lease-a", "https://other.example/", Some(5))
            .await;
        assert_eq!(snapshot().await.unwrap().latency_ms, Some(60));
        tracker.suspend_probe_lease(|| true).await;
        tracker.confirmed_probe_lease.lock().await.suspended_at =
            Some(Instant::now() - OBSERVATION_TTL);
        tracker.confirm_probe_lease(Some(hash), || true).await;
        assert_eq!(snapshot().await.unwrap().latency_ms, None);
        tracker.clear().await;
        tracker
            .record_android_probe("lease-a", "lease-a", target, Some(5))
            .await;
        assert!(snapshot().await.is_none());
    }

    #[tokio::test]
    async fn changing_the_direct_probe_target_hides_old_samples_and_keeps_counters() {
        let tracker = ConnectionMetricsTracker::new();
        let a = Some("https://a.example/health");
        let b = Some("https://b.example/health");
        assert!(tracker.should_probe("lease", a).await);
        for _ in 0..3 {
            tracker
                .record(
                    "lease",
                    TunnelMetrics {
                        received_bytes: 555,
                        ..Default::default()
                    },
                    Some(Some(25)),
                )
                .await;
        }
        assert_eq!(
            tracker
                .snapshot_for_probe("lease", true, a)
                .await
                .unwrap()
                .latency_ms,
            Some(25)
        );
        for target in [None, b] {
            let snapshot = tracker
                .snapshot_for_probe("lease", true, target)
                .await
                .unwrap();
            assert_eq!(snapshot.received_bytes, 555);
            assert_eq!(snapshot.latency_ms, None);
            assert_eq!(snapshot.packet_loss_percent, None);
        }
        assert!(tracker.should_probe("lease", b).await);
        tracker
            .record("lease", TunnelMetrics::default(), Some(Some(5)))
            .await;
        let snapshot = tracker.snapshot_for_probe("lease", true, b).await.unwrap();
        assert_eq!(snapshot.latency_ms, None);
        assert_eq!(snapshot.received_bytes, 555);
    }

    #[tokio::test]
    async fn missing_samples_and_failed_http_attempts_are_distinct() {
        let tracker = ConnectionMetricsTracker::new();
        let target = Some("https://a.example/health");
        assert!(tracker.should_probe("lease", target).await);
        tracker
            .record(
                "lease",
                TunnelMetrics {
                    ..TunnelMetrics::default()
                },
                Some(None),
            )
            .await;

        let metrics = tracker.snapshot("lease").await.unwrap();
        assert_eq!(metrics.latency_ms, None);
        assert_eq!(metrics.packet_loss_percent, None);
        for _ in 0..3 {
            tracker
                .record("lease", TunnelMetrics::default(), None)
                .await;
        }
        assert_eq!(
            tracker.snapshot("lease").await.unwrap().packet_loss_percent,
            None
        );
        for _ in 0..2 {
            tracker
                .record("lease", TunnelMetrics::default(), Some(None))
                .await;
        }
        let failed = tracker
            .snapshot_for_probe("lease", true, target)
            .await
            .unwrap();
        assert_eq!(failed.latency_ms, None);
        assert_eq!(failed.packet_loss_percent, Some(100));
        assert_eq!(
            tracker
                .snapshot_for_probe("lease", false, None)
                .await
                .unwrap()
                .packet_loss_percent,
            None
        );
    }

    #[tokio::test]
    async fn pre_rx_stray_errors_are_not_established_path_samples() {
        let tracker = ConnectionMetricsTracker::new();
        for _ in 0..3 {
            tracker
                .record_sample("stray", TunnelMetrics::default(), Some(None), true)
                .await;
        }
        let mut sample = TunnelMetrics {
            received_bytes: 10,
            ..Default::default()
        };
        for result in [Some(19), None, Some(21)] {
            tracker
                .record_sample("stray", sample.clone(), Some(result), result.is_none())
                .await;
        }
        let state = tracker.snapshot("stray").await.unwrap();
        assert_eq!(state.packet_loss_percent, Some(33));
        assert_eq!(state.latency_ms, Some(20));
        // A counter reset on reconnect within the same lease isn't a new launch.
        sample.received_bytes = 0;
        tracker
            .record_sample("stray", sample, Some(None), true)
            .await;
        assert_eq!(
            tracker.snapshot("stray").await.unwrap().packet_loss_percent,
            Some(50)
        );
    }

    #[tokio::test]
    async fn an_unreachable_panel_must_still_expire_without_rx() {
        let tracker = ConnectionMetricsTracker::new();
        for _ in 0..3 {
            tracker
                .record_sample("stray", TunnelMetrics::default(), Some(None), true)
                .await;
        }
        for probe in &mut tracker.session.lock().await.as_mut().unwrap().probes {
            probe.completed_at -= PANEL_PROBE_TTL;
        }
        assert!(tracker.snapshot("stray").await.unwrap().panel_unavailable);
        tracker
            .record_sample("stray", TunnelMetrics::default(), Some(Some(80)), false)
            .await;
        assert_eq!(
            tracker.snapshot("stray").await.unwrap().packet_loss_percent,
            Some(75)
        );
        tracker.clear().await;
        for result in [None, Some(20), Some(30)] {
            tracker
                .record_sample("stray", TunnelMetrics::default(), Some(result), false)
                .await;
        }
        assert_eq!(
            tracker.snapshot("stray").await.unwrap().packet_loss_percent,
            Some(33)
        );
    }

    #[tokio::test]
    async fn desktop_panel_loss_hides_old_ping_until_the_first_fresh_reply() {
        let tracker = ConnectionMetricsTracker::new();
        let sample = TunnelMetrics {
            received_bytes: 555,
            ..Default::default()
        };
        let record = |probe| tracker.record("lease", sample.clone(), probe);
        for ms in [230, 69, 68] {
            record(Some(Some(ms))).await;
        }
        assert_eq!(
            tracker.snapshot("lease").await.unwrap().latency_ms,
            Some(69)
        );
        for probe in &mut tracker.session.lock().await.as_mut().unwrap().probes {
            probe.completed_at -= Duration::from_secs(55);
        }
        // A counter read without a probe, even after expiry, is not a failure.
        for result in [None, Some(None), None, Some(None), None] {
            record(result).await;
            let metrics = tracker.snapshot("lease").await.unwrap();
            assert!(!metrics.panel_unavailable);
            assert_eq!(metrics.latency_ms, None);
        }
        for _ in 0..3 {
            record(Some(None)).await;
            assert!(tracker.snapshot("lease").await.unwrap().panel_unavailable);
        }
        let outage = tracker.snapshot("lease").await.unwrap();
        assert_eq!(outage.latency_ms, None);
        assert_eq!(outage.packet_loss_percent, Some(63));
        assert_eq!(outage.received_bytes, 555);
        assert_eq!(
            serde_json::to_value(outage).unwrap()["panelUnavailable"],
            true
        );

        record(Some(Some(149))).await;
        let recovered = tracker.snapshot("lease").await.unwrap();
        assert!(!recovered.panel_unavailable);
        assert_eq!(recovered.latency_ms, Some(149));
        assert_eq!(recovered.packet_loss_percent, Some(56));
        assert!(serde_json::to_value(recovered)
            .unwrap()
            .get("panelUnavailable")
            .is_none());

        // A second outage must require its own failure streak. Starting over
        // after Stop must not inherit that streak, even with the same lease.
        for probe in &mut tracker.session.lock().await.as_mut().unwrap().probes {
            probe.completed_at -= Duration::from_secs(30);
        }
        for expected in [false, false, true] {
            record(Some(None)).await;
            assert_eq!(
                tracker.snapshot("lease").await.unwrap().panel_unavailable,
                expected
            );
        }
        tracker.clear().await;
        record(Some(None)).await;
        assert!(!tracker.snapshot("lease").await.unwrap().panel_unavailable);
    }

    #[test]
    fn desktop_panel_failures_require_thirty_seconds_without_a_reply() {
        let start = Instant::now();
        let mut session = SessionMetrics {
            probe_target: Some("https://node.example/health".into()),
            ..Default::default()
        };
        for (seconds, latency_ms) in [(0, Some(42)), (9, None), (19, None), (29, None)] {
            session.probes.push_back(ProbeSample {
                completed_at: start + Duration::from_secs(seconds),
                latency_ms,
            });
        }
        let boundary = start + Duration::from_secs(30);
        let before = session.snapshot(false, None, boundary - Duration::from_nanos(1));
        assert_eq!(before.latency_ms, Some(42));
        assert!(!before.panel_unavailable);
        let expired = session.snapshot(false, None, boundary);
        assert_eq!(expired.latency_ms, None);
        assert!(expired.panel_unavailable);
        // The separate Android direct-node window does not describe the panel.
        let direct = session.snapshot(true, session.probe_target.as_deref(), boundary);
        assert!(!direct.panel_unavailable);
        assert_eq!(direct.latency_ms, Some(42));
        assert_eq!(direct.packet_loss_percent, Some(75));
    }

    #[tokio::test]
    async fn waits_for_three_probes_and_uses_median_latency() {
        let tracker = ConnectionMetricsTracker::new();
        for latency in [Some(480), Some(31)] {
            tracker
                .record("lease", TunnelMetrics::default(), Some(latency))
                .await;
        }
        assert_eq!(tracker.snapshot("lease").await.unwrap().latency_ms, None);

        tracker
            .record("lease", TunnelMetrics::default(), Some(Some(29)))
            .await;
        let metrics = tracker.snapshot("lease").await.unwrap();
        assert_eq!(metrics.latency_ms, Some(31));
        assert_eq!(metrics.packet_loss_percent, Some(0));
    }

    #[tokio::test]
    async fn collection_activity_expires_without_a_visible_client() {
        let tracker = ConnectionMetricsTracker::new();
        assert!(!tracker.is_observed().await);
        tracker.mark_observed().await;
        assert!(tracker.is_observed().await);
        *tracker.last_observed_at.lock().await = Some(Instant::now() - OBSERVATION_TTL);
        assert!(!tracker.is_observed().await);
    }

    #[test]
    fn stall_recovery_limiter_prevents_loops_and_resets_for_a_new_lease() {
        let mut limiter = StallRecoveryLimiter::default();

        assert!(limiter.begin_attempt("lease-a", 1_000));
        assert!(limiter.begin_attempt("lease-a", 1_100));
        assert!(!limiter.begin_attempt("lease-a", 1_200));
        assert_eq!(limiter.next_attempt_at_unix("lease-a"), Some(1_600));
        assert!(limiter.begin_attempt("lease-a", 1_600));
        assert!(limiter.begin_attempt("lease-a", 1_700));
        assert!(limiter.begin_attempt("lease-b", 1_201));

        limiter.reset();
        assert!(limiter.begin_attempt("lease-b", 1_202));
        assert_eq!(limiter.attempts.len(), 1);
    }

    #[test]
    fn stall_recovery_limiter_does_not_charge_cancelled_attempts() {
        let mut limiter = StallRecoveryLimiter::default();

        assert!(limiter.begin_attempt("lease-a", 1_000));
        limiter.cancel_attempt("lease-a", 1_000);
        assert!(limiter.begin_attempt("lease-a", 1_001));
        limiter.cancel_attempt("lease-a", 1_001);

        assert!(limiter.begin_attempt("lease-a", 1_002));
        assert!(limiter.begin_attempt("lease-a", 1_003));
        assert!(!limiter.begin_attempt("lease-a", 1_004));
    }
}
