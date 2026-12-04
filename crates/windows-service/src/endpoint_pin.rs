use nelomai_client_tunnel::TunnelTransport;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;

const MAX_HANDSHAKE_AGE_MILLIS: u64 = 5 * 60 * 1000;
const RECORD_VERSION: u8 = 2;

#[derive(Clone, Copy)]
pub(crate) struct EndpointTime {
    pub(crate) boot_id: [u8; 16],
    pub(crate) boot_millis: u64,
    pub(crate) wall_millis: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointCandidate {
    configuration: [u8; 32],
    amneziawg: bool,
    endpoint: SocketAddr,
}

impl EndpointCandidate {
    pub(crate) fn new(
        configuration: &str,
        transport: TunnelTransport,
        endpoint: SocketAddr,
    ) -> Self {
        Self {
            configuration: Sha256::digest(configuration.as_bytes()).into(),
            amneziawg: transport == TunnelTransport::AmneziaWg3,
            endpoint,
        }
    }

    fn confirm(
        self,
        observed: SocketAddr,
        handshake_millis: u64,
        now: EndpointTime,
    ) -> Option<EndpointPin> {
        if self.endpoint != observed {
            return None;
        }
        let age = now.wall_millis.checked_sub(handshake_millis)?;
        let remaining = MAX_HANDSHAKE_AGE_MILLIS.checked_sub(age)?;
        if handshake_millis == 0 || remaining == 0 || now.boot_id == [0; 16] {
            return None;
        }
        Some(EndpointPin {
            version: RECORD_VERSION,
            candidate: self,
            boot_id: now.boot_id,
            observed_boot_millis: now.boot_millis,
            expires_boot_millis: now.boot_millis.checked_add(remaining)?,
            handshake_millis,
            policy: 0,
        })
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointPin {
    version: u8,
    candidate: EndpointCandidate,
    boot_id: [u8; 16],
    observed_boot_millis: u64,
    expires_boot_millis: u64,
    handshake_millis: u64,
    // Nonzero identity retained with the verified WFP endpoint rules.
    policy: u64,
}

impl EndpointPin {
    pub(crate) fn select_authorized<T>(
        cached: Option<Self>,
        read_protected: impl FnOnce() -> Option<Self>,
        authorize: impl Fn(Self) -> Option<T>,
    ) -> Option<T> {
        cached
            .and_then(&authorize)
            .or_else(|| read_protected().and_then(authorize))
    }

    fn matches_candidate(self, candidate: EndpointCandidate, handshake_millis: u64) -> bool {
        self.candidate == candidate && self.handshake_millis >= handshake_millis
    }

    /// Validate the exact candidate against this native sample, even for an
    /// unchanged handshake timestamp. A repeated sample keeps its old expiry.
    pub(crate) fn record_observation(
        pending: &mut Option<Self>,
        candidate: EndpointCandidate,
        observed: Option<(SocketAddr, u64)>,
        now: EndpointTime,
    ) -> Option<bool> {
        let (endpoint, handshake) = observed?;
        let pin = candidate.confirm(endpoint, handshake, now)?;
        if pending.is_some_and(|pin| pin.matches_candidate(candidate, handshake)) {
            return Some(false);
        }
        *pending = Some(pin);
        Some(true)
    }

    pub(crate) fn is_authorized(
        self,
        candidate: EndpointCandidate,
        now: EndpointTime,
        read_policy: impl FnOnce(SocketAddr) -> Option<u64>,
    ) -> bool {
        self.policy != 0
            && self.candidate == candidate
            && self.fresh(now)
            && read_policy(candidate.endpoint) == Some(self.policy)
    }

    fn fresh(self, now: EndpointTime) -> bool {
        self.version == RECORD_VERSION
            && self.boot_id != [0; 16]
            && self.boot_id == now.boot_id
            && self.observed_boot_millis <= now.boot_millis
            && now.boot_millis < self.expires_boot_millis
            && self.expires_boot_millis - self.observed_boot_millis <= MAX_HANDSHAKE_AGE_MILLIS
            && self.handshake_millis != 0
            && now
                .wall_millis
                .checked_sub(self.handshake_millis)
                .is_some_and(|age| age < MAX_HANDSHAKE_AGE_MILLIS)
            && self.candidate.endpoint.port() != 0
            && !self.candidate.endpoint.ip().is_unspecified()
    }

    pub(crate) fn bind(
        self,
        candidate: EndpointCandidate,
        now: EndpointTime,
        read_policy: impl FnOnce(SocketAddr) -> Option<u64>,
    ) -> Option<Self> {
        if self.candidate != candidate || !self.fresh(now) {
            return None;
        }
        let policy = read_policy(candidate.endpoint).filter(|id| *id != 0)?;
        Some(Self { policy, ..self })
    }

    #[cfg(windows)]
    pub(crate) fn policy_id(self) -> u64 {
        self.policy
    }

    pub(crate) fn recover(
        self,
        configuration: &str,
        transport: TunnelTransport,
        now: EndpointTime,
        read_policy: impl FnOnce(SocketAddr) -> Option<u64>,
    ) -> Option<SocketAddr> {
        let endpoint = self.candidate.endpoint;
        let candidate = EndpointCandidate::new(configuration, transport, endpoint);
        self.is_authorized(candidate, now, read_policy)
            .then_some(endpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warm_and_restarted_recovery_require_a_fresh_pin_and_the_retained_policy() {
        let config = "[Peer]\nPublicKey = fixture\nEndpoint = example.net:51820\n";
        let endpoint = "192.0.2.42:51820".parse().unwrap();
        let transport = TunnelTransport::WireGuard;
        let now = EndpointTime {
            boot_id: [7; 16],
            boot_millis: 60_000,
            wall_millis: 599_000,
        };
        let candidate = EndpointCandidate::new(config, transport, endpoint);
        let confirmed = candidate.confirm(endpoint, 300_000, now).unwrap();
        assert!(confirmed.matches_candidate(candidate, 300_000));
        assert!(!confirmed.matches_candidate(candidate, 300_001));
        let policy = |address| (address == endpoint).then_some(47);
        assert_eq!(confirmed.recover(config, transport, now, policy), None);
        let warm = confirmed.bind(candidate, now, policy).unwrap();
        let stored = serde_json::to_vec(&warm).unwrap();
        let cold = serde_json::from_slice::<EndpointPin>(&stored).unwrap();
        for pin in [warm, cold] {
            assert_eq!(pin.recover(config, transport, now, policy), Some(endpoint));
            assert_eq!(pin.recover(config, transport, now, |_| None), None);
            assert_eq!(pin.recover(config, transport, now, |_| Some(48)), None);
            for changed in ["fixture", "example.net", "51820"] {
                assert_eq!(
                    pin.recover(
                        &config.replace(changed, "different"),
                        transport,
                        now,
                        policy
                    ),
                    None
                );
            }
            assert_eq!(
                pin.recover(config, TunnelTransport::AmneziaWg3, now, policy),
                None
            );
            for time in [
                EndpointTime {
                    boot_id: [8; 16],
                    ..now
                },
                EndpointTime {
                    boot_millis: 59_999,
                    ..now
                },
                EndpointTime {
                    boot_millis: 61_000,
                    ..now
                },
                EndpointTime {
                    wall_millis: 600_000,
                    ..now
                },
                EndpointTime {
                    wall_millis: 299_999,
                    ..now
                },
            ] {
                assert_eq!(pin.recover(config, transport, time, policy), None);
            }
        }
        assert!(candidate.confirm(endpoint, 599_001, now).is_none());
        assert!(candidate.confirm(endpoint, 299_000, now).is_none());
    }

    #[test]
    fn roaming_to_another_ip_or_port_does_not_confirm_the_configured_endpoint() {
        let endpoint = "[2001:db8::42]:51820".parse().unwrap();
        let now = EndpointTime {
            boot_id: [7; 16],
            boot_millis: 60_000,
            wall_millis: 599_000,
        };
        for transport in [TunnelTransport::WireGuard, TunnelTransport::AmneziaWg3] {
            let candidate = EndpointCandidate::new("same configured peer", transport, endpoint);
            assert!(candidate.confirm(endpoint, 599_000, now).is_some());
            for other in ["[2001:db8::43]:51820", "[2001:db8::42]:51821"] {
                assert!(candidate
                    .confirm(other.parse().unwrap(), 599_000, now)
                    .is_none());
            }
        }
    }

    #[test]
    fn a_released_pin_needs_another_exact_native_observation_before_rearming() {
        let endpoint = "192.0.2.42:51820".parse().unwrap();
        let config = "the same AWG profile";
        let transport = TunnelTransport::AmneziaWg3;
        let now = EndpointTime {
            boot_id: [7; 16],
            boot_millis: 60_000,
            wall_millis: 599_000,
        };
        let candidate = EndpointCandidate::new(config, transport, endpoint);
        let mut cached = candidate
            .confirm(endpoint, 300_000, now)
            .and_then(|pin| pin.bind(candidate, now, |_| Some(47)));
        assert_eq!(
            EndpointPin::record_observation(&mut cached, candidate, None, now),
            None
        );
        assert!(!cached.unwrap().is_authorized(candidate, now, |_| None));
        assert_eq!(
            cached
                .unwrap()
                .recover(config, transport, now, |_| Some(48)),
            None
        );
        let fresh_observation = Some((endpoint, 300_000));
        assert_eq!(
            EndpointPin::record_observation(&mut cached, candidate, fresh_observation, now),
            Some(false)
        );
        let rearmed = cached.unwrap().bind(candidate, now, |_| Some(48)).unwrap();
        assert_eq!(
            rearmed.recover(config, transport, now, |_| Some(48)),
            Some(endpoint)
        );
        assert_eq!(
            rearmed.recover(
                config,
                transport,
                EndpointTime {
                    boot_millis: 61_000,
                    ..now
                },
                |_| Some(48)
            ),
            None
        );
        let legacy = EndpointPin {
            version: 1,
            ..rearmed
        };
        assert_eq!(legacy.recover(config, transport, now, |_| Some(48)), None);
    }

    #[test]
    fn cold_start_uses_the_same_record_through_verified_wfp_replacements() {
        let endpoint = "192.0.2.42:51820".parse().unwrap();
        let config = "the same AWG profile";
        let transport = TunnelTransport::AmneziaWg3;
        let now = EndpointTime {
            boot_id: [7; 16],
            boot_millis: 60_000,
            wall_millis: 599_000,
        };
        let candidate = EndpointCandidate::new(config, transport, endpoint);
        let cached = candidate
            .confirm(endpoint, 300_000, now)
            .unwrap()
            .bind(candidate, now, |_| Some(47))
            .unwrap();
        let stored = serde_json::to_vec(&cached).unwrap();
        let read_protected = || serde_json::from_slice::<EndpointPin>(&stored).ok();
        let recover = |policy| {
            EndpointPin::select_authorized(None, read_protected, |pin| {
                pin.recover(config, transport, now, |_| policy)
            })
        };
        assert_eq!(recover(Some(47)), Some(endpoint));
        assert_eq!(recover(None), None);
        assert_eq!(recover(Some(48)), None);
        assert_eq!(
            read_protected().unwrap().recover(
                config,
                transport,
                EndpointTime {
                    boot_millis: 61_000,
                    ..now
                },
                |_| Some(47)
            ),
            None
        );
        let unbound = candidate.confirm(endpoint, 300_000, now);
        assert!(
            EndpointPin::select_authorized(unbound, read_protected, |pin| {
                pin.is_authorized(candidate, now, |_| Some(50))
                    .then_some(pin)
            })
            .is_none()
        );
    }
}
