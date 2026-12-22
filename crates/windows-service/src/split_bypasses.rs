use crate::ServiceError;
use ipnet::IpNet;
use nelomai_client_tunnel::{intersect_route_prefixes, DesktopTunnelOptions, Ipv4RoutePlan};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct LanScope {
    pub(crate) prefix: IpNet,
    pub(crate) luid: u64,
    pub(crate) index: u32,
    pub(crate) compartment: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Bypasses {
    pub(crate) explicit: Vec<IpNet>,
    pub(crate) lan: Vec<LanScope>,
    pub(crate) automatic_lan: bool,
}

impl Bypasses {
    pub(crate) fn explicit(prefixes: &[IpNet]) -> Self {
        Self {
            explicit: IpNet::aggregate(&prefixes.to_vec()),
            ..Self::default()
        }
    }

    pub(crate) fn restricted_to(&self, next: &Self) -> Self {
        fn group(lan: &[LanScope]) -> BTreeMap<(u64, u32, u32), Vec<IpNet>> {
            let mut grouped: BTreeMap<_, Vec<_>> = BTreeMap::new();
            for scope in lan {
                grouped
                    .entry((scope.luid, scope.index, scope.compartment))
                    .or_default()
                    .push(scope.prefix);
            }
            grouped
        }

        let next_lan = group(&next.lan);
        let mut lan: Vec<_> = group(&self.lan)
            .into_iter()
            .filter_map(|((luid, index, compartment), prefixes)| {
                let eligible = next_lan.get(&(luid, index, compartment))?;
                Some(
                    intersect_route_prefixes(prefixes, eligible.iter().copied())
                        .into_iter()
                        .map(move |prefix| LanScope {
                            prefix,
                            luid,
                            index,
                            compartment,
                        }),
                )
            })
            .flatten()
            .collect();
        lan.sort_unstable();
        Self {
            explicit: intersect_route_prefixes(
                self.explicit.iter().copied(),
                next.explicit.iter().copied(),
            ),
            lan,
            // A notifier must not widen a transaction's restricted scope.
            automatic_lan: false,
        }
    }
}

pub(crate) fn resolve(
    options: &DesktopTunnelOptions,
    read_lan: impl FnOnce() -> Result<Vec<LanScope>, ServiceError>,
) -> Result<Bypasses, ServiceError> {
    let plan = Ipv4RoutePlan::from_options(options).map_err(|_| ServiceError::InvalidRequest)?;
    let explicit = plan
        .excluded_networks
        .into_iter()
        .map(IpNet::V4)
        .collect::<Vec<_>>();
    let mut bypasses = Bypasses::explicit(&explicit);
    bypasses.automatic_lan = plan.exclude_local_networks;
    if bypasses.automatic_lan {
        bypasses.lan = read_lan()?;
        bypasses.lan.sort_unstable();
        bypasses.lan.dedup();
    }
    Ok(bypasses)
}

pub(crate) fn for_rollback(
    options: &DesktopTunnelOptions,
    previous: &Bypasses,
    read_lan: impl FnOnce() -> Result<Vec<LanScope>, ServiceError>,
) -> Result<Bypasses, ServiceError> {
    // The route owner verifies explicit bypasses separately. A failed LAN
    // census contributes no automatic permits to the restored guard.
    let current = resolve(options, || Ok(read_lan().unwrap_or_default()))?;
    let mut restored = previous.restricted_to(&current);
    restored.automatic_lan = previous.automatic_lan && current.automatic_lan;
    Ok(restored)
}

/// A notification between the broker wakeup and actual discovery is already
/// covered by a fresh scan. Never publish a sample that raced another change.
pub(crate) fn watched_lan_scopes(
    mut begin: impl FnMut(),
    mut read: impl FnMut() -> std::io::Result<Vec<LanScope>>,
    mut changed: impl FnMut() -> bool,
) -> std::io::Result<Vec<LanScope>> {
    begin();
    let first = read();
    if !changed() {
        return first;
    }
    // A VPN adapter can disappear halfway through a census. Make one
    // fresh, independent observation before falling back to an empty LAN
    // policy. Keep the existing final WFP route verification in either case.
    begin();
    let second = read()?;
    if changed() {
        return Err(std::io::Error::other("LAN route changed during readback"));
    }
    Ok(second)
}

#[cfg(windows)]
pub(crate) fn live_lan_scopes() -> std::io::Result<Vec<LanScope>> {
    use crate::windows::member_physical::{capture, connected_lan_paths};
    use windows_sys::Win32::NetworkManagement::IpHelper::GetCurrentThreadCompartmentId;

    let compartment = unsafe { GetCurrentThreadCompartmentId() };
    if compartment == 0 {
        return Err(std::io::Error::other("LAN routing compartment unavailable"));
    }
    let physical = capture(&[])?;
    let mut scopes: Vec<_> = connected_lan_paths(&physical)?
        .into_iter()
        .map(|path| LanScope {
            prefix: path.prefix,
            luid: path.interface.luid,
            index: path.interface.index,
            compartment,
        })
        .collect();
    scopes.sort_unstable();
    scopes.dedup();
    Ok(scopes)
}

#[cfg(windows)]
pub(crate) fn verify_live_lan(scopes: &[LanScope]) -> std::io::Result<()> {
    if scopes.is_empty() {
        return Ok(());
    }
    let planned = Bypasses {
        lan: scopes.to_vec(),
        ..Bypasses::default()
    };
    let observed = Bypasses {
        lan: live_lan_scopes()?,
        ..Bypasses::default()
    };
    if planned.restricted_to(&observed).lan != scopes {
        return Err(std::io::Error::other(
            "LAN egress changed before firewall commit",
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn resolve_windows(options: &DesktopTunnelOptions) -> Result<Bypasses, ServiceError> {
    resolve(options, read_windows_lan)
}

#[cfg(windows)]
pub(crate) fn rollback_windows(
    options: &DesktopTunnelOptions,
    previous: &Bypasses,
) -> Result<Bypasses, ServiceError> {
    for_rollback(options, previous, read_windows_lan)
}

#[cfg(windows)]
fn read_windows_lan() -> Result<Vec<LanScope>, ServiceError> {
    live_lan_scopes().map_err(|_| ServiceError::Backend("desktop_killswitch_unconfirmed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn previous_options() -> DesktopTunnelOptions {
        DesktopTunnelOptions {
            protect_start: false,
            excluded_ipv4_cidrs: vec!["192.0.2.0/25".into(), "198.51.100.0/24".into()],
            exclude_local_networks: true,
            policy_hash: Some("previous".into()),
        }
    }

    #[test]
    fn rollback_restores_previously_permitted_explicit_prefixes_if_lan_read_fails() {
        let previous = Bypasses {
            explicit: vec!["192.0.2.0/24".parse().unwrap()],
            lan: vec![lan("10.0.0.0/24", 1), lan("fd00::/64", 1)],
            automatic_lan: true,
        };
        let failed_read = || Err(ServiceError::Backend("lan_scan_failed".into()));
        assert!(resolve(&previous_options(), failed_read).is_err());
        assert_eq!(
            for_rollback(&previous_options(), &previous, failed_read).unwrap(),
            Bypasses {
                explicit: vec!["192.0.2.0/25".parse().unwrap()],
                lan: Vec::new(),
                automatic_lan: true
            }
        );
    }

    #[test]
    fn rollback_restores_only_previously_permitted_lan_prefixes_with_fresh_proof() {
        let previous = Bypasses {
            explicit: vec!["192.0.2.0/24".parse().unwrap()],
            lan: vec![lan("10.0.0.0/24", 1), lan("fd00::/64", 1)],
            automatic_lan: true,
        };
        let current_lan = vec![
            lan("10.0.0.128/25", 1),
            lan("10.0.0.0/25", 2),
            lan("fd01::/64", 1),
        ];
        assert_eq!(
            for_rollback(&previous_options(), &previous, || Ok(current_lan)).unwrap(),
            Bypasses {
                explicit: vec!["192.0.2.0/25".parse().unwrap()],
                lan: vec![lan("10.0.0.128/25", 1)],
                automatic_lan: true
            }
        );
    }

    #[test]
    fn watched_lan_discards_changed_scans_and_bounds_retries() {
        use std::cell::Cell;
        let scans = Cell::new(0);
        let sample = |changes: usize, failure: bool| {
            scans.set(0);
            watched_lan_scopes(
                || scans.set(scans.get() + 1),
                || {
                    if failure {
                        Err(std::io::Error::other("table unavailable"))
                    } else {
                        Ok(vec![lan("192.168.10.0/24", scans.get() as u32)])
                    }
                },
                || scans.get() <= changes,
            )
        };
        assert_eq!(sample(0, false).unwrap()[0].index, 1);
        assert_eq!(sample(1, false).unwrap()[0].index, 2);
        assert!(sample(10, false).is_err());
        assert_eq!(scans.get(), 2);
        assert!(sample(0, true).is_err());
        assert_eq!(scans.get(), 1);
        assert!(sample(1, true).is_err());
        assert_eq!(scans.get(), 2);
    }

    fn lan(prefix: &str, index: u32) -> LanScope {
        LanScope {
            prefix: prefix.parse().unwrap(),
            index,
            luid: u64::from(index),
            compartment: 1,
        }
    }
}
