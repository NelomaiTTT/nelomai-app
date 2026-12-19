use crate::DesktopTunnelOptions;
use ipnet::{IpNet, Ipv4Net};
use std::{collections::BTreeSet, fmt};
use thiserror::Error;

const MAX_ROUTES: usize = 16_384;

/// Direct destinations that may stay open while two routing policies overlap.
pub fn intersect_route_prefixes(
    previous: impl IntoIterator<Item = IpNet>,
    requested: impl IntoIterator<Item = IpNet>,
) -> Vec<IpNet> {
    let previous: BTreeSet<_> = previous.into_iter().collect();
    let requested: BTreeSet<_> = requested.into_iter().collect();
    let mut retained = Vec::new();
    for (from, against) in [(&previous, &requested), (&requested, &previous)] {
        for &network in from {
            if std::iter::successors(Some(network), IpNet::supernet)
                .any(|ancestor| against.contains(&ancestor))
            {
                retained.push(network);
            }
        }
    }
    IpNet::aggregate(&retained)
}

#[test]
fn intersection_keeps_only_destinations_direct_in_both_policies() {
    let old = ["10.0.0.0/8", "192.0.2.0/28", "fd00::/8"].map(|net| net.parse().unwrap());
    let new = [
        "10.1.0.0/16",
        "192.0.2.0/24",
        "2001:db8::/32",
        "203.0.113.0/24",
    ]
    .map(|net| net.parse().unwrap());
    assert_eq!(
        intersect_route_prefixes(old, new),
        ["10.1.0.0/16", "192.0.2.0/28"].map(|net| net.parse::<IpNet>().unwrap())
    );
}

#[derive(Clone, PartialEq, Eq)]
pub struct Ipv4RoutePlan {
    pub policy_hash: Option<String>,
    pub excluded_networks: Vec<Ipv4Net>,
    pub exclude_local_networks: bool,
}

impl Ipv4RoutePlan {
    pub fn from_options(options: &DesktopTunnelOptions) -> Result<Self, RoutePlanError> {
        options
            .validate()
            .map_err(|error| RoutePlanError::InvalidOptions(error.stable_code()))?;
        let networks = options
            .excluded_ipv4_cidrs
            .iter()
            .map(|value| {
                value
                    .parse::<Ipv4Net>()
                    .map_err(|_| RoutePlanError::InvalidNetwork)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            policy_hash: options.policy_hash.clone(),
            excluded_networks: compact(networks)?,
            exclude_local_networks: options.exclude_local_networks,
        })
    }

    /// Preflight the expanded dual-stack Unix desktop full-tunnel plan,
    /// including the platform's built-in exclusions. The helper also checks
    /// the exact plan with live routes and endpoints.
    pub fn validate_unix_route_budget(
        &self,
        preserve_macos_scoped_defaults: bool,
    ) -> Result<(), RoutePlanError> {
        use crate::redundancy::route_plan::{
            macos_scoped_default_exclusions, tunnel_destinations, UNIX_DATA_ROUTE_LIMIT,
        };
        // Either peer can have an IPv6 endpoint. Subtracting one host can
        // split one CIDR into up to 128 siblings (a net increase of at most
        // 127). Leave space for both peers before replacing a running plan.
        const PEER_ENDPOINT_HEADROOM: usize = 2 * (128 - 1);

        let mut excluded = self
            .excluded_networks
            .iter()
            .copied()
            .map(IpNet::V4)
            .collect::<Vec<_>>();
        if preserve_macos_scoped_defaults {
            excluded.extend(macos_scoped_default_exclusions());
        }
        let full = ["0.0.0.0/0", "::/0"].map(|s| s.parse().expect("fixed default prefix"));
        let destinations =
            tunnel_destinations(&full, &excluded).map_err(|_| RoutePlanError::TooLarge)?;
        if destinations.len() + PEER_ENDPOINT_HEADROOM > UNIX_DATA_ROUTE_LIMIT {
            return Err(RoutePlanError::TooLarge);
        }
        Ok(())
    }

    pub fn active(&self) -> bool {
        self.policy_hash.is_some()
    }
}

impl fmt::Debug for Ipv4RoutePlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ipv4RoutePlan")
            .field("policy_hash_present", &self.policy_hash.is_some())
            .field("excluded_networks_count", &self.excluded_networks.len())
            .field("exclude_local_networks", &self.exclude_local_networks)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RoutePlanError {
    #[error("invalid desktop tunnel options: {0}")]
    InvalidOptions(&'static str),
    #[error("invalid IPv4 route")]
    InvalidNetwork,
    #[error("route plan is too large")]
    TooLarge,
}

impl RoutePlanError {
    pub fn stable_code(self) -> &'static str {
        match self {
            Self::InvalidOptions(code) => code,
            Self::InvalidNetwork => "split_tunnel_invalid_ipv4_cidr",
            Self::TooLarge => "route_plan_too_large",
        }
    }
}

fn compact(mut networks: Vec<Ipv4Net>) -> Result<Vec<Ipv4Net>, RoutePlanError> {
    if networks.len() > MAX_ROUTES {
        return Err(RoutePlanError::TooLarge);
    }
    networks.sort_unstable();
    networks.dedup();
    let networks = Ipv4Net::aggregate(&networks);
    if networks.len() > MAX_ROUTES {
        return Err(RoutePlanError::TooLarge);
    }
    Ok(networks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_plan_compacts_covered_and_adjacent_networks() {
        let plan = Ipv4RoutePlan::from_options(&DesktopTunnelOptions {
            protect_start: false,
            excluded_ipv4_cidrs: vec![
                "10.0.0.0/9".to_string(),
                "10.128.0.0/9".to_string(),
                "10.1.0.0/16".to_string(),
                "203.0.113.0/24".to_string(),
            ],
            exclude_local_networks: true,
            policy_hash: Some("sha256:test".to_string()),
        })
        .unwrap();

        assert_eq!(
            plan.excluded_networks,
            vec![
                "10.0.0.0/8".parse().unwrap(),
                "203.0.113.0/24".parse().unwrap()
            ]
        );
    }

    #[test]
    fn inactive_options_produce_no_complement() {
        let plan = Ipv4RoutePlan::from_options(&DesktopTunnelOptions::default()).unwrap();
        assert!(!plan.active());
        assert!(plan.excluded_networks.is_empty());
    }
}
