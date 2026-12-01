use super::install::{
    open_tunnel_service, read_service_diagnostics, record_service_diagnostic,
    record_service_message, tunnel_config_path,
};
use super::killswitch::{self, Images, Link};
use super::routes::WindowsRouteManager;
use super::service::request_primitive;
use crate::{DefenderStatus, ServiceError, ServiceTunnelBackend, ServiceTunnelState};
use nelomai_client_tunnel::{
    detect_configuration_transport, DesktopTunnelOptions, Ipv4RoutePlan, KillSwitchAction,
    KillSwitchState, TunnelMetrics, TunnelTransport,
};
use nelomai_contracts::dispatcher::EnginePrimitive;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use windows_service::service::ServiceState;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};

const TUNNEL_INTERFACE_NAME: &str = "nelomai";

pub(crate) struct WindowsServiceBackend {
    routes: WindowsRouteManager,
    endpoint: Option<IpAddr>,
    transport: Option<TunnelTransport>,
    started_at_epoch_millis: Option<u64>,
    killswitch: Option<Images>,
    killswitch_policy: Option<(DesktopTunnelOptions, SocketAddr)>,
}

impl WindowsServiceBackend {
    pub(crate) fn new(killswitch: Option<Images>) -> Result<Self, ServiceError> {
        let mut routes = WindowsRouteManager::new()?;
        let tunnel_active = match open_tunnel_service()? {
            Some(service) => {
                service
                    .query_status()
                    .map_err(|error| {
                        ServiceError::Backend(format!("query tunnel service: {error}"))
                    })?
                    .current_state
                    != ServiceState::Stopped
            }
            None => false,
        };
        if !tunnel_active {
            routes.cleanup()?;
        }
        let endpoint = tunnel_active
            .then(|| tunnel_config_path().ok().and_then(read_endpoint_from_file))
            .flatten();
        let transport = tunnel_active
            .then(|| tunnel_config_path().ok().and_then(read_transport_from_file))
            .flatten();
        let started_at_epoch_millis = tunnel_active
            .then(|| {
                tunnel_config_path()
                    .ok()
                    .and_then(configuration_modified_epoch_millis)
            })
            .flatten();
        Ok(Self {
            routes,
            endpoint,
            transport,
            started_at_epoch_millis,
            killswitch,
            killswitch_policy: None,
        })
    }

    fn update_killswitch(&self, arm: bool, connected: bool) -> Result<(), ServiceError> {
        let images = self
            .killswitch
            .as_ref()
            .ok_or_else(killswitch::unavailable)?;
        let (options, peer) = self
            .killswitch_policy
            .as_ref()
            .ok_or_else(killswitch::unavailable)?;
        let transport = self.transport.ok_or_else(killswitch::unavailable)?;
        let mut bypasses = Ipv4RoutePlan::from_options(options)
            .map_err(|_| ServiceError::InvalidRequest)?
            .excluded_networks
            .into_iter()
            .map(ipnet::IpNet::V4)
            .collect::<Vec<_>>();
        let link = if connected {
            Some(interface_link(transport)?)
        } else {
            None
        };
        if options.exclude_local_networks {
            bypasses.extend(
                super::member_physical::capture(&[])
                    .map_err(killswitch::service_error)?
                    .lan_prefixes(),
            );
        }
        let bypasses = ipnet::IpNet::aggregate(&bypasses);
        killswitch::replace(
            images,
            link,
            &bypasses,
            &[*peer],
            // WireGuardNT creates a kernel UDP socket. The AWG userspace
            // transport can additionally be fenced to the service image.
            (transport == TunnelTransport::AmneziaWg3).then_some(images.engine()),
            arm,
        )
        .map_err(killswitch::service_error)
    }

    fn protected_endpoint(&self) -> Option<IpAddr> {
        (self.transport == Some(TunnelTransport::AmneziaWg3))
            .then_some(self.endpoint)
            .flatten()
    }
}

fn verify_blocked_split_ready(routes: &WindowsRouteManager) -> Result<(), ServiceError> {
    if routes.has_routes() {
        return Err(ServiceError::Backend(
            "desktop_killswitch_split_busy".into(),
        ));
    }
    if let Some(service) = open_tunnel_service()? {
        let state = service
            .query_status()
            .map_err(|error| ServiceError::Backend(format!("query tunnel service: {error}")))?;
        if state.current_state != ServiceState::Stopped {
            return Err(ServiceError::Backend(
                "desktop_killswitch_split_busy".into(),
            ));
        }
    }
    Ok(())
}

pub(super) fn update_blocked_split_without_engine(
    options: &DesktopTunnelOptions,
) -> Result<KillSwitchState, ServiceError> {
    verify_blocked_split_ready(&WindowsRouteManager::new()?)?;
    killswitch::update_blocked_split(options)
}

impl ServiceTunnelBackend for WindowsServiceBackend {
    fn supports_blocked_split_refresh(&self) -> bool {
        self.killswitch.is_some()
    }

    fn update_blocked_split(
        &mut self,
        options: DesktopTunnelOptions,
    ) -> Result<KillSwitchState, ServiceError> {
        if !self.supports_blocked_split_refresh() {
            return Err(ServiceError::Backend(
                "desktop_killswitch_unsupported".into(),
            ));
        }
        verify_blocked_split_ready(&self.routes)?;
        killswitch::update_blocked_split(&options)
    }

    fn supports_killswitch(&self) -> bool {
        self.killswitch.is_some()
    }

    fn killswitch(&mut self, action: KillSwitchAction) -> Result<KillSwitchState, ServiceError> {
        match action {
            KillSwitchAction::Status => killswitch::status().map_err(killswitch::service_error),
            KillSwitchAction::Release => killswitch::release().map_err(killswitch::service_error),
            KillSwitchAction::Arm => {
                if self.status()? != ServiceTunnelState::Running {
                    return Err(killswitch::unavailable());
                }
                self.update_killswitch(true, true)?;
                Ok(KillSwitchState::Enforced)
            }
        }
    }

    fn start(
        &mut self,
        configuration: &str,
        options: &DesktopTunnelOptions,
        transport: TunnelTransport,
    ) -> Result<ServiceTunnelState, ServiceError> {
        self.stop()?;
        let peer = resolve_socket_endpoint(configuration);
        let endpoint = peer.map(|peer| peer.ip());
        if transport == TunnelTransport::AmneziaWg3 && !matches!(endpoint, Some(IpAddr::V4(_))) {
            return Err(ServiceError::Backend(
                "endpoint_route_unavailable".to_string(),
            ));
        }
        let pinned_configuration = if transport == TunnelTransport::AmneziaWg3 {
            Some(pin_configuration_endpoint(
                configuration,
                endpoint.expect("validated IPv4 AmneziaWG endpoint"),
            )?)
        } else {
            None
        };
        self.endpoint = endpoint;
        self.transport = Some(transport);
        self.started_at_epoch_millis = None;
        self.killswitch_policy = peer.map(|peer| (options.clone(), peer));
        let retain_killswitch = self.killswitch.is_some()
            && killswitch::present().map_err(killswitch::service_error)?;
        if retain_killswitch {
            self.update_killswitch(false, false)?;
        }
        let configuration = pinned_configuration
            .as_ref()
            .map_or(configuration, |value| value.as_str());
        let protected_endpoint = self.protected_endpoint();
        let started_at_epoch_millis = unix_now_epoch_millis();
        if let Err(error) = self.routes.apply(options, protected_endpoint) {
            self.endpoint = None;
            self.transport = None;
            self.started_at_epoch_millis = None;
            let _ = self.routes.cleanup();
            return Err(error);
        }
        self.started_at_epoch_millis = Some(started_at_epoch_millis);
        let result = (|| {
            let config_path = tunnel_config_path()?;
            write_configuration_atomically(&config_path, configuration)?;
            request_primitive(match transport {
                TunnelTransport::WireGuard => EnginePrimitive::StartWireguard,
                TunnelTransport::AmneziaWg3 => EnginePrimitive::StartAmneziawg,
            })?;
            self.routes
                .verify_protected_endpoint(self.protected_endpoint())?;
            if retain_killswitch {
                self.update_killswitch(false, true)?;
            }
            Ok::<_, ServiceError>(())
        })();
        if let Err(error) = result {
            record_service_diagnostic("tunnel start failed", &error);
            self.endpoint = None;
            self.transport = None;
            self.started_at_epoch_millis = None;
            let config_path = tunnel_config_path().ok();
            let _ = request_primitive(EnginePrimitive::StopServices);
            if let Some(config_path) = config_path {
                let _ = fs::remove_file(config_path);
            }
            let _ = self.routes.cleanup();
            return Err(error);
        }
        record_service_message(
            "tunnel started",
            match transport {
                TunnelTransport::WireGuard => "transport=wireguard endpoint_route=native",
                TunnelTransport::AmneziaWg3 => "transport=amneziawg_3 endpoint_route=verified",
            },
        );
        Ok(ServiceTunnelState::Running)
    }

    fn stop(&mut self) -> Result<ServiceTunnelState, ServiceError> {
        self.endpoint = None;
        self.transport = None;
        self.started_at_epoch_millis = None;
        self.killswitch_policy = None;
        let mut first_error = request_primitive(EnginePrimitive::StopServices).err();
        match tunnel_config_path() {
            Ok(path) => {
                if let Err(error) = fs::remove_file(path) {
                    if error.kind() != std::io::ErrorKind::NotFound {
                        first_error.get_or_insert_with(|| {
                            ServiceError::Backend(format!("remove tunnel config: {error}"))
                        });
                    }
                }
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
        if let Err(error) = self.routes.cleanup() {
            first_error.get_or_insert(error);
        }
        first_error.map_or(Ok(ServiceTunnelState::Stopped), Err)
    }

    fn status(&mut self) -> Result<ServiceTunnelState, ServiceError> {
        let Some(service) = open_tunnel_service()? else {
            return Ok(if self.routes.has_routes() {
                ServiceTunnelState::Failed
            } else {
                ServiceTunnelState::Stopped
            });
        };
        let status = service
            .query_status()
            .map_err(|error| ServiceError::Backend(format!("query tunnel service: {error}")))?;
        let state = match status.current_state {
            ServiceState::Stopped if self.routes.has_routes() => ServiceTunnelState::Failed,
            ServiceState::Stopped => ServiceTunnelState::Stopped,
            ServiceState::StartPending => ServiceTunnelState::Starting,
            ServiceState::Running => ServiceTunnelState::Running,
            ServiceState::StopPending => ServiceTunnelState::Stopping,
            _ => ServiceTunnelState::Failed,
        };
        if state == ServiceTunnelState::Running {
            if let Err(error) = self
                .routes
                .verify_protected_endpoint(self.protected_endpoint())
            {
                record_service_diagnostic("unsafe endpoint route detected", &error);
                let _ = self.stop();
                return Ok(ServiceTunnelState::Failed);
            }
        }
        Ok(state)
    }

    fn physical_network_fingerprint(&self) -> Result<String, ServiceError> {
        self.routes.physical_network_fingerprint()
    }

    fn metrics(&mut self, probe: bool) -> Result<TunnelMetrics, ServiceError> {
        if let Err(error) = self
            .routes
            .verify_protected_endpoint(self.protected_endpoint())
        {
            record_service_diagnostic("unsafe endpoint route detected", &error);
            let _ = self.stop();
            return Err(error);
        }
        let transport = self
            .transport
            .ok_or_else(|| ServiceError::Backend("tunnel_not_running".to_string()))?;
        let (received_bytes, sent_bytes) = interface_counters(transport)?;
        let latest_handshake_epoch_millis = (transport == TunnelTransport::AmneziaWg3)
            .then(super::ringlogger::latest_amneziawg_handshake_epoch_millis)
            .transpose()
            .ok()
            .flatten()
            .flatten()
            .filter(|handshake| {
                self.started_at_epoch_millis
                    .is_none_or(|started_at| *handshake >= started_at)
            });
        Ok(TunnelMetrics {
            received_bytes,
            sent_bytes,
            latest_handshake_epoch_millis,
            probe_target: probe
                .then_some(self.endpoint)
                .flatten()
                .map(|target| target.to_string()),
        })
    }

    fn diagnostics(&mut self) -> Result<String, ServiceError> {
        let service = read_service_diagnostics()?;
        let ringlogger = match super::ringlogger::read_amneziawg_ringlogger() {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => format!("ringlogger_unavailable: {error}"),
        };
        let service = tail_utf8(&service, 24 * 1024);
        let prefix = format!("[nelomai.service]\n{service}\n[amneziawg.ringlogger]\n");
        let ringlogger = tail_utf8(&ringlogger, (64_usize * 1024).saturating_sub(prefix.len()));
        Ok(format!("{prefix}{ringlogger}"))
    }

    fn defender_status(&mut self) -> Result<DefenderStatus, ServiceError> {
        Ok(super::defender::exclusion_status(None))
    }

    fn rebind_udp(&mut self) -> Result<ServiceTunnelState, ServiceError> {
        if self.transport != Some(TunnelTransport::AmneziaWg3) {
            return Err(ServiceError::Backend("udp_rebind_unsupported".to_string()));
        }
        let result = (|| {
            let started_at_epoch_millis = unix_now_epoch_millis();
            request_primitive(EnginePrimitive::RebindService)?;
            self.started_at_epoch_millis = Some(started_at_epoch_millis);
            self.routes
                .verify_protected_endpoint(self.protected_endpoint())?;
            if self.killswitch.is_some()
                && killswitch::present().map_err(killswitch::service_error)?
            {
                self.update_killswitch(false, true)?;
            }
            Ok::<_, ServiceError>(())
        })();
        if let Err(error) = result {
            record_service_diagnostic("tunnel UDP rebind failed", &error);
            return Err(ServiceError::Backend("udp_rebind_failed".to_string()));
        }
        record_service_message("tunnel UDP rebound", "transport=amneziawg_3");
        Ok(ServiceTunnelState::Running)
    }
}

fn tail_utf8(value: &str, maximum: usize) -> &str {
    if value.len() <= maximum {
        return value;
    }
    let mut start = value.len() - maximum;
    while start < value.len() && !value.is_char_boundary(start) {
        start += 1;
    }
    &value[start..]
}

fn read_endpoint_from_file(path: std::path::PathBuf) -> Option<IpAddr> {
    let configuration = zeroize::Zeroizing::new(fs::read_to_string(path).ok()?);
    resolve_endpoint(&configuration)
}

fn read_transport_from_file(path: std::path::PathBuf) -> Option<TunnelTransport> {
    let configuration = zeroize::Zeroizing::new(fs::read_to_string(path).ok()?);
    Some(detect_configuration_transport(&configuration))
}

fn configuration_modified_epoch_millis(path: std::path::PathBuf) -> Option<u64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

fn unix_now_epoch_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or_default()
}

pub(crate) fn resolve_endpoint(configuration: &str) -> Option<IpAddr> {
    resolve_socket_endpoint(configuration).map(|endpoint| endpoint.ip())
}

fn resolve_socket_endpoint(configuration: &str) -> Option<SocketAddr> {
    let value = configuration.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case("Endpoint")
            .then(|| value.trim())
    })?;
    if let Ok(endpoint) = value.parse::<std::net::SocketAddr>() {
        return Some(endpoint);
    }
    let (host, port) = value.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    let endpoints = (host.trim_matches(['[', ']']), port)
        .to_socket_addrs()
        .ok()?
        .collect::<Vec<_>>();
    endpoints
        .iter()
        .find(|endpoint| endpoint.is_ipv4())
        .or_else(|| endpoints.first())
        .copied()
}

fn pin_configuration_endpoint(
    configuration: &str,
    endpoint: IpAddr,
) -> Result<zeroize::Zeroizing<String>, ServiceError> {
    let IpAddr::V4(endpoint) = endpoint else {
        return Err(ServiceError::Backend(
            "endpoint_route_unavailable".to_string(),
        ));
    };
    let mut output = zeroize::Zeroizing::new(String::with_capacity(configuration.len()));
    let mut replacements = 0_u8;
    for segment in configuration.split_inclusive('\n') {
        let (line_with_optional_cr, newline) = segment
            .strip_suffix('\n')
            .map_or((segment, ""), |line| (line, "\n"));
        let (line, carriage_return) = line_with_optional_cr
            .strip_suffix('\r')
            .map_or((line_with_optional_cr, ""), |line| (line, "\r"));
        let Some((key, value)) = line.split_once('=') else {
            output.push_str(line);
            output.push_str(carriage_return);
            output.push_str(newline);
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("Endpoint") {
            output.push_str(line);
            output.push_str(carriage_return);
            output.push_str(newline);
            continue;
        }
        let (_, port) = value
            .trim()
            .rsplit_once(':')
            .ok_or_else(|| ServiceError::Backend("endpoint_route_unavailable".to_string()))?;
        let port = port
            .parse::<u16>()
            .map_err(|_| ServiceError::Backend("endpoint_route_unavailable".to_string()))?;
        replacements = replacements.saturating_add(1);
        output.push_str("Endpoint = ");
        output.push_str(&endpoint.to_string());
        output.push(':');
        output.push_str(&port.to_string());
        output.push_str(carriage_return);
        output.push_str(newline);
    }
    if replacements != 1 {
        return Err(ServiceError::Backend(
            "endpoint_route_unavailable".to_string(),
        ));
    }
    Ok(output)
}

fn interface_link(transport: TunnelTransport) -> Result<Link, ServiceError> {
    let interface_name = match transport {
        TunnelTransport::WireGuard => TUNNEL_INTERFACE_NAME,
        TunnelTransport::AmneziaWg3 => crate::AMNEZIAWG_TUNNEL_SERVICE_NAME,
    };
    let mut table = std::ptr::null_mut::<MIB_IF_TABLE2>();
    let result = unsafe { GetIfTable2(&mut table) };
    if result != NO_ERROR || table.is_null() {
        return Err(killswitch::unavailable());
    }
    let link = unsafe {
        let entries =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let mut rows = entries
            .iter()
            .filter(|row| wide_string(&row.Alias).eq_ignore_ascii_case(interface_name));
        let first = rows.next().map(|row| Link {
            luid: row.InterfaceLuid.Value,
            index: row.InterfaceIndex,
        });
        first.filter(|_| rows.next().is_none())
    };
    unsafe { FreeMibTable(table.cast()) };
    link.ok_or_else(killswitch::unavailable)
}

fn interface_counters(transport: TunnelTransport) -> Result<(u64, u64), ServiceError> {
    let interface_name = match transport {
        TunnelTransport::WireGuard => TUNNEL_INTERFACE_NAME,
        TunnelTransport::AmneziaWg3 => crate::AMNEZIAWG_TUNNEL_SERVICE_NAME,
    };
    let mut table = std::ptr::null_mut::<MIB_IF_TABLE2>();
    let result = unsafe { GetIfTable2(&mut table) };
    if result != NO_ERROR || table.is_null() {
        return Err(ServiceError::Backend(format!(
            "read tunnel interface table: {result}"
        )));
    }
    let counters = unsafe {
        let entries =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        entries
            .iter()
            .find(|entry| wide_string(&entry.Alias).eq_ignore_ascii_case(interface_name))
            .map(|entry| (entry.InOctets, entry.OutOctets))
    };
    unsafe { FreeMibTable(table.cast()) };
    counters.ok_or_else(|| ServiceError::Backend("tunnel interface not found".to_string()))
}

fn wide_string(value: &[u16]) -> String {
    let length = value
        .iter()
        .position(|character| *character == 0)
        .unwrap_or(value.len());
    String::from_utf16_lossy(&value[..length])
}

fn write_configuration_atomically(path: &Path, configuration: &str) -> Result<(), ServiceError> {
    let temporary = path.with_extension("conf.new");
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&temporary)
        .map_err(|error| ServiceError::Backend(format!("create tunnel config: {error}")))?;
    file.write_all(configuration.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|error| ServiceError::Backend(format!("write tunnel config: {error}")))?;
    if path.exists() {
        fs::remove_file(path)
            .map_err(|error| ServiceError::Backend(format!("replace tunnel config: {error}")))?;
    }
    fs::rename(&temporary, path)
        .map_err(|error| ServiceError::Backend(format!("activate tunnel config: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn pins_a_hostname_endpoint_to_the_protected_ipv4_address() {
        let configuration = "[Interface]\r\nPrivateKey = secret\r\n[Peer]\r\nEndpoint = 5a.nelomai.ru:51820\r\nAllowedIPs = 0.0.0.0/0\r\n";
        let pinned =
            pin_configuration_endpoint(configuration, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
                .unwrap();

        assert!(pinned.contains("Endpoint = 203.0.113.7:51820\r\n"));
        assert!(!pinned.contains("5a.nelomai.ru"));
        assert!(pinned.contains("PrivateKey = secret"));
    }

    #[test]
    fn rejects_multiple_endpoints_that_cannot_all_be_route_protected() {
        let configuration = "[Peer]\nEndpoint = one.example:1\n[Peer]\nEndpoint = two.example:2\n";
        let error =
            pin_configuration_endpoint(configuration, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
                .unwrap_err();

        assert_eq!(error.code(), "endpoint_route_unavailable");
    }
}
