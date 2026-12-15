//! Candidate HTTPS checks only. Android's AF_UNSPEC lookup can wait for
//! an unanswered AAAA even after the resolver has an A record.
use super::{panel_http_client_builder, ProbeFailureCode, Response, Url};
use futures_util::future::{select, Either};
use std::ffi::CString;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

type Outcome<T> = Result<T, ProbeFailureCode>;

fn lookup(host: &str, family: libc::c_int) -> io::Result<Vec<SocketAddr>> {
    let name = CString::new(host)?;
    let mut list = std::ptr::null_mut();
    let mut addresses = Vec::new();
    // SAFETY: addrinfo accepts zeroed hints. The system owns the returned
    // list until freeaddrinfo. Copy only matching sockaddr values, without
    // retaining any pointer across the blocking task boundary.
    unsafe {
        let mut hints: libc::addrinfo = std::mem::zeroed();
        hints.ai_family = family;
        hints.ai_socktype = libc::SOCK_STREAM;
        if libc::getaddrinfo(name.as_ptr(), std::ptr::null(), &hints, &mut list) != 0
            || list.is_null()
        {
            return Err(io::Error::other("candidate DNS failed"));
        }
        let mut ptr = list;
        while let Some(entry) = ptr.as_ref() {
            ptr = entry.ai_next;
            if entry.ai_addr.is_null() || entry.ai_family != family {
                continue;
            }
            let len = entry.ai_addrlen as usize;
            if family == libc::AF_INET && len >= std::mem::size_of::<libc::sockaddr_in>() {
                let v4 = &*entry.ai_addr.cast::<libc::sockaddr_in>();
                addresses.push(SocketAddr::from((
                    Ipv4Addr::from(v4.sin_addr.s_addr.to_ne_bytes()),
                    0,
                )));
            } else if family == libc::AF_INET6 && len >= std::mem::size_of::<libc::sockaddr_in6>() {
                let v6 = &*entry.ai_addr.cast::<libc::sockaddr_in6>();
                addresses.push(SocketAddr::from((Ipv6Addr::from(v6.sin6_addr.s6_addr), 0)));
            }
        }
        libc::freeaddrinfo(list);
    }
    if addresses.is_empty() {
        return Err(io::Error::other("no candidate address"));
    }
    Ok(addresses)
}

async fn attempt(url: &Url, host: &str, family: libc::c_int) -> Outcome<Response> {
    let name = host.to_owned();
    let addrs = crate::blocking::read(move || lookup(&name, family))
        .await
        .map_err(|_| ProbeFailureCode::NetworkError)?;
    // Override only address resolution. Keep the original URL, port, SNI
    // and certificate verification, including on the fallback path.
    let response = panel_http_client_builder()
        .resolve_to_addrs(host, &addrs)
        .build()
        .map_err(|_| ProbeFailureCode::NetworkError)?
        .get(url.clone())
        .header(reqwest::header::CACHE_CONTROL, "no-cache")
        .send()
        .await
        .map_err(|_| ProbeFailureCode::NetworkError)?;
    if !response.status().is_success() {
        return Err(ProbeFailureCode::HttpError);
    }
    Ok(response)
}

async fn first_success<T>(
    ipv4: impl Future<Output = Outcome<T>>,
    ipv6: impl Future<Output = Outcome<T>>,
) -> Outcome<T> {
    tokio::time::timeout(Duration::from_secs(3), async {
        futures_util::pin_mut!(ipv4, ipv6);
        // Give IPv4 a short head start. A failed family never cancels a
        // working alternative, and neither gets a fresh three-second budget.
        let error = match tokio::time::timeout(Duration::from_millis(250), &mut ipv4).await {
            Ok(Ok(value)) => return Ok(value),
            Ok(Err(err)) => (err, ipv6.await),
            Err(_) => match select(ipv4, ipv6).await {
                Either::Left((Ok(value), _)) | Either::Right((Ok(value), _)) => return Ok(value),
                Either::Left((Err(err), other)) => (err, other.await),
                Either::Right((Err(err), other)) => (err, other.await),
            },
        };
        match error {
            (ProbeFailureCode::HttpError, Err(_)) => Err(ProbeFailureCode::HttpError),
            (_, result) => result,
        }
    })
    .await
    .unwrap_or(Err(ProbeFailureCode::Timeout))
}

pub(super) fn split_dns_host(endpoint: &Url) -> Option<&str> {
    // The ordinary HTTP client retains the panel's secondary DNS name and
    // static fallback. Only other domains need separate address-family probes.
    endpoint
        .domain()
        .filter(|host| super::panel_dns::PanelDnsFallback::for_host(host).is_none())
}

pub(super) async fn probe(url: &Url, host: &str) -> Outcome<Response> {
    first_success(
        attempt(url, host, libc::AF_INET),
        attempt(url, host, libc::AF_INET6),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;
    use tokio::time::{sleep, Instant};

    #[tokio::test(start_paused = true)]
    async fn delayed_aaaa_does_not_hold_a_working_ipv4_probe() {
        let start = Instant::now();
        let reply = first_success(
            async {
                sleep(Duration::from_millis(480)).await;
                Ok(4)
            },
            pending(),
        )
        .await;
        assert!(matches!(reply, Ok(4)));
        assert_eq!(start.elapsed(), Duration::from_millis(480));
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_is_bounded_even_when_the_other_family_is_silent() {
        let start = Instant::now();
        assert!(matches!(
            first_success(pending(), async { Ok(6) }).await,
            Ok(6)
        ));
        assert_eq!(start.elapsed(), Duration::from_millis(250));
        assert!(matches!(
            first_success(async { Err(ProbeFailureCode::NetworkError) }, async {
                Ok(6)
            })
            .await,
            Ok(6)
        ));
        assert_eq!(start.elapsed(), Duration::from_millis(250));
        let now = Instant::now();
        assert!(matches!(
            first_success::<u8>(pending(), pending()).await,
            Err(ProbeFailureCode::Timeout)
        ));
        assert_eq!(now.elapsed(), Duration::from_secs(3));
        assert!(matches!(
            first_success::<u8>(async { Err(ProbeFailureCode::HttpError) }, async {
                Err(ProbeFailureCode::NetworkError)
            })
            .await,
            Err(ProbeFailureCode::HttpError)
        ));
    }

    #[test]
    fn only_panel_names_and_literals_bypass_split_dns() {
        for host in ["nelomai.ru", "nelomai.top", "127.0.0.1", "[::1]"] {
            let url = Url::parse(&format!("https://{host}:8443/health")).unwrap();
            assert_eq!(split_dns_host(&url), None);
        }
        let url = Url::parse("https://node.nelomai.ru/health").unwrap();
        assert_eq!(split_dns_host(&url), Some("node.nelomai.ru"));
    }

    #[tokio::test]
    async fn system_resolution_preserves_host_and_port() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            let mut buf = [0; 4096];
            let size = stream.read(&mut buf).unwrap();
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
            String::from_utf8_lossy(&buf[..size]).to_ascii_lowercase()
        });
        let endpoint = Url::parse(&format!("http://localhost:{port}/probe")).unwrap();
        assert_eq!(probe(&endpoint, "localhost").await.unwrap().status(), 204);
        assert!(worker
            .join()
            .unwrap()
            .contains(&format!("host: localhost:{port}")));
        assert!(lookup("::1", libc::AF_INET6)
            .unwrap()
            .iter()
            .any(|a| a.ip().is_loopback()));
    }
}
