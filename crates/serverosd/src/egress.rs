//! The egress proxy an agent run's container reaches the internet through.
//!
//! `serverosd egress-proxy` runs in a container of its own, the only one on
//! the run's internal network with a way out. It takes HTTP `CONNECT` (for
//! HTTPS) and plain HTTP requests in absolute form, and lets one through
//! only when its host is on the allow list; everything else gets a 403, and
//! the host is printed once to stdout as `{"blocked":"host"}` for the daemon
//! to read from the container's log. The proxy resolves names itself, so the
//! run's container needs no DNS, and an allowed name that resolves to a
//! loopback, link-local or (unless the entry names a port) private address
//! is refused, so an allowed name can't be pointed at the machine itself.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The most a request's head may be before it's refused.
const MAX_HEAD: usize = 16 * 1024;

/// How long a client has to send its request's head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// One entry of the allow list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Lowercase, without a trailing dot. For `*.domain`, the domain.
    host: String,
    subdomains: bool,
    /// None: 443 and 80.
    port: Option<u16>,
}

impl Rule {
    /// `host`, `host:port`, `*.domain` or `*.domain:port`; an IPv6
    /// address in brackets.
    pub fn parse(entry: &str) -> Option<Rule> {
        let entry = entry.trim().to_ascii_lowercase();
        let (host, port) = split_host_port(&entry)?;
        let (host, subdomains) = match host.strip_prefix("*.") {
            Some(rest) => (rest, true),
            None => (host, false),
        };
        let host = host.trim_end_matches('.');
        if !valid_host(host) || (subdomains && host.parse::<IpAddr>().is_ok()) {
            return None;
        }
        Some(Rule {
            host: host.to_string(),
            subdomains,
            port,
        })
    }

    fn matches(&self, host: &str, port: u16) -> bool {
        let port_ok = match self.port {
            Some(p) => p == port,
            None => port == 443 || port == 80,
        };
        let host_ok = if self.subdomains {
            host.strip_suffix(&self.host)
                .is_some_and(|rest| rest.ends_with('.') && rest.len() > 1)
        } else {
            host == self.host
        };
        port_ok && host_ok
    }
}

/// `host[:port]` or `[v6][:port]`.
fn split_host_port(value: &str) -> Option<(&str, Option<u16>)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        return match after.strip_prefix(':') {
            Some(port) => Some((host, Some(port.parse().ok().filter(|p| *p > 0)?))),
            None if after.is_empty() => Some((host, None)),
            None => None,
        };
    }
    match value.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            Some((host, Some(port.parse().ok().filter(|p| *p > 0)?)))
        }
        Some(_) => value.parse::<IpAddr>().is_ok().then_some((value, None)),
        None => Some((value, None)),
    }
}

/// A DNS name of letters, digits, `-` and `.`, or an IP address.
fn valid_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

/// What the proxy lets through.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    rules: Vec<Rule>,
    /// Tests only: their upstreams are on 127.0.0.1.
    loopback_ok: bool,
}

impl Policy {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self {
            rules,
            loopback_ok: false,
        }
    }

    /// The rule that lets `host:port` through, if any.
    fn rule_for(&self, host: &str, port: u16) -> Option<&Rule> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.rules.iter().find(|r| r.matches(&host, port))
    }

    /// Whether a connection to `ip` is allowed for a host `rule` let
    /// through. An entry with a port of its own is a deliberate pointer at
    /// something local (Ollama on the machine), so it may reach private
    /// addresses; nothing reaches loopback or link-local (the cloud's
    /// metadata service).
    fn address_ok(&self, rule: &Rule, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        if ip.is_loopback() {
            return self.loopback_ok;
        }
        let never = match ip {
            IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast() || v4.is_multicast(),
            IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80 || v6.is_multicast(),
        } || ip.is_unspecified();
        if never {
            return false;
        }
        let private = match ip {
            IpAddr::V4(v4) => {
                v4.is_private() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
            }
            IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
        };
        !private || rule.port.is_some()
    }
}

/// What a client asked for.
#[derive(Debug, PartialEq, Eq)]
enum Ask {
    /// `CONNECT host:port`.
    Tunnel { host: String, port: u16 },
    /// An absolute-form HTTP request; `head` is what goes upstream, with
    /// the request line in origin form.
    Http {
        host: String,
        port: u16,
        head: Vec<u8>,
    },
}

/// Reads a request's head (up to the blank line) from `head`.
fn parse(head: &[u8]) -> Result<Ask, &'static str> {
    let text = std::str::from_utf8(head).map_err(|_| "not text")?;
    let (line, rest) = text.split_once("\r\n").ok_or("no request line")?;
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("bad request line");
    };
    if !version.starts_with("HTTP/1.") {
        return Err("not HTTP/1");
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target).ok_or("bad CONNECT target")?;
        return Ok(Ask::Tunnel {
            host: host.to_ascii_lowercase(),
            port: port.ok_or("no port")?,
        });
    }
    let rest_of_url = target
        .strip_prefix("http://")
        .ok_or("only http:// in absolute form")?;
    let (authority, path) = match rest_of_url.find('/') {
        Some(i) => (&rest_of_url[..i], &rest_of_url[i..]),
        None => (rest_of_url, "/"),
    };
    if authority.contains('@') {
        return Err("credentials in the address");
    }
    let (host, port) = split_host_port(authority).ok_or("bad host")?;
    let mut upstream = format!("{method} {path} {version}\r\n").into_bytes();
    upstream.extend_from_slice(rest.as_bytes());
    Ok(Ask::Http {
        host: host.to_ascii_lowercase(),
        port: port.unwrap_or(80),
        head: upstream,
    })
}

/// How a blocked host is named: with its port unless it's 443 or 80.
fn shown(host: &str, port: u16) -> String {
    if port == 443 || port == 80 {
        host.to_string()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Hosts already reported, so each is printed once.
type Seen = Arc<Mutex<HashSet<String>>>;

/// Serves until the listener fails. `blocked` is called once per host.
pub async fn serve(
    listener: TcpListener,
    policy: Policy,
    blocked: Arc<dyn Fn(&str) + Send + Sync>,
) -> std::io::Result<()> {
    let policy = Arc::new(policy);
    let seen: Seen = Arc::default();
    loop {
        let (client, _) = listener.accept().await?;
        let policy = Arc::clone(&policy);
        let seen = Arc::clone(&seen);
        let blocked = Arc::clone(&blocked);
        tokio::spawn(async move {
            let _ = handle(client, &policy, &seen, blocked.as_ref()).await;
        });
    }
}

async fn read_head(client: &mut TcpStream) -> std::io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            return Ok(Some((buf, rest)));
        }
        if buf.len() > MAX_HEAD {
            return Ok(None);
        }
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn handle(
    mut client: TcpStream,
    policy: &Policy,
    seen: &Seen,
    blocked: &(dyn Fn(&str) + Send + Sync),
) -> std::io::Result<()> {
    let Ok(Ok(Some((head, early)))) =
        tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut client)).await
    else {
        return Ok(());
    };
    let ask = match parse(&head) {
        Ok(ask) => ask,
        Err(why) => {
            return answer(&mut client, "400 Bad Request", &format!("{why}\n")).await;
        }
    };
    let (host, port) = match &ask {
        Ask::Tunnel { host, port } | Ask::Http { host, port, .. } => (host.clone(), *port),
    };

    let Some(rule) = policy.rule_for(&host, port) else {
        let why = "it isn't on this run's allow list. Add it under Also allow to let the next run reach it.";
        return refuse(&mut client, &shown(&host, port), why, seen, blocked).await;
    };
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(addrs) => addrs.collect(),
        Err(_) => {
            return answer(
                &mut client,
                "502 Bad Gateway",
                &format!("couldn't resolve {host}\n"),
            )
            .await
        }
    };
    let allowed: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|a| policy.address_ok(rule, a.ip()))
        .collect();
    if allowed.is_empty() {
        let why = "it resolves to an address on this machine or its network.";
        return refuse(&mut client, &shown(&host, port), why, seen, blocked).await;
    }
    let mut upstream = None;
    for addr in allowed {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await
        {
            upstream = Some(stream);
            break;
        }
    }
    let Some(mut upstream) = upstream else {
        return answer(
            &mut client,
            "502 Bad Gateway",
            &format!("couldn't connect to {}\n", shown(&host, port)),
        )
        .await;
    };

    match ask {
        Ask::Tunnel { .. } => {
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?;
        }
        Ask::Http { head, .. } => upstream.write_all(&head).await?,
    }
    if !early.is_empty() {
        upstream.write_all(&early).await?;
    }
    // Bytes only ever go to the host that was allowed, whatever the client
    // sends later on this connection.
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// A 403, and the host reported the first time it's refused.
async fn refuse(
    client: &mut TcpStream,
    name: &str,
    why: &str,
    seen: &Seen,
    blocked: &(dyn Fn(&str) + Send + Sync),
) -> std::io::Result<()> {
    let first = seen.lock().unwrap().insert(name.to_string());
    if first {
        blocked(name);
    }
    answer(
        client,
        "403 Forbidden",
        &format!("ServerOS blocked {name}: {why}\n"),
    )
    .await
}

async fn answer(client: &mut TcpStream, status: &str, body: &str) -> std::io::Result<()> {
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    client.write_all(reply.as_bytes()).await?;
    client.shutdown().await
}

/// `serverosd egress-proxy`: serves on `listen` until killed.
pub fn run(listen: &str, allow: &[String]) -> anyhow::Result<()> {
    let mut rules = Vec::new();
    for entry in allow {
        match Rule::parse(entry) {
            Some(rule) => rules.push(rule),
            None => anyhow::bail!("{entry:?} isn't a host to allow"),
        }
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let listener = TcpListener::bind(listen).await?;
        let blocked: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(|host: &str| {
            println!("{}", serde_json::json!({ "blocked": host }));
        });
        serve(listener, Policy::new(rules), blocked).await?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(entries: &[&str]) -> Policy {
        Policy::new(entries.iter().map(|e| Rule::parse(e).unwrap()).collect())
    }

    #[test]
    fn entries() {
        assert_eq!(
            Rule::parse("API.Anthropic.com."),
            Some(Rule {
                host: "api.anthropic.com".into(),
                subdomains: false,
                port: None
            })
        );
        assert_eq!(
            Rule::parse("*.npmjs.org"),
            Some(Rule {
                host: "npmjs.org".into(),
                subdomains: true,
                port: None
            })
        );
        assert_eq!(
            Rule::parse("host.docker.internal:11434").unwrap().port,
            Some(11434)
        );
        assert_eq!(Rule::parse("[::1]:8080").unwrap().host, "::1");
        assert_eq!(Rule::parse("10.0.0.5").unwrap().host, "10.0.0.5");
        for bad in [
            "",
            "*",
            "*.",
            "a b",
            "a/b",
            "-a.com",
            "a.com:0",
            "a.com:x",
            "*.10.0.0.1",
            "a..b",
            "http://a.com",
            "a.com:99999",
        ] {
            assert_eq!(Rule::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn matching() {
        let p = policy(&[
            "registry.npmjs.org",
            "*.pythonhosted.org",
            "localhost-ish:8080",
        ]);
        assert!(p.rule_for("registry.npmjs.org", 443).is_some());
        assert!(p.rule_for("REGISTRY.npmjs.org.", 80).is_some());
        assert!(p.rule_for("registry.npmjs.org", 22).is_none());
        assert!(p.rule_for("evil-registry.npmjs.org", 443).is_none());
        assert!(p.rule_for("npmjs.org", 443).is_none());
        assert!(p.rule_for("files.pythonhosted.org", 443).is_some());
        assert!(p.rule_for("pythonhosted.org", 443).is_none());
        assert!(p.rule_for("evilpythonhosted.org", 443).is_none());
        assert!(p.rule_for("localhost-ish", 8080).is_some());
        assert!(p.rule_for("localhost-ish", 443).is_none());
    }

    #[test]
    fn addresses() {
        let p = Policy::default();
        let plain = Rule::parse("a.com").unwrap();
        let ported = Rule::parse("a.com:11434").unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(p.address_ok(&plain, ip("140.82.112.3")));
        assert!(p.address_ok(&plain, ip("2606:4700::1")));
        for never in [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "0.0.0.0",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "224.0.0.1",
        ] {
            assert!(!p.address_ok(&plain, ip(never)), "{never}");
            assert!(!p.address_ok(&ported, ip(never)), "{never}");
        }
        for private in [
            "10.1.2.3",
            "172.17.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "fd00::1",
        ] {
            assert!(!p.address_ok(&plain, ip(private)), "{private}");
            assert!(p.address_ok(&ported, ip(private)), "{private}");
        }
    }

    #[test]
    fn requests() {
        assert_eq!(
            parse(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n"),
            Ok(Ask::Tunnel {
                host: "api.openai.com".into(),
                port: 443
            })
        );
        assert_eq!(
            parse(
                b"GET http://Deb.debian.org/debian/x?y=1 HTTP/1.1\r\nHost: deb.debian.org\r\n\r\n"
            ),
            Ok(Ask::Http {
                host: "deb.debian.org".into(),
                port: 80,
                head: b"GET /debian/x?y=1 HTTP/1.1\r\nHost: deb.debian.org\r\n\r\n".to_vec(),
            })
        );
        assert!(matches!(
            parse(b"POST http://host.docker.internal:11434 HTTP/1.1\r\n\r\n"),
            Ok(Ask::Http { port: 11434, ref head, .. }) if head.starts_with(b"POST / HTTP/1.1\r\n")
        ));
        assert!(parse(b"GET /relative HTTP/1.1\r\n\r\n").is_err());
        assert!(parse(b"GET https://a.com/ HTTP/1.1\r\n\r\n").is_err());
        assert!(parse(b"GET http://u:p@a.com/ HTTP/1.1\r\n\r\n").is_err());
        assert!(parse(b"CONNECT a.com HTTP/1.1\r\n\r\n").is_err());
        assert!(parse(b"CONNECT a.com:443 SPDY/3\r\n\r\n").is_err());
    }

    /// The proxy on 127.0.0.1, in front of an upstream on 127.0.0.1 that
    /// answers every connection with what it was sent first.
    async fn proxy(allow: &[&str]) -> (SocketAddr, u16, Arc<Mutex<Vec<String>>>) {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = upstream.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let _ = s.write_all(b"echo:").await;
                    let _ = s.write_all(&buf[..n]).await;
                });
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let entries: Vec<String> = allow
            .iter()
            .map(|e| e.replace("PORT", &upstream_port.to_string()))
            .collect();
        let mut policy = Policy::new(entries.iter().map(|e| Rule::parse(e).unwrap()).collect());
        policy.loopback_ok = true;
        let blocked = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&blocked);
        tokio::spawn(serve(
            listener,
            policy,
            Arc::new(move |h: &str| record.lock().unwrap().push(h.to_string())),
        ));
        (addr, upstream_port, blocked)
    }

    async fn exchange(addr: SocketAddr, send: &[u8], then: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(send).await.unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        // The proxy's answer, then (for a tunnel) what the upstream says.
        let n = s.read(&mut buf).await.unwrap();
        out.extend_from_slice(&buf[..n]);
        if !then.is_empty() {
            s.write_all(then).await.unwrap();
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn an_allowed_host_is_tunnelled_and_others_are_refused_once_each() {
        let (addr, port, blocked) = proxy(&["127.0.0.1:PORT"]).await;

        let ok = exchange(
            addr,
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").as_bytes(),
            b"hello",
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(ok.ends_with("echo:hello"), "{ok}");

        for _ in 0..2 {
            let no = exchange(addr, b"CONNECT example.com:443 HTTP/1.1\r\n\r\n", b"").await;
            assert!(no.starts_with("HTTP/1.1 403"), "{no}");
            assert!(no.contains("ServerOS blocked example.com"), "{no}");
        }
        let other_port = exchange(addr, b"CONNECT 127.0.0.1:1 HTTP/1.1\r\n\r\n", b"").await;
        assert!(other_port.starts_with("HTTP/1.1 403"), "{other_port}");

        assert_eq!(
            *blocked.lock().unwrap(),
            vec!["example.com".to_string(), "127.0.0.1:1".to_string()]
        );
    }

    #[tokio::test]
    async fn plain_http_goes_upstream_in_origin_form() {
        let (addr, port, blocked) = proxy(&["127.0.0.1:PORT"]).await;
        let out = exchange(
            addr,
            format!("GET http://127.0.0.1:{port}/api/tags HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes(),
            b"",
        )
        .await;
        assert_eq!(out, "echo:GET /api/tags HTTP/1.1\r\nHost: x\r\n\r\n");

        let no = exchange(addr, b"GET http://example.org/ HTTP/1.1\r\n\r\n", b"").await;
        assert!(no.starts_with("HTTP/1.1 403"), "{no}");
        assert_eq!(*blocked.lock().unwrap(), vec!["example.org".to_string()]);
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_the_machine_itself_is_refused() {
        // `localhost` is on the list, but without the test-only switch its
        // loopback address is never reached.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(
            listener,
            policy(&["localhost"]),
            Arc::new(|_: &str| {}),
        ));
        let no = exchange(addr, b"CONNECT localhost:443 HTTP/1.1\r\n\r\n", b"").await;
        assert!(no.starts_with("HTTP/1.1 403"), "{no}");
        assert!(no.contains("on this machine"), "{no}");
    }
}
