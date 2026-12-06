//! Checking a network job before anything on the machine is touched: the
//! id, this machine's address, the peers and the ports to offer. What
//! passes is a `Plan` with everything parsed.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use base64::Engine;
use daemon_jobs::Failure;
use daemon_protocol::NetworkSpec;
use serde::{Deserialize, Serialize};

pub const MAX_NETWORK_ID: usize = 12;
pub const MAX_PEERS: usize = 250;
pub const MAX_EXPOSE: usize = 64;

/// Where Docker puts its bridges: local containers reach the exposed ports
/// from here, and exposed ports may forward into here.
pub const DOCKER_RANGE: Cidr = Cidr {
    ip: Ipv4Addr::new(172, 16, 0, 0),
    prefix: 12,
};
const LOOPBACK_RANGE: Cidr = Cidr {
    ip: Ipv4Addr::new(127, 0, 0, 0),
    prefix: 8,
};

/// The private ranges a project network may use. Docker's 172.16.0.0/12 is
/// left out on purpose: a network there would collide with the bridges.
const NETWORK_RANGES: [Cidr; 3] = [
    Cidr {
        ip: Ipv4Addr::new(10, 0, 0, 0),
        prefix: 8,
    },
    Cidr {
        ip: Ipv4Addr::new(100, 64, 0, 0),
        prefix: 10,
    },
    Cidr {
        ip: Ipv4Addr::new(192, 168, 0, 0),
        prefix: 16,
    },
];

/// The interface for a network: `sos` and the id, at most 15 characters,
/// the kernel's limit.
pub fn interface_name(network: &str) -> String {
    format!("sos{network}")
}

pub fn valid_network_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_NETWORK_ID
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

pub fn check_network_id(id: &str) -> Result<(), Failure> {
    if valid_network_id(id) {
        Ok(())
    } else {
        Err(invalid(format!(
            "{id:?} isn't a network id: 1 to {MAX_NETWORK_ID} lowercase letters and digits"
        )))
    }
}

fn invalid(message: impl Into<String>) -> Failure {
    Failure::new("validate", message)
}

/// An IPv4 address with a prefix length, like 10.88.3.2/24.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Cidr {
    pub ip: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr {
    pub fn parse(text: &str) -> Option<Self> {
        let (ip, prefix) = text.split_once('/')?;
        if prefix.is_empty() || prefix.len() > 2 || !prefix.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let prefix: u8 = prefix.parse().ok().filter(|p| *p <= 32)?;
        Some(Self {
            ip: ip.parse().ok()?,
            prefix,
        })
    }

    fn mask(&self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.prefix))
        }
    }

    /// The network this address is on: 10.88.3.0/24 for 10.88.3.2/24.
    pub fn network(&self) -> Cidr {
        Cidr {
            ip: Ipv4Addr::from(u32::from(self.ip) & self.mask()),
            prefix: self.prefix,
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.ip) & self.mask()
    }

    fn within(&self, outer: &Cidr) -> bool {
        self.prefix >= outer.prefix && outer.contains(self.ip)
    }

    fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.ip) | !self.mask())
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.ip, self.prefix)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPlan {
    pub public_key: String,
    pub address: Ipv4Addr,
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExposePlan {
    pub port: u16,
    pub target: SocketAddrV4,
}

/// An "up" job, checked and parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub network: String,
    pub interface: String,
    pub address: Cidr,
    pub listen_port: u16,
    pub peers: Vec<PeerPlan>,
    pub expose: Vec<ExposePlan>,
}

pub fn plan(spec: &NetworkSpec) -> Result<Plan, Failure> {
    check_network_id(&spec.network)?;

    let address_text = spec
        .address
        .as_deref()
        .ok_or_else(|| invalid("bringing a network up needs this machine's address"))?;
    let address = Cidr::parse(address_text).ok_or_else(|| {
        invalid(format!(
            "{address_text:?} isn't an IPv4 address with a prefix, like 10.88.3.2/24"
        ))
    })?;
    if !(8..=30).contains(&address.prefix) {
        return Err(invalid(format!(
            "{address_text} needs a prefix between /8 and /30"
        )));
    }
    if !NETWORK_RANGES.iter().any(|r| address.within(r)) {
        return Err(invalid(format!(
            "{address_text} isn't in a private range a network may use (10.0.0.0/8, 100.64.0.0/10, 192.168.0.0/16)"
        )));
    }
    let subnet = address.network();
    if address.ip == subnet.ip || address.ip == address.broadcast() {
        return Err(invalid(format!(
            "{address_text} is the network's own address, not one for a machine"
        )));
    }

    let listen_port = spec
        .listen_port
        .filter(|p| *p > 0)
        .ok_or_else(|| invalid("bringing a network up needs a UDP listen port"))?;

    if spec.peers.len() > MAX_PEERS {
        return Err(invalid(format!("a network has at most {MAX_PEERS} peers")));
    }
    let mut keys = HashSet::new();
    let mut addresses = HashSet::new();
    let mut peers = Vec::with_capacity(spec.peers.len());
    for peer in &spec.peers {
        if !valid_public_key(&peer.public_key) {
            return Err(invalid(format!(
                "{:?} isn't a WireGuard public key",
                peer.public_key
            )));
        }
        let peer_address = parse_peer_address(&peer.address).ok_or_else(|| {
            invalid(format!(
                "{:?} isn't a peer address: one IPv4 address, like 10.88.3.3/32",
                peer.address
            ))
        })?;
        if !subnet.contains(peer_address)
            || peer_address == subnet.ip
            || peer_address == address.broadcast()
        {
            return Err(invalid(format!(
                "peer {peer_address} isn't on the network {subnet}"
            )));
        }
        if peer_address == address.ip {
            return Err(invalid(format!(
                "peer {peer_address} has this machine's own address"
            )));
        }
        if let Some(endpoint) = &peer.endpoint {
            if !valid_endpoint(endpoint) {
                return Err(invalid(format!(
                    "{endpoint:?} isn't an endpoint: host:port"
                )));
            }
        }
        if !keys.insert(peer.public_key.as_str()) {
            return Err(invalid(format!(
                "peer {} is listed more than once",
                peer.public_key
            )));
        }
        if !addresses.insert(peer_address) {
            return Err(invalid(format!(
                "{peer_address} is given to more than one peer"
            )));
        }
        peers.push(PeerPlan {
            public_key: peer.public_key.clone(),
            address: peer_address,
            endpoint: peer.endpoint.clone(),
        });
    }

    if spec.expose.len() > MAX_EXPOSE {
        return Err(invalid(format!(
            "a network offers at most {MAX_EXPOSE} ports"
        )));
    }
    let mut ports = HashSet::new();
    let mut expose = Vec::with_capacity(spec.expose.len());
    for entry in &spec.expose {
        if entry.port == 0 {
            return Err(invalid("port 0 can't be offered"));
        }
        if !ports.insert(entry.port) {
            return Err(invalid(format!(
                "port {} is offered more than once",
                entry.port
            )));
        }
        let target = parse_target(&entry.target).ok_or_else(|| {
            invalid(format!(
                "{:?} can't be offered: forward only to loopback (127.0.0.0/8) or the Docker bridge (172.16.0.0/12), as ip:port",
                entry.target
            ))
        })?;
        if LOOPBACK_RANGE.contains(*target.ip()) && never_offered(target.port()) {
            return Err(invalid(format!(
                "{} can't be offered: that port is how the machine's web server, Docker or ServerOS itself is controlled",
                entry.target
            )));
        }
        expose.push(ExposePlan {
            port: entry.port,
            target,
        });
    }

    Ok(Plan {
        interface: interface_name(&spec.network),
        network: spec.network.clone(),
        address,
        listen_port,
        peers,
        expose,
    })
}

/// 32 bytes in standard base64, as `wg` prints them.
pub fn valid_public_key(key: &str) -> bool {
    key.len() == 44
        && base64::engine::general_purpose::STANDARD
            .decode(key)
            .is_ok_and(|bytes| bytes.len() == 32)
}

fn parse_peer_address(text: &str) -> Option<Ipv4Addr> {
    match text.split_once('/') {
        Some((ip, "32")) => ip.parse().ok(),
        Some(_) => None,
        None => text.parse().ok(),
    }
}

fn valid_endpoint(endpoint: &str) -> bool {
    if endpoint.parse::<SocketAddr>().is_ok_and(|a| a.port() > 0) {
        return true;
    }
    let Some((host, port)) = endpoint.rsplit_once(':') else {
        return false;
    };
    let port_ok = port.parse::<u16>().is_ok_and(|p| p > 0);
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['-', '.'])
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    port_ok && host_ok
}

fn parse_target(text: &str) -> Option<SocketAddrV4> {
    let target: SocketAddr = text.parse().ok()?;
    let SocketAddr::V4(target) = target else {
        return None;
    };
    let allowed = LOOPBACK_RANGE.contains(*target.ip()) || DOCKER_RANGE.contains(*target.ip());
    (allowed && target.port() > 0).then_some(target)
}

/// Loopback ports no network is ever given, whoever asks: Caddy's admin
/// API (2019), Docker's API (2375, 2376), and the daemon's own listeners
/// for the proxy (47019, 47020). Each controls the machine, or every site
/// on it, with no credential beyond being on loopback.
const NEVER_OFFERED: &[u16] = &[2019, 2375, 2376, 47019, 47020];

pub fn never_offered(port: u16) -> bool {
    NEVER_OFFERED.contains(&port)
}

/// Whether a forwarder may connect to `target` right now. The check when
/// the job arrives only says the address is on loopback or in Docker's
/// range; this is what stands between a project's peers and containers
/// and everything else that listens there.
///
/// - On loopback, only a port a Docker container publishes (`published`,
///   read from Docker a moment ago): a database or an app ServerOS runs.
///   A service of the machine's own that only listens on loopback (a
///   proxy's admin API, another database, the daemon) is never reached.
///   `None` means Docker couldn't be asked, and nothing is let through.
/// - In Docker's range, only a container's address: one on a bridge of
///   this machine (`bridges`, each bridge's own address and subnet), and
///   not the machine's own address on it, which is the machine itself.
pub fn may_forward(
    target: SocketAddrV4,
    published: Option<&[Published]>,
    bridges: &[(Ipv4Addr, Cidr)],
) -> bool {
    let ip = *target.ip();
    if LOOPBACK_RANGE.contains(ip) {
        return !never_offered(target.port())
            && published
                .is_some_and(|published| published.iter().any(|p| p.covers(ip, target.port())));
    }
    DOCKER_RANGE.contains(ip)
        && bridges.iter().any(|(_, subnet)| subnet.contains(ip))
        && !bridges.iter().any(|(own, _)| *own == ip)
}

/// TCP ports of the machine one Docker container publishes: on `ip`
/// (0.0.0.0 for every address), from `first` to `last`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Published {
    pub ip: Ipv4Addr,
    pub first: u16,
    pub last: u16,
}

impl Published {
    fn covers(&self, ip: Ipv4Addr, port: u16) -> bool {
        (self.ip.is_unspecified() || self.ip == ip) && (self.first..=self.last).contains(&port)
    }

    /// The TCP ports in one line of `docker ps --format '{{.Ports}}'`:
    /// `127.0.0.1:20001->3000/tcp, 0.0.0.0:8000-8010->8000-8010/tcp,
    /// [::]:80->80/tcp, 5432/tcp`. Only IPv4 ones with a host side count.
    pub fn parse_line(line: &str) -> Vec<Self> {
        line.split(',')
            .filter_map(|entry| {
                let (host, container) = entry.trim().split_once("->")?;
                if !container.ends_with("/tcp") {
                    return None;
                }
                let (ip, ports) = host.rsplit_once(':')?;
                let ip: Ipv4Addr = ip.parse().ok()?;
                let (first, last) = match ports.split_once('-') {
                    Some((first, last)) => (first.parse().ok()?, last.parse().ok()?),
                    None => {
                        let port = ports.parse().ok()?;
                        (port, port)
                    }
                };
                (first > 0 && first <= last).then_some(Self { ip, first, last })
            })
            .collect()
    }
}

/// Who may connect to an exposed port: peers on the network, the machine
/// itself, and local containers, meaning an address in 172.16.0.0/12 that
/// is on one of the machine's Docker bridges (`bridges`, their subnets).
/// The range alone isn't enough: a provider or VPC network can be in it
/// too, and anything there that routes the network's addresses to this
/// machine would otherwise get in.
pub fn may_connect(network: &Cidr, bridges: &[Cidr], from: IpAddr) -> bool {
    let v4 = match from {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(ip) if ip.is_loopback() => return true,
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => v4,
            None => return false,
        },
    };
    network.contains(v4)
        || LOOPBACK_RANGE.contains(v4)
        || (DOCKER_RANGE.contains(v4) && bridges.iter().any(|b| b.contains(v4)))
}

#[cfg(test)]
mod tests {
    use daemon_protocol::{NetworkAction, NetworkExpose, NetworkPeer};

    use super::*;

    const KEY_A: &str = "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=";
    const KEY_B: &str = "d29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGU=";

    fn spec() -> NetworkSpec {
        NetworkSpec {
            network: "p7k2q9".into(),
            action: NetworkAction::Up,
            address: Some("10.88.3.2/24".into()),
            listen_port: Some(51831),
            peers: vec![
                NetworkPeer {
                    public_key: KEY_A.into(),
                    address: "10.88.3.3/32".into(),
                    endpoint: Some("203.0.113.5:51831".into()),
                },
                NetworkPeer {
                    public_key: KEY_B.into(),
                    address: "10.88.3.4".into(),
                    endpoint: None,
                },
            ],
            expose: vec![NetworkExpose {
                port: 5432,
                target: "127.0.0.1:5432".into(),
            }],
        }
    }

    fn refused(edit: impl FnOnce(&mut NetworkSpec)) -> String {
        let mut s = spec();
        edit(&mut s);
        let failure = plan(&s).expect_err("should be refused");
        assert_eq!(failure.phase, "validate");
        failure.message
    }

    #[test]
    fn a_good_spec_plans() {
        let planned = plan(&spec()).unwrap();
        assert_eq!(planned.interface, "sosp7k2q9");
        assert_eq!(planned.address.to_string(), "10.88.3.2/24");
        assert_eq!(planned.address.network().to_string(), "10.88.3.0/24");
        assert_eq!(planned.listen_port, 51831);
        assert_eq!(planned.peers[1].address, Ipv4Addr::new(10, 88, 3, 4));
        assert_eq!(planned.expose[0].target.to_string(), "127.0.0.1:5432");
    }

    #[test]
    fn interface_names_fit_the_kernel_limit() {
        assert_eq!(interface_name("p7k2q9"), "sosp7k2q9");
        assert_eq!(interface_name("abcdefghijkl").len(), 15);
    }

    #[test]
    fn network_ids_are_short_lowercase_and_plain() {
        assert!(valid_network_id("p7k2q9"));
        assert!(valid_network_id("a"));
        assert!(valid_network_id("abcdefghijkl"));
        for bad in [
            "",
            "abcdefghijklm",
            "P7K2Q9",
            "p7-k2",
            "p7k2q9\n",
            "../etc",
            "p7k 2",
            "ñ",
        ] {
            assert!(!valid_network_id(bad), "{bad:?} passed");
            assert!(check_network_id(bad).is_err());
        }
        assert!(refused(|s| s.network = "Bad".into()).contains("network id"));
    }

    #[test]
    fn up_needs_an_address_and_a_port() {
        assert!(refused(|s| s.address = None).contains("address"));
        assert!(refused(|s| s.listen_port = None).contains("port"));
        assert!(refused(|s| s.listen_port = Some(0)).contains("port"));
    }

    #[test]
    fn bad_addresses_are_refused() {
        for bad in [
            "10.88.3.2",
            "10.88.3.2/",
            "10.88.3.2/33",
            "10.88.3.2/+4",
            "10.88.3/24",
            "fd00::2/64",
            "10.88.3.2/31",
            "10.88.3.2/4",
            "8.8.8.8/24",
            "172.17.0.2/24",
            "10.88.3.0/24",
            "10.88.3.255/24",
        ] {
            let mut s = spec();
            s.address = Some(bad.into());
            s.peers.clear();
            assert!(plan(&s).is_err(), "{bad} passed");
        }
        let mut s = spec();
        s.address = Some("192.168.50.1/24".into());
        s.peers.clear();
        assert!(plan(&s).is_ok());
    }

    #[test]
    fn bad_peers_are_refused() {
        assert!(refused(|s| s.peers[0].public_key = "short".into()).contains("public key"));
        assert!(refused(|s| s.peers[0].address = "10.88.4.3/32".into()).contains("isn't on"));
        assert!(refused(|s| s.peers[0].address = "10.88.3.0/24".into()).contains("peer address"));
        assert!(refused(|s| s.peers[0].address = "10.88.3.2/32".into()).contains("own address"));
        assert!(refused(|s| s.peers[1].public_key = KEY_A.into()).contains("more than once"));
        assert!(refused(|s| s.peers[1].address = "10.88.3.3".into()).contains("more than one"));
        assert!(refused(|s| s.peers[0].endpoint = Some("203.0.113.5".into())).contains("endpoint"));
        assert!(
            refused(|s| s.peers[0].endpoint = Some("host;rm:51820".into())).contains("endpoint")
        );

        let mut s = spec();
        s.peers[0].endpoint = Some("[2001:db8::5]:51831".into());
        s.peers[1].endpoint = Some("box.example.com:51831".into());
        assert!(plan(&s).is_ok());
    }

    #[test]
    fn exposed_ports_only_forward_to_loopback_or_docker() {
        for bad in [
            "10.88.3.3:5432",
            "8.8.8.8:53",
            "192.168.1.10:80",
            "[::1]:5432",
            "localhost:5432",
            "127.0.0.1",
            "127.0.0.1:0",
        ] {
            let message = refused(|s| s.expose[0].target = bad.into());
            assert!(message.contains("can't be offered"), "{bad}: {message}");
        }
        assert!(refused(|s| s.expose[0].port = 0).contains("port 0"));
        assert!(refused(|s| s.expose.push(s.expose[0].clone())).contains("more than once"));

        let mut s = spec();
        s.expose[0].target = "172.17.0.4:9000".into();
        assert!(plan(&s).is_ok());
    }

    #[test]
    fn ports_that_control_the_machine_are_never_offered() {
        for port in [2019, 2375, 2376, 47019, 47020] {
            let mut bad = spec();
            bad.expose = vec![NetworkExpose {
                port,
                target: format!("127.0.0.1:{port}"),
            }];
            assert!(plan(&bad).is_err(), "{port}");
            // Under another port of the network too, and on any loopback
            // address.
            bad.expose = vec![NetworkExpose {
                port: 15000,
                target: format!("127.0.0.2:{port}"),
            }];
            assert!(plan(&bad).is_err(), "{port}");
        }
    }

    #[test]
    fn a_forwarder_only_reaches_what_docker_publishes_or_runs() {
        let target = |s: &str| s.parse::<SocketAddrV4>().unwrap();
        let published = Published::parse_line(
            "127.0.0.1:20001->3000/tcp, 0.0.0.0:8000-8010->8000-8010/tcp, [::]:8000-8010->8000-8010/tcp, 10.0.0.5:9000->9000/tcp, 127.0.0.1:53->53/udp, 6379/tcp, :::443->443/tcp",
        );
        assert_eq!(
            published,
            [
                Published {
                    ip: Ipv4Addr::new(127, 0, 0, 1),
                    first: 20001,
                    last: 20001
                },
                Published {
                    ip: Ipv4Addr::UNSPECIFIED,
                    first: 8000,
                    last: 8010
                },
                Published {
                    ip: Ipv4Addr::new(10, 0, 0, 5),
                    first: 9000,
                    last: 9000
                },
            ]
        );
        assert!(Published::parse_line("").is_empty());
        assert!(
            Published::parse_line("nonsense->x/tcp, 1.2.3.4:0->1/tcp, 1.2.3.4:9-3->1/tcp")
                .is_empty()
        );

        let on = |t: &str| may_forward(target(t), Some(&published), &[]);
        assert!(on("127.0.0.1:20001"));
        assert!(on("127.0.0.1:8005"));
        // Loopback services of the machine's own: Caddy's admin API, a
        // database nobody published, the daemon's listeners.
        assert!(!on("127.0.0.1:2019"));
        assert!(!on("127.0.0.1:5432"));
        assert!(!on("127.0.0.1:47019"));
        // Published, but not where the target is.
        assert!(!on("127.0.0.1:9000"));
        assert!(!on("127.0.0.2:20001"));
        // UDP and unpublished ports don't count.
        assert!(!on("127.0.0.1:53"));
        assert!(!on("127.0.0.1:6379"));
        // Never one of the control ports, even if a container publishes it.
        let admin = Published::parse_line("0.0.0.0:2019->2019/tcp");
        assert!(!may_forward(target("127.0.0.1:2019"), Some(&admin), &[]));
        // Docker couldn't be asked: nothing.
        assert!(!may_forward(target("127.0.0.1:20001"), None, &[]));

        // In Docker's range: a container on one of the machine's bridges,
        // never the machine's own address there, never anything else.
        let bridges = [
            (
                Ipv4Addr::new(172, 17, 0, 1),
                Cidr::parse("172.17.0.0/16").unwrap(),
            ),
            (
                Ipv4Addr::new(172, 18, 0, 1),
                Cidr::parse("172.18.0.0/16").unwrap(),
            ),
        ];
        let at = |t: &str| may_forward(target(t), None, &bridges);
        assert!(at("172.17.0.2:5432"));
        assert!(at("172.18.0.9:6379"));
        assert!(!at("172.17.0.1:2375"));
        assert!(!at("172.18.0.1:5432"));
        assert!(!at("172.31.0.9:5432"));
        assert!(!at("10.0.0.5:5432"));
        assert!(!may_forward(target("172.17.0.2:5432"), None, &[]));
    }

    #[test]
    fn only_the_network_containers_and_loopback_may_connect() {
        let net = Cidr::parse("10.88.3.0/24").unwrap();
        let bridges = [
            Cidr::parse("172.17.0.0/16").unwrap(),
            Cidr::parse("172.18.0.0/16").unwrap(),
        ];
        let ok = |ip: &str| may_connect(&net, &bridges, ip.parse().unwrap());
        assert!(ok("10.88.3.9"));
        assert!(ok("172.17.0.2"));
        assert!(ok("172.18.0.2"));
        assert!(ok("127.0.0.1"));
        assert!(ok("::1"));
        assert!(ok("::ffff:172.17.0.2"));
        assert!(!ok("10.88.4.9"));
        assert!(!ok("203.0.113.5"));
        // In Docker's range, but a VPC or wan network, not a bridge here.
        assert!(!ok("172.31.250.20"));
        assert!(!may_connect(&net, &[], "172.17.0.2".parse().unwrap()));
        assert!(!ok("fd00::1"));
    }
}
