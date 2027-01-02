//! Source selection without binding a port or transmitting a datagram.
use socket2::{Domain, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn source(mut peer: SocketAddr) -> std::io::Result<IpAddr> {
    peer.set_port(53);
    let socket = Socket::new(Domain::for_address(peer), Type::DGRAM, None)?;
    socket.connect(&peer.into())?;
    socket
        .local_addr()?
        .as_socket()
        .map(|s| s.ip())
        .ok_or_else(|| std::io::ErrorKind::AddrNotAvailable.into())
}

pub(super) type Network = [Option<IpAddr>; 2];

#[derive(Debug)]
pub(super) struct Changed;
impl std::fmt::Display for Changed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Network changed during connection. Reconnect to resolve again.")
    }
}
impl std::error::Error for Changed {}

pub(super) fn check(expected: Network) -> anyhow::Result<()> {
    anyhow::ensure!(network() == expected, Changed);
    Ok(())
}

pub(super) fn network() -> Network {
    // Documentation destinations sample the default routes. No DNS or packets.
    [
        SocketAddr::from(([192, 0, 2, 1], 53)),
        SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 53)),
    ]
    .map(|p| source(p).ok())
}

pub(super) fn unreachable(peer: SocketAddr) -> bool {
    use std::io::ErrorKind::*;
    matches!(source(peer),Err(e) if matches!(e.kind(),HostUnreachable|NetworkUnreachable|AddrNotAvailable))
}

// RFC 6724 default policy. Keep the resolver's order for ties.
fn policy(ip: IpAddr) -> (u8, u8) {
    let IpAddr::V6(v) = ip else { return (35, 4) };
    match v.segments() {
        _ if v.is_loopback() => (50, 0),
        _ if v.to_ipv4_mapped().is_some() => (35, 4),
        [0x2002, ..] => (30, 2),
        [0x2001, 0, ..] => (5, 5),
        _ if v.is_unique_local() => (3, 13),
        [0, 0, 0, 0, 0, 0, ..] => (1, 3),
        [0xfec0..=0xfeff, ..] => (1, 11),
        [0x3ffe, ..] => (1, 12),
        _ => (40, 1),
    }
}

fn local(ip: IpAddr) -> bool {
    ip.is_loopback()
        || match ip {
            IpAddr::V4(v) => v.is_link_local(),
            IpAddr::V6(v) => v.is_unicast_link_local(),
        }
}

pub(super) fn rank(peer: SocketAddr) -> (bool, bool, bool, u8) {
    let dst = peer.ip();
    let (precedence, label) = policy(dst);
    let src = source(peer).ok();
    (
        src.is_some(),
        src.is_some_and(|ip| local(ip) == local(dst)),
        src.is_some_and(|ip| policy(ip).1 == label),
        precedence,
    )
}

// RFC 6052 reserves octet 8 for every prefix except /96.
fn embed(prefix: Ipv6Addr, len: usize, v4: Ipv4Addr) -> Ipv6Addr {
    let mut bytes = prefix.octets();
    bytes[len..].fill(0);
    for (offset, octet) in v4.octets().into_iter().enumerate() {
        let index = len + offset;
        bytes[index + usize::from(len != 12 && index >= 8)] = octet;
    }
    bytes.into()
}

fn discover(answers: &[SocketAddr]) -> Option<(Ipv6Addr, usize)> {
    for answer in answers {
        let IpAddr::V6(ip) = answer.ip() else {
            continue;
        };
        if ip.is_multicast() || ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some() {
            continue;
        }
        for len in [12, 8, 7, 6, 5, 4] {
            if [170, 171].iter().all(|&last| {
                answers
                    .iter()
                    .any(|a| a.ip() == embed(ip, len, Ipv4Addr::new(192, 0, 0, last)))
            }) {
                return Some((ip, len));
            }
        }
    }
    None
}

pub(super) fn translate(peers: &mut [SocketAddr], answers: &[SocketAddr]) {
    let Some((prefix, len)) = discover(answers) else {
        return;
    };
    for peer in peers {
        let IpAddr::V4(ip) = peer.ip() else { continue };
        if unreachable(*peer)
            && !ip.is_loopback()
            && !ip.is_link_local()
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && !ip.is_private()
        {
            *peer = SocketAddr::new(embed(prefix, len, ip).into(), peer.port());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discover_only_matching_ipv4only_pairs() {
        let prefix: Ipv6Addr = "2001:db8:1234:5678::".parse().unwrap();
        for len in [4, 5, 6, 7, 8, 12] {
            let pair = [170, 171].map(|last| {
                SocketAddr::new(
                    embed(prefix, len, Ipv4Addr::new(192, 0, 0, last)).into(),
                    6697,
                )
            });
            assert_eq!(discover(&pair).unwrap().1, len);
            assert!(discover(&pair[..1]).is_none());
        }
        assert_eq!(
            embed(prefix, 6, Ipv4Addr::new(192, 0, 2, 1)).to_string(),
            "2001:db8:1234:c000:2:100::"
        );
    }
}
