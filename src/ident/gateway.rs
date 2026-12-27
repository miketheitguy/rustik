//! Short-lived, exact-port mappings on the route used by the IRC connection.
#[path = "igd.rs"]
mod igd;
use anyhow::{Context, Result, bail, ensure};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

pub struct Status {
    pub notice: String,
    pub pcp: Option<SocketAddr>,
}
impl Status {
    pub fn direct(notice: String) -> Self {
        Self { notice, pcp: None }
    }
}

const TTL: u32 = 120;
const IDENT: u16 = 113;
enum Kind {
    Pcp([u8; 12]),
    Pmp,
    Igd(igd::Mapping),
}
pub struct Lease {
    local: SocketAddr,
    server: SocketAddr,
    kind: Kind,
    lifetime: u32,
}

fn compatible(local: SocketAddr, gw: IpAddr, scope: u32) -> Option<SocketAddr> {
    if local.is_ipv4() != gw.is_ipv4()
        || gw.is_unspecified()
        || gw.is_multicast()
        || gw.is_loopback()
    {
        return None;
    }
    let mut server = SocketAddr::new(gw, 5351);
    if let SocketAddr::V6(g) = &mut server
        && g.ip().is_unicast_link_local()
    {
        g.set_scope_id(scope);
    }
    #[cfg(windows)]
    if let IpAddr::V6(ip) = gw
        && ip.is_unicast_link_local()
        && scope != 0
    {
        return Some(server);
    }
    (super::source(server).ok()?.ip() == local.ip()).then_some(server)
}

#[cfg(windows)]
fn route(local: SocketAddr) -> Option<SocketAddr> {
    ipconfig::get_adapters()
        .ok()?
        .into_iter()
        .filter(|a| a.ip_addresses().contains(&local.ip()))
        .find_map(|adapter| {
            adapter
                .gateways()
                .iter()
                .find_map(|ip| compatible(local, *ip, adapter.ipv6_if_index()))
        })
}

#[cfg(target_os = "linux")]
fn route(local: SocketAddr) -> Option<SocketAddr> {
    use std::{
        fs::read_to_string,
        net::{Ipv4Addr, Ipv6Addr},
    };
    if local.is_ipv4() {
        return read_to_string("/proc/net/route")
            .ok()?
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                if *fields.get(1)? != "00000000"
                    || *fields.get(7)? != "00000000"
                    || u32::from_str_radix(fields.get(3)?, 16).ok()? & 3 != 3
                {
                    return None;
                }
                let gw =
                    Ipv4Addr::from(u32::from_str_radix(fields.get(2)?, 16).ok()?.to_le_bytes());
                Some((
                    fields.get(6)?.parse::<u32>().ok()?,
                    compatible(local, gw.into(), 0)?,
                ))
            })
            .min_by_key(|r| r.0)
            .map(|r| r.1);
    }
    let interfaces = read_to_string("/proc/net/if_inet6").ok()?;
    let (index, name) = interfaces.lines().find_map(|line| {
        let f: Vec<_> = line.split_whitespace().collect();
        let ip = Ipv6Addr::from(u128::from_str_radix(f.first()?, 16).ok()?);
        (local.ip() == ip).then_some((u32::from_str_radix(f.get(1)?, 16).ok()?, *f.get(5)?))
    })?;
    read_to_string("/proc/net/ipv6_route")
        .ok()?
        .lines()
        .find_map(|line| {
            let f: Vec<_> = line.split_whitespace().collect();
            if f.last() != Some(&name) || *f.get(1)? != "00" {
                return None;
            }
            let ip = Ipv6Addr::from(u128::from_str_radix(f.get(4)?, 16).ok()?);
            // A link-local gateway selects a link-local source even when the IRC
            // address on this same interface is global.
            if ip.is_unicast_link_local() {
                return Some(std::net::SocketAddrV6::new(ip, 5351, 0, index).into());
            }
            compatible(local, ip.into(), index)
        })
}

fn random_nonce() -> Result<[u8; 12]> {
    let mut n = [0; 12];
    getrandom::fill(&mut n).map_err(|_| anyhow::anyhow!("No PCP randomness"))?;
    Ok(n)
}
fn mapped(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v) => v.to_ipv6_mapped(),
        IpAddr::V6(v) => v,
    }
    .octets()
}

fn pcp_request(local: SocketAddr, peer: Option<SocketAddr>, nonce: [u8; 12], ttl: u32) -> Vec<u8> {
    let mut data = vec![2, if peer.is_some() { 2 } else { 1 }, 0, 0];
    data.extend(ttl.to_be_bytes());
    data.extend(mapped(local.ip()));
    data.extend(nonce);
    data.extend([6, 0, 0, 0]);
    data.extend(local.port().to_be_bytes());
    data.extend(if peer.is_some() { 0_u16 } else { IDENT }.to_be_bytes());
    data.extend([0; 16]);
    if let Some(remote) = peer {
        data.extend(remote.port().to_be_bytes());
        data.extend([0; 2]);
        data.extend(mapped(remote.ip()));
    } else if ttl != 0 {
        data.extend([2, 0, 0, 0]); // PREFER_FAILURE
    }
    data
}

async fn exchange(server: SocketAddr, data: &[u8]) -> Result<Vec<u8>> {
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(server).await?;
    let mut buf = [0; 1101];
    for ms in [180, 320] {
        socket.send(data).await?;
        if let Ok(size) = timeout(Duration::from_millis(ms), socket.recv(&mut buf)).await {
            let size = size?;
            ensure!(size <= 1100, "Oversized gateway response");
            return Ok(buf[..size].to_vec());
        }
    }
    bail!("No gateway response")
}

fn check_pcp(request: &[u8], response: &[u8]) -> Result<(u16, u32)> {
    ensure!(
        response.len() >= 24
            && response[0] == 2
            && response[1] == request[1] | 128
            && response[2] == 0,
        "Invalid PCP response"
    );
    ensure!(response[3] == 0, "PCP refused mapping ({})", response[3]);
    ensure!(
        response.len() >= 60 && response[24..42] == request[24..42],
        "Unrelated PCP response"
    );
    if request[1] == 2 {
        ensure!(
            response.get(60..80) == request.get(60..80),
            "Wrong PCP peer"
        );
    }
    let port = u16::from_be_bytes([response[42], response[43]]);
    let ttl = u32::from_be_bytes(response[4..8].try_into()?);
    ensure!(
        port != 0 && (request[1] == 2 || port == IDENT),
        "Unexpected PCP port"
    );
    ensure!(
        (request[4..8] == [0; 4]) == (ttl == 0),
        "Invalid PCP lifetime"
    );
    Ok((port, ttl))
}

pub async fn peer(server: SocketAddr, local: SocketAddr, remote: SocketAddr) -> Result<u16> {
    // A short nonzero PEER request reports the outbound NAT tuple. It must
    // never be deleted with the separate inbound MAP lease.
    let request = pcp_request(local, Some(remote), random_nonce()?, 1);
    let (port, _) = check_pcp(&request, &exchange(server, &request).await?)?;
    Ok(port)
}

async fn pmp(server: SocketAddr, local: u16, external: u16, ttl: u32) -> Result<(u16, u32)> {
    let mut req = vec![0, 2, 0, 0];
    req.extend(local.to_be_bytes());
    req.extend(external.to_be_bytes());
    req.extend(ttl.to_be_bytes());
    let r = exchange(server, &req).await?;
    ensure!(
        r.len() == 16 && r[..4] == [0, 130, 0, 0] && r[8..10] == local.to_be_bytes(),
        "NAT-PMP request failed"
    );
    let port = u16::from_be_bytes([r[10], r[11]]);
    let life = u32::from_be_bytes(r[12..16].try_into()?);
    ensure!((ttl == 0) == (life == 0), "Unexpected NAT-PMP lifetime");
    Ok((port, life))
}

pub async fn open(local: SocketAddr) -> Result<Lease> {
    let server = route(local).context("No local default gateway")?;
    negotiate(local, server).await
}

async fn negotiate(local: SocketAddr, server: SocketAddr) -> Result<Lease> {
    ensure!(
        local.port() == IDENT,
        "Automatic mapping requires 113 to 113"
    );
    let nonce = random_nonce()?;
    let request = pcp_request(local, None, nonce, TTL);
    let response = exchange(server, &request).await;
    let (kind, lifetime) = match response {
        Ok(r) if server.is_ipv4() && r.len() == 8 && matches!(r[..4], [0, 0 | 128, 0, 1]) => {
            let (port, life) = pmp(server, local.port(), IDENT, TTL).await?;
            if port != IDENT {
                let _ = pmp(server, local.port(), 0, 0).await;
                bail!("NAT-PMP did not assign port 113");
            }
            (Kind::Pmp, life)
        }
        Ok(r) if !(r.len() >= 24 && r[..4] == [2, 129, 0, 4]) => {
            let (_, life) = check_pcp(&request, &r)?;
            (Kind::Pcp(nonce), life)
        }
        _ => (Kind::Igd(igd::open(local, server).await?), TTL),
    };
    Ok(Lease {
        server,
        local,
        kind,
        lifetime,
    })
}

impl Lease {
    pub fn status(&self) -> Status {
        let name = match self.kind {
            Kind::Pcp(_) => "PCP",
            Kind::Pmp => "NAT-PMP",
            Kind::Igd(_) => "UPnP IGD",
        };
        Status {
            notice: format!("Ident listening · {name}"),
            pcp: matches!(self.kind, Kind::Pcp(_)).then_some(self.server),
        }
    }
    pub fn refresh_after(&self) -> Duration {
        Duration::from_millis(u64::from(self.lifetime) * 500)
    }
    pub async fn refresh(&mut self) -> Result<()> {
        self.lifetime = match &mut self.kind {
            Kind::Pcp(nonce) => {
                let req = pcp_request(self.local, None, *nonce, TTL);
                check_pcp(&req, &exchange(self.server, &req).await?)?.1
            }
            Kind::Pmp => {
                let (port, ttl) = pmp(self.server, self.local.port(), IDENT, TTL).await?;
                ensure!(port == IDENT, "NAT-PMP port changed");
                ttl
            }
            Kind::Igd(mapping) => {
                mapping.refresh().await?;
                TTL
            }
        };
        Ok(())
    }
    pub async fn remove(&self) -> Result<()> {
        match &self.kind {
            Kind::Pcp(nonce) => {
                let req = pcp_request(self.local, None, *nonce, 0);
                check_pcp(&req, &exchange(self.server, &req).await?)?;
            }
            Kind::Pmp => {
                pmp(self.server, self.local.port(), 0, 0).await?;
            }
            Kind::Igd(mapping) => mapping.remove().await?,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pcp_exact_mapping_renewal_and_deletion() -> Result<()> {
        for ip in ["127.0.0.1", "::1"] {
            let local = SocketAddr::new(ip.parse()?, IDENT);
            let router = UdpSocket::bind((ip, 0)).await?;
            let server = router.local_addr()?;
            let mock = tokio::spawn(async move {
                let mut nonce = None;
                for ttl in [TTL, TTL, 0] {
                    let mut data = [0; 128];
                    let (n, from) = router.recv_from(&mut data).await.unwrap();
                    assert_eq!(&data[..4], &[2, 1, 0, 0]);
                    assert_eq!(&data[4..8], &ttl.to_be_bytes());
                    assert_eq!(&data[8..24], &mapped(local.ip()));
                    assert_eq!(&data[40..44], &[0, 113, 0, 113]);
                    if ttl != 0 {
                        assert_eq!(&data[60..n], &[2, 0, 0, 0]);
                    }
                    assert_eq!(nonce.get_or_insert(data[24..36].to_vec()), &data[24..36]);
                    data[1] = 129;
                    data[44..60].copy_from_slice(&mapped(local.ip()));
                    router.send_to(&data[..60], from).await.unwrap();
                }
            });
            let mut lease = negotiate(local, server).await?;
            assert_eq!(lease.status().pcp, Some(server));
            lease.refresh().await?;
            lease.remove().await?;
            mock.await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn pmp_version_negotiation_and_wrong_port_cleanup() -> Result<()> {
        for external in [113u16, 8113] {
            let router = UdpSocket::bind("127.0.0.1:0").await?;
            let server = router.local_addr()?;
            let mock = tokio::spawn(async move {
                let mut packet = [0; 128];
                let (_, from) = router.recv_from(&mut packet).await.unwrap();
                assert_eq!(packet[0], 2);
                router
                    .send_to(&[0, 0, 0, 1, 0, 0, 0, 1], from)
                    .await
                    .unwrap();
                for ttl in [TTL, 0] {
                    let (n, from) = router.recv_from(&mut packet).await.unwrap();
                    assert_eq!(n, 12);
                    assert_eq!(&packet[..6], &[0, 2, 0, 0, 0, 113]);
                    assert_eq!(&packet[8..12], &ttl.to_be_bytes());
                    let mut response = vec![0, 130, 0, 0, 0, 0, 0, 1, 0, 113];
                    response.extend(external.to_be_bytes());
                    response.extend(ttl.to_be_bytes());
                    router.send_to(&response, from).await.unwrap();
                }
            });
            let result = negotiate("127.0.0.1:113".parse()?, server).await;
            if external == 113 {
                result?.remove().await?;
            } else {
                assert!(result.is_err());
            }
            timeout(Duration::from_secs(2), mock).await??;
        }
        Ok(())
    }

    #[test]
    fn pcp_peer_rejects_spoofed_replies() -> Result<()> {
        let request = pcp_request(
            "[2001:db8::1]:54321".parse()?,
            Some("[2001:db8::2]:6697".parse()?),
            [3; 12],
            1,
        );
        let mut response = request.clone();
        response[1] = 130;
        response[42..44].copy_from_slice(&55000u16.to_be_bytes());
        assert_eq!(check_pcp(&request, &response)?.0, 55000);
        crate::mutations::exercise(&response, |data| {
            if check_pcp(&request, data).is_ok() {
                assert_eq!(data[24..42], request[24..42]);
                assert_eq!(data[60..80], request[60..80]);
            }
        });
        for i in [1, 3, 24, 36, 40, 60, 79] {
            let mut wrong = response.clone();
            wrong[i] ^= 1;
            assert!(check_pcp(&request, &wrong).is_err());
        }
        Ok(())
    }
}
