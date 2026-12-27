//! Constrained UPnP client. The only HTTP destination is the selected gateway.
use super::{IDENT, TTL};
use anyhow::{Context, Result, bail, ensure};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

const MAX: usize = 64 * 1024;
const IP: &str = "urn:schemas-upnp-org:service:WANIPConnection:";
const PPP: &str = "urn:schemas-upnp-org:service:WANPPPConnection:";
const V6: &str = "urn:schemas-upnp-org:service:WANIPv6FirewallControl:1";

#[derive(Clone)]
struct Endpoint {
    server: SocketAddr,
    path: String,
}

fn endpoint(url: &str, gateway: SocketAddr, base: Option<&Endpoint>) -> Result<Endpoint> {
    ensure!(
        url.len() <= 2048
            && url.bytes().all(|b| b.is_ascii_graphic())
            && !url.contains(['#', '\\']),
        "Invalid IGD URL"
    );
    if let Some(base) = base
        && !url.starts_with("http://")
    {
        ensure!(
            !url.contains("://") && !url.starts_with("//"),
            "Invalid IGD control URL"
        );
        let path = if url.starts_with('/') {
            url.to_owned()
        } else {
            format!("{}/{url}", base.path.rsplit_once('/').map_or("", |v| v.0))
        };
        return Ok(Endpoint {
            server: base.server,
            path,
        });
    }
    let (host, path) = url
        .strip_prefix("http://")
        .and_then(|s| s.split_once('/'))
        .context("Invalid IGD location")?;
    let address = host
        .parse::<SocketAddr>()
        .or_else(|_| format!("{host}:80").parse())?;
    ensure!(
        address.ip() == gateway.ip() && address.port() != 0,
        "IGD endpoint outside gateway"
    );
    let mut server = gateway;
    server.set_port(address.port());
    Ok(Endpoint {
        server,
        path: format!("/{path}"),
    })
}

async fn discover(local: SocketAddr, server: SocketAddr) -> Result<Endpoint> {
    let mut bind = local;
    bind.set_port(0);
    let socket = UdpSocket::bind(bind).await?;
    let dst = match server {
        SocketAddr::V4(_) => {
            socket.set_multicast_ttl_v4(1)?;
            "239.255.255.250:1900".parse()?
        }
        SocketAddr::V6(addr) => {
            let mut dst = "[ff02::c]:1900".parse::<SocketAddr>()?;
            if let SocketAddr::V6(v) = &mut dst {
                v.set_scope_id(addr.scope_id());
            }
            dst
        }
    };
    let host = if server.is_ipv4() {
        "239.255.255.250:1900"
    } else {
        "[ff02::c]:1900"
    };
    for service in [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    ] {
        let search = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {host}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {service}\r\n\r\n"
        );
        socket.send_to(search.as_bytes(), dst).await?;
    }
    let mut buf = [0; 4096];
    for _ in 0..24 {
        let (size, from) = socket.recv_from(&mut buf).await?;
        if from.ip() != server.ip() || size == buf.len() {
            continue;
        }
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut response = httparse::Response::new(&mut headers);
        if !matches!(
            response.parse(&buf[..size]),
            Ok(httparse::Status::Complete(_))
        ) || response.code != Some(200)
        {
            continue;
        }
        if let Some(location) = response
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("location"))
        {
            return endpoint(std::str::from_utf8(location.value)?.trim(), server, None);
        }
    }
    bail!("No IGD on selected gateway")
}

fn unchunk(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut result = vec![];
    loop {
        let httparse::Status::Complete((used, len)) =
            httparse::parse_chunk_size(data).map_err(|_| anyhow::anyhow!("Invalid chunk"))?
        else {
            bail!("Incomplete chunk")
        };
        if len == 0 {
            return Ok(result);
        }
        let len = usize::try_from(len)?;
        data = &data[used..];
        ensure!(
            len <= MAX && data.get(len..len + 2) == Some(b"\r\n"),
            "Malformed chunk"
        );
        result.extend_from_slice(&data[..len]);
        data = &data[len + 2..];
    }
}

impl Endpoint {
    async fn request(&self, soap: Option<(&str, &str, &str)>) -> Result<(u16, String)> {
        let host = SocketAddr::new(self.server.ip(), self.server.port());
        let method = if soap.is_some() { "POST" } else { "GET" };
        let mut request = format!(
            "{method} {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n",
            self.path
        );
        if let Some((service, action, args)) = soap {
            let body = format!(
                r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:{action} xmlns:u="{service}">{args}</u:{action}></s:Body></s:Envelope>"#
            );
            request.push_str(&format!("Content-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service}#{action}\"\r\nContent-Length: {}\r\n\r\n{body}",body.len()));
        } else {
            request.push_str("\r\n");
        }
        let connection = TcpStream::connect(self.server).await;
        #[cfg(target_os = "linux")]
        if let Err(e) = &connection
            && e.kind() == std::io::ErrorKind::PermissionDenied
        {
            bail!(
                "IGD TCP port {} denied. Check LinuxSandbox.IdentGatewayPorts",
                self.server.port()
            );
        }
        let mut tcp = connection?;
        tcp.write_all(request.as_bytes()).await?;
        let mut data = Vec::new();
        tcp.take(MAX as u64 + 1).read_to_end(&mut data).await?;
        ensure!(data.len() <= MAX, "IGD reply too large");
        let mut headers = [httparse::EMPTY_HEADER; 48];
        let mut response = httparse::Response::new(&mut headers);
        let httparse::Status::Complete(n) = response.parse(&data)? else {
            bail!("Incomplete IGD reply")
        };
        let code = response.code.context("Missing HTTP status")?;
        ensure!(matches!(code, 200 | 500), "Unexpected IGD status");
        let body = &data[n..];
        let bytes = if response.headers.iter().any(|h| {
            h.name.eq_ignore_ascii_case("Transfer-Encoding")
                && h.value.eq_ignore_ascii_case(b"chunked")
        }) {
            unchunk(body)?
        } else {
            body.to_vec()
        };
        Ok((code, String::from_utf8(bytes)?))
    }
}

fn xml(body: &str) -> Result<roxmltree::Document<'_>> {
    Ok(roxmltree::Document::parse_with_options(
        body,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 2048,
            ..Default::default()
        },
    )?)
}
fn text<'a>(node: roxmltree::Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.descendants()
        .find(|n| n.has_tag_name(name))?
        .text()
        .map(str::trim)
}

pub struct Mapping {
    endpoint: Endpoint,
    service: String,
    local: SocketAddr,
    tag: String,
    pinhole: Option<u32>,
}

fn key() -> String {
    format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{IDENT}</NewExternalPort><NewProtocol>TCP</NewProtocol>"
    )
}
impl Mapping {
    async fn action(&self, action: &str, args: &str) -> Result<String> {
        let (status, body) = self
            .endpoint
            .request(Some((&self.service, action, args)))
            .await?;
        let doc = xml(&body)?;
        let name = format!("{action}Response");
        ensure!(
            status == 200 && doc.descendants().any(|n| n.has_tag_name(name.as_str())),
            "IGD refused request"
        );
        Ok(body)
    }

    async fn owner(&self) -> Result<Option<bool>> {
        let (code, body) = self
            .endpoint
            .request(Some((&self.service, "GetSpecificPortMappingEntry", &key())))
            .await?;
        let doc = xml(&body)?;
        let root = doc.root_element();
        if code == 500 && text(root, "errorCode") == Some("714") {
            return Ok(None);
        }
        ensure!(code == 200, "Could not verify port ownership");
        Ok(Some(
            text(root, "NewPortMappingDescription") == Some(self.tag.as_str())
                && text(root, "NewInternalClient").and_then(|v| v.parse::<IpAddr>().ok())
                    == Some(self.local.ip())
                && text(root, "NewInternalPort").and_then(|v| v.parse::<u16>().ok())
                    == Some(self.local.port()),
        ))
    }

    async fn add(&self) -> Result<()> {
        let args = format!(
            "{}<NewInternalPort>{}</NewInternalPort><NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{}</NewPortMappingDescription><NewLeaseDuration>{TTL}</NewLeaseDuration>",
            key(),
            self.local.port(),
            self.local.ip(),
            self.tag
        );
        self.action("AddPortMapping", &args).await?;
        Ok(())
    }

    pub async fn refresh(&self) -> Result<()> {
        if let Some(id) = self.pinhole {
            self.action(
                "UpdatePinhole",
                &format!("<UniqueID>{id}</UniqueID><NewLeaseTime>{TTL}</NewLeaseTime>"),
            )
            .await?;
        } else {
            ensure!(self.owner().await? == Some(true), "Mapping owner changed");
            self.add().await?;
        }
        Ok(())
    }
    pub async fn remove(&self) -> Result<()> {
        if let Some(id) = self.pinhole {
            self.action("DeletePinhole", &format!("<UniqueID>{id}</UniqueID>"))
                .await?;
        } else if self.owner().await? == Some(true) {
            self.action("DeletePortMapping", &key()).await?;
        }
        Ok(())
    }
}

pub async fn open(local: SocketAddr, server: SocketAddr) -> Result<Mapping> {
    let location = timeout(Duration::from_millis(1050), discover(local, server)).await??;
    configure(local, server, location).await
}

async fn configure(local: SocketAddr, server: SocketAddr, location: Endpoint) -> Result<Mapping> {
    let (code, body) = location.request(None).await?;
    ensure!(code == 200, "IGD discovery failed");
    let doc = xml(&body)?;
    let (service, path) = doc
        .descendants()
        .filter(|n| n.has_tag_name("service"))
        .find_map(|n| {
            let kind = text(n, "serviceType")?;
            let allowed = if local.is_ipv6() {
                kind == V6
            } else {
                [IP, PPP]
                    .iter()
                    .any(|p| matches!(kind.strip_prefix(p), Some("1" | "2")))
            };
            allowed.then_some((kind, text(n, "controlURL")?))
        })
        .context("No matching IGD service")?;
    let base = text(doc.root_element(), "URLBase")
        .map(|url| endpoint(url, server, None))
        .transpose()?;
    let control = endpoint(path, server, Some(base.as_ref().unwrap_or(&location)))?;
    let tag = format!(
        "rustik-{:x}",
        u64::from_be_bytes(super::random_nonce()?[..8].try_into()?)
    );
    let mut mapping = Mapping {
        endpoint: control,
        service: service.to_string(),
        local,
        tag,
        pinhole: None,
    };
    if local.is_ipv6() {
        let args = format!(
            "<RemoteHost></RemoteHost><RemotePort>0</RemotePort><InternalClient>{}</InternalClient><InternalPort>{IDENT}</InternalPort><Protocol>6</Protocol><LeaseTime>{TTL}</LeaseTime>",
            local.ip()
        );
        let reply = mapping.action("AddPinhole", &args).await?;
        mapping.pinhole = Some(
            text(xml(&reply)?.root_element(), "UniqueID")
                .context("No pinhole ID")?
                .parse()?,
        );
    } else {
        ensure!(
            mapping.owner().await?.is_none(),
            "IGD port is already owned"
        );
        mapping.add().await?;
    }
    Ok(mapping)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn mutated_gateway_responses_remain_bounded_and_local() {
        let router = "192.0.2.1:5351".parse().unwrap();
        crate::mutations::exercise(b"http://192.0.2.1:5000/control", |data| {
            if let Ok(url) = std::str::from_utf8(data)
                && let Ok(ep) = endpoint(url, router, None)
            {
                assert_eq!(ep.server.ip(), router.ip());
                assert!(!ep.path.contains(['\r', '\n']));
            }
        });
        crate::mutations::exercise(b"4\r\n<r/>\r\n0\r\n\r\n", |data| {
            if let Ok(body) = unchunk(data) {
                assert!(body.len() <= data.len());
                if let Ok(text) = std::str::from_utf8(&body) {
                    let _ = xml(text);
                }
            }
        });
    }

    #[test]
    fn reject_redirects_entities_and_malformed_chunks() -> Result<()> {
        let router = "192.0.2.1:5351".parse()?;
        let base = endpoint("http://192.0.2.1:1234/root.xml", router, None)?;
        assert!(endpoint("http://192.0.2.2/admin", router, Some(&base)).is_err());
        assert!(endpoint("//attacker", router, Some(&base)).is_err());
        assert!(endpoint("/x\r\nHeader:", router, Some(&base)).is_err());
        assert!(xml("<!DOCTYPE x [<!ENTITY y 'one'>]><x>&y;</x>").is_err());
        assert_eq!(unchunk(b"2\r\nok\r\n0\r\n\r\n")?, b"ok");
        assert!(unchunk(b"ff\r\nsmall").is_err());
        Ok(())
    }

    #[tokio::test]
    async fn create_verify_and_delete_owned_mapping_or_pinhole() -> Result<()> {
        for host in ["127.0.0.1", "::1"] {
            let local = SocketAddr::new(host.parse()?, 113);
            let listener = TcpListener::bind((host, 0)).await?;
            let server = listener.local_addr()?;
            let mock = tokio::spawn(async move {
                let service = if local.is_ipv4() {
                    format!("{IP}1")
                } else {
                    V6.into()
                };
                let mut tag = String::new();
                let actions = if local.is_ipv4() {
                    vec![
                        "GET",
                        "GetSpecificPortMappingEntry",
                        "AddPortMapping",
                        "GetSpecificPortMappingEntry",
                        "DeletePortMapping",
                    ]
                } else {
                    vec!["GET", "AddPinhole", "DeletePinhole"]
                };
                for action in actions {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut data = vec![0; 5000];
                    let mut n = 0;
                    loop {
                        let count = socket.read(&mut data[n..]).await.unwrap();
                        assert_ne!(count, 0);
                        n += count;
                        let suffix = if action == "GET" {
                            "\r\n\r\n"
                        } else {
                            "</s:Envelope>"
                        };
                        if data[..n].ends_with(suffix.as_bytes()) {
                            break;
                        }
                    }
                    let req = std::str::from_utf8(&data[..n]).unwrap();
                    assert!(req.contains(action));
                    let mut code = 200;
                    let body = match action {
                        "GET" => format!(
                            "<root><service><serviceType>{service}</serviceType><controlURL>/soap</controlURL></service></root>"
                        ),
                        "GetSpecificPortMappingEntry" if tag.is_empty() => {
                            code = 500;
                            "<fault><errorCode>714</errorCode></fault>".into()
                        }
                        "GetSpecificPortMappingEntry" => format!(
                            "<entry><NewPortMappingDescription>{tag}</NewPortMappingDescription><NewInternalClient>127.0.0.1</NewInternalClient><NewInternalPort>113</NewInternalPort></entry>"
                        ),
                        "AddPortMapping" => {
                            assert!(
                                req.contains("<NewExternalPort>113</NewExternalPort>")
                                    && req.contains("<NewInternalPort>113</NewInternalPort>")
                            );
                            tag = req
                                .split_once("<NewPortMappingDescription>")
                                .unwrap()
                                .1
                                .split('<')
                                .next()
                                .unwrap()
                                .to_string();
                            "<AddPortMappingResponse/>".into()
                        }
                        "AddPinhole" => {
                            assert!(req.contains("<InternalPort>113</InternalPort>"));
                            "<AddPinholeResponse><UniqueID>99</UniqueID></AddPinholeResponse>"
                                .into()
                        }
                        _ => format!("<{action}Response/>"),
                    };
                    socket
                        .write_all(
                            format!(
                                "HTTP/1.1 {code} OK\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                }
            });
            let mapping = timeout(
                Duration::from_secs(3),
                configure(
                    local,
                    server,
                    Endpoint {
                        server,
                        path: "/root.xml".into(),
                    },
                ),
            )
            .await??;
            timeout(Duration::from_secs(3), mapping.remove()).await??;
            mock.await?;
        }
        Ok(())
    }
}
