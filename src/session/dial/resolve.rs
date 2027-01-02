//! Keep NSS, hosts files and Windows name resolution policy for both families.
#![allow(unsafe_code)]
use anyhow::{Result, ensure};
#[cfg(target_os = "linux")]
use libc::{
    AF_INET, AF_INET6, SOCK_STREAM, addrinfo as Info, freeaddrinfo as free, getaddrinfo as lookup,
    sockaddr_in as V4, sockaddr_in6 as V6,
};
use std::{net::SocketAddr, ptr};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    ADDRINFOW as Info, AF_INET, AF_INET6, FreeAddrInfoW as free, GetAddrInfoW as lookup,
    SOCK_STREAM, SOCKADDR_IN as V4, SOCKADDR_IN6 as V6,
};

struct Answers(*mut Info);
impl Drop for Answers {
    fn drop(&mut self) {
        // SAFETY: Only constructed for a successful non-null lookup, owned here.
        unsafe { free(self.0) }
    }
}

pub async fn family(host: &str, port: u16, v6: bool) -> Result<Vec<SocketAddr>> {
    // Cancelled sessions cannot accumulate unbounded orphaned native calls.
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);
    let permit = SLOTS.acquire().await?;
    let name = host.to_owned();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut peers = resolve(&name, port, v6)?;
        if !v6
            && peers.iter().any(|p| super::route::unreachable(*p))
            && let Ok(prefixes) = resolve("ipv4only.arpa.", port, true)
        {
            super::route::translate(&mut peers, &prefixes);
        }
        peers.sort_by_cached_key(|p| std::cmp::Reverse(super::route::rank(*p)));
        Ok(peers)
    })
    .await?
}

fn resolve(host: &str, port: u16, v6: bool) -> Result<Vec<SocketAddr>> {
    ensure!(
        !host.is_empty() && !host.contains('\0'),
        "Invalid server name"
    );
    #[cfg(windows)]
    let name = host.encode_utf16().chain([0]).collect::<Vec<_>>();
    #[cfg(target_os = "linux")]
    let name = std::ffi::CString::new(host)?;
    #[cfg(windows)]
    let mut hints = Info::default();
    #[cfg(target_os = "linux")]
    // SAFETY: addrinfo is a C hints structure of integers and nullable pointers.
    let mut hints: Info = unsafe { std::mem::zeroed() };
    #[cfg(windows)]
    let family = i32::from(if v6 { AF_INET6 } else { AF_INET });
    #[cfg(target_os = "linux")]
    let family = if v6 { AF_INET6 } else { AF_INET };
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    let mut head = ptr::null_mut();
    // SAFETY: live terminated name, no service, initialized hints and writable output.
    let code = unsafe { lookup(name.as_ptr(), ptr::null(), &hints, &mut head) };
    ensure!(
        code == 0 && !head.is_null(),
        "System address lookup failed ({code})"
    );
    let list = Answers(head);
    let mut node = list.0;
    let mut peers = Vec::new();
    let len = if v6 { size_of::<V6>() } else { size_of::<V4>() };
    // SAFETY: the resolver owns this linked list until Answers drops.
    while let Some(item) = unsafe { node.as_ref() } {
        node = item.ai_next;
        #[cfg(windows)]
        let length = item.ai_addrlen;
        #[cfg(target_os = "linux")]
        let length = item.ai_addrlen as usize;
        if item.ai_family != family || item.ai_addr.is_null() || length != len {
            continue;
        }
        // SAFETY: the live resolver record contains exactly one IPv4/IPv6
        // sockaddr of the checked size. Both fit in socket2's zeroed storage.
        let (_, address) = unsafe {
            socket2::SockAddr::try_init(|dst, n| {
                ptr::copy_nonoverlapping(item.ai_addr.cast::<u8>(), dst.cast(), len);
                *n = len as _;
                Ok(())
            })
        }?;
        if let Some(mut peer) = address.as_socket() {
            peer.set_port(port);
            if !peers.contains(&peer) {
                peers.push(peer)
            }
            if peers.len() == 64 {
                break;
            }
        }
    }
    Ok(peers)
}
