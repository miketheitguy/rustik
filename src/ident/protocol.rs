//! Length-delimited messages on a private, inherited stream.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Direct,
    Auto,
}

pub fn valid_user(user: &str) -> bool {
    (1..=32).contains(&user.len())
        && user
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

#[derive(Serialize, Deserialize)]
pub enum Request {
    Begin {
        id: u64,
        peer: SocketAddr,
        user: String,
        mode: Mode,
        seconds: u16,
    },
    Confirm {
        id: u64,
        local: SocketAddr,
    },
    End {
        id: u64,
    },
}

#[derive(Serialize, Deserialize)]
pub struct Reply {
    pub id: u64,
    pub notice: String,
}

pub async fn send(out: &mut (impl AsyncWrite + Unpin), message: &impl Serialize) -> Result<()> {
    let body = serde_json::to_vec(message)?;
    ensure!(body.len() <= 1024, "Ident message too large");
    out.write_u16(body.len() as u16).await?;
    out.write_all(&body).await?;
    Ok(())
}

pub async fn read<T: DeserializeOwned>(input: &mut (impl AsyncRead + Unpin)) -> Result<T> {
    let size = input.read_u16().await? as usize;
    ensure!(size <= 1024, "Ident message too large");
    let mut buf = [0; 1024];
    input.read_exact(&mut buf[..size]).await?;
    Ok(serde_json::from_slice(&buf[..size])?)
}
