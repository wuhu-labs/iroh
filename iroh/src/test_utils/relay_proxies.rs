//! Relays and TCP proxies in front of them for tests that need to see or drop relay frames.

use std::sync::Arc;

use iroh_base::RelayUrl;
use n0_error::{Result, StdResultExt};
use tokio_util::task::AbortOnDropHandle;

/// A relay server over plain HTTP, so that a test proxy can read its frames.
pub(crate) async fn run_plain_relay_server() -> Result<(RelayUrl, iroh_relay::server::Server)> {
    use iroh_relay::server::{RelayConfig as RelayServerConfig, Server, ServerConfig};
    let mut config = ServerConfig::default();
    config.relay = Some(RelayServerConfig::new((std::net::Ipv4Addr::LOCALHOST, 0)));
    let server = Server::spawn(config).await.std_context("spawn relay")?;
    let addr = server.http_addr().expect("configured");
    Ok((format!("http://{addr}").parse().unwrap(), server))
}

/// The length of the WebSocket frame at the start of `buf`, and whether it carries a relay
/// Pong, once all of it is there.
fn websocket_frame(buf: &[u8]) -> Option<(usize, bool)> {
    let (&first, &second) = (buf.first()?, buf.get(1)?);
    let (len, mut offset) = match second & 0x7f {
        126 => (
            u16::from_be_bytes(buf.get(2..4)?.try_into().unwrap()) as usize,
            4,
        ),
        127 => (
            u64::from_be_bytes(buf.get(2..10)?.try_into().unwrap()) as usize,
            10,
        ),
        len => (len as usize, 2),
    };
    if second & 0x80 != 0 {
        offset += 4;
    }
    let payload = buf.get(offset..offset + len)?;
    let binary = first & 0x0f == 2;
    let pong =
        binary && payload.first() == Some(&(iroh_relay::protos::common::FrameType::Pong as u8));
    Some((offset + len, pong))
}

/// A TCP forwarder to a plain HTTP relay at `target` that closes its first `refused` flows
/// at once and drops every relay Pong on the later ones, so their pings never answer.
/// Returns its URL and a count of the flows it accepted.
pub(crate) async fn pong_dropping_proxy(
    target: std::net::SocketAddr,
    refused: usize,
) -> (
    RelayUrl,
    Arc<std::sync::atomic::AtomicUsize>,
    AbortOnDropHandle<()>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind proxy");
    let url = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let flows = Arc::new(AtomicUsize::new(0));
    let counter = flows.clone();
    let task = tokio::spawn(async move {
        loop {
            let (client, _) = listener.accept().await.expect("accept");
            if counter.fetch_add(1, Ordering::SeqCst) < refused {
                drop(client);
                continue;
            }
            let relay = tokio::net::TcpStream::connect(target).await.expect("relay");
            let (mut client_read, mut client_write) = client.into_split();
            let (mut relay_read, mut relay_write) = relay.into_split();
            tokio::spawn(async move {
                tokio::io::copy(&mut client_read, &mut relay_write)
                    .await
                    .ok();
            });
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = vec![0u8; 16 * 1024];
                let mut upgraded = false;
                loop {
                    if !upgraded {
                        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            if client_write.write_all(&buf[..end + 4]).await.is_err() {
                                return;
                            }
                            buf.drain(..end + 4);
                            upgraded = true;
                        }
                    }
                    while upgraded && let Some((len, pong)) = websocket_frame(&buf) {
                        if !pong && client_write.write_all(&buf[..len]).await.is_err() {
                            return;
                        }
                        buf.drain(..len);
                    }
                    match relay_read.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
            });
        }
    });
    (url, flows, AbortOnDropHandle::new(task))
}
