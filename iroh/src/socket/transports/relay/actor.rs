//! The relay actor.
//!
//! The [`RelayActor`] handles all the relay connections.  It is helped by the
//! [`ActiveRelayActor`] which handles a single relay connection.
//!
//! - The [`RelayActor`] manages all connections to relay servers.
//!   - It starts a new [`ActiveRelayActor`] for each relay server needed.
//!   - The [`ActiveRelayActor`] will exit when unused.
//!     - Unless it is for the home relay, this one never exits.
//!   - Each [`ActiveRelayActor`] uses a relay [`Client`].
//!     - The relay [`Client`] is a `Stream` and `Sink` directly connected to the
//!       `TcpStream` connected to the relay server.
//!   - Each [`ActiveRelayActor`] will try and maintain a connection with the relay server.
//!     - If connections fail, exponential backoff is used for reconnections.
//! - When `AsyncUdpSocket` needs to send datagrams:
//!   - It puts them on a queue to the [`RelayActor`].
//!   - The [`RelayActor`] ensures the correct [`ActiveRelayActor`] is running and
//!     forwards datagrams to it.
//!   - The ActiveRelayActor sends datagrams directly to the relay server.
//! - The relay receive path is:
//!   - Whenever [`ActiveRelayActor`] is connected it reads from the underlying `TcpStream`.
//!   - Received datagrams are placed on an mpsc channel that now bypasses the
//!     [`RelayActor`] and goes straight to the `AsyncUpdSocket` interface.
//!
//! [`Client`]: iroh_relay::client::Client

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use backon::{Backoff, BackoffBuilder, ExponentialBuilder};
use iroh_base::{EndpointId, RelayUrl, SecretKey};
use iroh_relay::{
    self as relay, PingTracker, RelayMap,
    client::{Client, ConnectError, RecvError, SendError},
    protos::{
        handshake,
        relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg, Status},
    },
};
use n0_error::{AnyError, e, stack_error};
use n0_future::{
    FuturesUnorderedBounded, MaybeFuture, SinkExt, StreamExt,
    task::{JoinError, JoinSet},
    time::{self, Duration, Instant, MissedTickBehavior, SystemTime},
};
use n0_watcher::Watchable;
use netwatch::interfaces;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, Level, debug, error, event, info, info_span, instrument, trace, warn};
use url::Url;

#[cfg(not(wasm_browser))]
use crate::dns::DnsResolver;
use crate::{endpoint::RelayStatus, net_report::Report, socket::Metrics as SocketMetrics};

/// How long a non-home relay connection needs to be idle (last written to) before we close it.
const RELAY_INACTIVE_CLEANUP_TIME: Duration = Duration::from_secs(60);

/// Interval in which we ping the relay server to ensure the connection is alive.
///
/// The default QUIC max_idle_timeout is 30s, so setting that to half this time gives some
/// chance of recovering.
const PING_INTERVAL: Duration = Duration::from_secs(15);

/// Number of datagrams which can be sent to the relay server in one batch.
///
/// This means while this batch is sending to the server no other relay protocol frames can
/// be sent to the server, e.g. no Ping frames or so.  While the maximum packet size is
/// rather large, each item can typically be expected to up to 1500 or the max GSO size.
const SEND_DATAGRAM_BATCH_SIZE: usize = 20;

/// Timeout for establishing the relay connection.
///
/// This includes DNS, dialing the server, upgrading the connection, and completing the
/// handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Time after which the [`ActiveRelayActor`] will drop undeliverable datagrams.
///
/// When the [`ActiveRelayActor`] is not connected it can not deliver datagrams.  However it
/// will still receive datagrams to send from the [`RelayActor`].  If connecting takes
/// longer than this timeout datagrams will be dropped.
///
/// This value is set to 3 times the QUIC initial Probe Timeout (PTO).
const UNDELIVERABLE_DATAGRAM_TIMEOUT: Duration = Duration::from_secs(3);

/// How long after a connection check made the actor dial at once, later checks that find the
/// same interfaces leave the dial or backoff alone: a dial's own budget, [`CONNECT_TIMEOUT`].
///
/// Apps report network changes every few seconds; restarting the dial at each one would keep
/// a relay whose handshake takes longer than that from ever connecting, and ending each
/// backoff would retry a relay that keeps failing at the pace of the checks.
const DIAL_CHECK_WINDOW: Duration = CONNECT_TIMEOUT;

/// Timeout for closing the relay connection gracefully.
///
/// Must stay below the time the [`RelayActor`] waits for its [`ActiveRelayActor`]s to shut down.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// An actor which handles the connection to a single relay server.
///
/// It is responsible for maintaining the connection to the relay server and handling all
/// communication with it.
///
/// The actor shuts down itself on inactivity: inactivity is determined when no more
/// datagrams are being queued to send.
///
/// This actor has 3 main states it can be in, each has it's dedicated run loop:
///
/// - Dialing the relay server.
///
///   This will continuously dial the server until connected, using exponential backoff if
///   it can not connect.  See [`ActiveRelayActor::run_dialing`].
///
/// - Connected to the relay server.
///
///   This state allows receiving from the relay server, though sending is idle in this
///   state.  See [`ActiveRelayActor::run_connected`].
///
/// - Sending to the relay server.
///
///   This is a sub-state of `connected` so the actor can still be receiving from the relay
///   server at this time.  However it is actively sending data to the server so can not
///   consume any further items from inboxes which will result in sending more data to the
///   server until the actor goes back to the `connected` state.
///
/// All these are driven from the top-level [`ActiveRelayActor::run`] loop.
#[derive(Debug)]
struct ActiveRelayActor {
    // The inboxes and channels this actor communicates over.
    /// Inbox for messages which should be handled without any blocking.
    prio_inbox: mpsc::Receiver<ActiveRelayPrioMessage>,
    /// Inbox for messages which involve sending to the relay server.
    inbox: mpsc::Receiver<ActiveRelayMessage>,
    /// Queue for received relay datagrams.
    relay_datagrams_recv: mpsc::Sender<RelayRecvDatagram>,
    /// Channel on which we queue packets to send to the relay.
    relay_datagrams_send: mpsc::Receiver<RelaySendItem>,

    // Other actor state.
    /// The relay server for this actor.
    url: RelayUrl,
    /// Builder which can repeatedly build a relay client, without an auth token.
    relay_client_builder: relay::client::ClientBuilder,
    /// The endpoint's relay map, read for this relay's current auth token at every dial.
    relay_map: RelayMap,
    /// Whether or not this is the home relay server.
    ///
    /// The home relay server needs to maintain it's connection to the relay server, even if
    /// the relay actor is otherwise idle.
    is_home_relay: bool,
    /// When this expires the actor has been idle and should shut down.
    ///
    /// Unless it is managing the home relay connection.  Inactivity is only tracked on the
    /// last datagram sent to the relay, received datagrams will trigger QUIC ACKs which is
    /// sufficient to keep active connections open.
    inactive_timeout: Pin<Box<time::Sleep>>,
    /// Token indicating the [`ActiveRelayActor`] should stop.
    stop_token: CancellationToken,
    metrics: Arc<SocketMetrics>,
    my_relay: HomeRelayWatch,
    /// Where this relay's failed connections are recorded, until one is established.
    upgrade_failures: RelayUpgradeFailures,
    /// The last check that made this actor dial at once, since a connection was established.
    dial_checks: DialChecks,
    /// The auth token the dial in flight presents.
    dial_token: Option<String>,
    /// The number of the newest finished read of the interfaces when the last dial started: what
    /// that dial ran on.
    dial_read: u64,
    /// The sample of the check or the suspension that asked for the next dial, if one did: that
    /// dial counts the newer of it and the newest finished read as its own, and records that
    /// read's interfaces in [`DialChecks`].
    nudged: Option<Sample>,
    /// The endpoint's [`Suspensions`], watched in every state: a change is a suspension of the
    /// device the caller reported since this actor last looked.
    suspended: watch::Receiver<u64>,
    /// The endpoint's local interfaces.
    interfaces: Interfaces,
}

/// The local IPs the interfaces of the device hold now.
async fn local_ips() -> Vec<IpAddr> {
    #[cfg(not(wasm_browser))]
    {
        interfaces::State::new()
            .await
            .interfaces
            .values()
            .flat_map(|netif| netif.addrs())
            .map(|ipnet| ipnet.addr())
            .collect()
    }
    // In browsers, we don't have this information. This will do the right thing
    // in the ActiveRelayActor, though.
    #[cfg(wasm_browser)]
    Vec::new()
}

/// One read of the local interfaces: the IPs it found, sorted, and its number among the reads of
/// its [`Interfaces`], counted from 1 in the order they started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Sample {
    read: u64,
    ips: Vec<IpAddr>,
}

impl Sample {
    /// A sample of `ips` newer than every read and every earlier fresh sample, for a check a test
    /// sends by hand.
    #[cfg(test)]
    fn fresh(mut ips: Vec<IpAddr>) -> Self {
        static FRESH: AtomicU64 = AtomicU64::new(u64::MAX / 2);
        ips.sort();
        ips.dedup();
        Self {
            read: FRESH.fetch_add(1, Ordering::SeqCst) + 1,
            ips,
        }
    }
}

/// What reads the local IPs for [`Interfaces`].
type ReadIps = Pin<Box<dyn Future<Output = Vec<IpAddr>> + Send>>;

/// The local interfaces of an endpoint as its relay actors read them: every read is numbered when
/// it starts, and the newest read that finished is kept.
#[derive(Clone)]
pub(crate) struct Interfaces(Arc<InterfacesInner>);

struct InterfacesInner {
    reader: Box<dyn Fn() -> ReadIps + Send + Sync>,
    reads: AtomicU64,
    latest: watch::Sender<Sample>,
}

impl std::fmt::Debug for Interfaces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Interfaces")
            .field("reads", &self.0.reads.load(Ordering::SeqCst))
            .field("latest", &*self.0.latest.borrow())
            .finish_non_exhaustive()
    }
}

impl Default for Interfaces {
    fn default() -> Self {
        Self::reading(|| Box::pin(local_ips()))
    }
}

impl Interfaces {
    /// Interfaces whose IPs `reader` reads.
    pub(crate) fn reading(reader: impl Fn() -> ReadIps + Send + Sync + 'static) -> Self {
        Self(Arc::new(InterfacesInner {
            reader: Box::new(reader),
            reads: AtomicU64::new(0),
            latest: watch::Sender::new(Sample::default()),
        }))
    }

    /// Reads the local IPs, and keeps the sample unless a read that started later finished first.
    async fn read(&self) -> Sample {
        let read = self.0.reads.fetch_add(1, Ordering::SeqCst) + 1;
        let mut ips = (self.0.reader)().await;
        ips.sort();
        ips.dedup();
        let sample = Sample { read, ips };
        self.0.latest.send_if_modified(|latest| {
            let newer = latest.read < sample.read;
            if newer {
                *latest = sample.clone();
            }
            newer
        });
        sample
    }

    /// The newest read that finished.
    fn latest(&self) -> Sample {
        self.0.latest.borrow().clone()
    }
}

/// Remembers the last connection check that made the actor dial at once, by restarting a dial
/// or ending a backoff, since a connection to the relay was established: later checks on the
/// same network leave the dial to finish within its budget and the backoff to run.
///
/// One state and one window for both: a check may make the next attempt prompt once, it does not
/// erase the failures before it, and a relay that keeps failing is not retried at the pace of
/// the checks.
///
/// Its age is wall-clock time: a monotonic clock may stop while the device sleeps, and a dial
/// started before a sleep has to be restarted by the first check after it. A suspension the
/// caller reports makes the actor dial at once whatever the age, see [`Suspensions`]: a short
/// suspension can kill a dial's socket without moving the wall clock far.
#[derive(Debug, Default)]
struct DialChecks {
    /// When the last check that acted ran, and the interfaces it found, sorted.
    acted: Option<(SystemTime, Vec<IpAddr>)>,
    /// Whether an [`ActiveRelayMessage::Retry`] ended a backoff since a connection was
    /// established.
    retried: bool,
}

/// What a message to a disconnected actor asks of its dial or backoff.
#[derive(Debug)]
enum Nudge {
    /// A connection check, and what its read of the interfaces found.
    Check { sample: Sample },
    /// End the backoff.
    Retry,
}

impl DialChecks {
    /// A connection to the relay was established: the next check acts, and the next retry.
    fn established(&mut self) {
        self.acted = None;
        self.retried = false;
    }

    /// Whether a retry ends the backoff: the first since a connection was established that
    /// came during a backoff. Only [`ActiveRelayActor::sleep_backoff`] asks, so a retry that
    /// came during a dial takes nothing from the backoff after it; nor does one that ends a
    /// backoff because the relay map holds a replaced token, which does not ask.
    fn retry(&mut self) -> bool {
        !std::mem::replace(&mut self.retried, true)
    }

    /// Whether a check at `now` that found `local_ips` makes the actor dial at once, restarting
    /// the dial in flight or ending the backoff; if so, it is recorded as the last that acted, until
    /// the dial it asks for records the interfaces of the read it counts as its own, see
    /// [`Self::dialed`].
    ///
    /// It acts unless a check acted less than [`DIAL_CHECK_WINDOW`] ago on the same interfaces
    /// and this check is not `forced`: the last dial presents credentials the relay map no
    /// longer holds.
    fn acts(&mut self, now: SystemTime, mut local_ips: Vec<IpAddr>, forced: bool) -> bool {
        local_ips.sort();
        local_ips.dedup();
        if !forced && let Some((acted, ips)) = &self.acted {
            let young = now
                .duration_since(*acted)
                .is_ok_and(|age| age < DIAL_CHECK_WINDOW);
            if young && *ips == local_ips {
                return false;
            }
        }
        self.acted = Some((now, local_ips));
        true
    }

    /// A check or a suspension made the actor dial at once at `now`, on the `local_ips` the newest
    /// read that finished found: a later check on the same interfaces leaves that dial alone and
    /// one on others restarts it.
    fn dialed(&mut self, now: SystemTime, mut local_ips: Vec<IpAddr>) {
        local_ips.sort();
        local_ips.dedup();
        self.acted = Some((now, local_ips));
    }
}

/// The suspensions of the device the caller reported, a generation every relay actor of an
/// endpoint watches in each of its states, dialing, backing off and connected.
///
/// Not a message: noting one wakes every actor at once, whatever its mailbox holds, and nothing
/// waits for a later check. An actor that sees it restarts its dial, ends its backoff, or checks
/// its connection's socket with a ping on a check's deadline.
#[derive(Debug, Clone)]
pub(crate) struct Suspensions(Arc<watch::Sender<u64>>);

impl Default for Suspensions {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(0)))
    }
}

impl Suspensions {
    /// The caller says the device was suspended.
    pub(crate) fn note(&self) {
        self.0
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// Watches the suspensions noted from now on.
    fn watch(&self) -> watch::Receiver<u64> {
        self.0.subscribe()
    }
}

#[derive(Debug)]
enum ActiveRelayMessage {
    /// Triggers a connection check to the relay server.
    ///
    /// Sometimes it is known the local network interfaces have changed in which case it
    /// might be prudent to check if the relay connection is still working.  `Vec<IpAddr>`
    /// should contain the current local IP addresses.  If the connection uses a local
    /// socket with an IP address in this list the relay server will be pinged.  If the
    /// connection uses a local socket with an IP address not in this list the server will
    /// always re-connect.
    CheckConnection { sample: Sample },
    /// Dial now if the actor is waiting out a backoff after failed connections, as when the
    /// caller is about to use this relay: once until a connection is established, so a stream
    /// of retries does not defeat the backoff. Nothing while dialing or connected.
    Retry,
    /// Sets this relay as the home relay, or not.
    SetHomeRelay(bool),
    #[cfg(test)]
    GetLocalAddr(oneshot::Sender<Option<SocketAddr>>),
    #[cfg(test)]
    PingServer(oneshot::Sender<()>),
}

/// Messages for the [`ActiveRelayActor`] which should never block.
///
/// Most messages in the [`ActiveRelayMessage`] enum trigger sending to the relay server,
/// which can be blocking.  So the actor may not always be processing that inbox.  Messages
/// here are processed immediately.
#[derive(Debug)]
enum ActiveRelayPrioMessage {
    /// Returns whether or not this relay can reach the EndpointId.
    HasEndpointRoute(EndpointId, oneshot::Sender<bool>),
}

/// Configuration needed to start an [`ActiveRelayActor`].
#[derive(Debug)]
struct ActiveRelayActorOptions {
    url: RelayUrl,
    prio_inbox_: mpsc::Receiver<ActiveRelayPrioMessage>,
    inbox: mpsc::Receiver<ActiveRelayMessage>,
    relay_datagrams_send: mpsc::Receiver<RelaySendItem>,
    relay_datagrams_recv: mpsc::Sender<RelayRecvDatagram>,
    connection_opts: RelayConnectionOptions,
    stop_token: CancellationToken,
    metrics: Arc<SocketMetrics>,
    my_relay: HomeRelayWatch,
    upgrade_failures: RelayUpgradeFailures,
    suspensions: Suspensions,
    interfaces: Interfaces,
}

/// Configuration needed to create a connection to a relay server.
#[derive(Debug, Clone)]
struct RelayConnectionOptions {
    secret_key: SecretKey,
    #[cfg(not(wasm_browser))]
    dns_resolver: DnsResolver,
    proxy_url: Option<Url>,
    prefer_ipv6: Arc<AtomicBool>,
    tls_config: rustls::ClientConfig,
    relay_map: RelayMap,
}

/// Possible reasons for a failed relay connection.
#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
enum RelayConnectionError {
    #[error("Failed to connect to relay server")]
    Dial { source: DialError },
    #[error("Failed to handshake with relay server")]
    Handshake { source: RunError },
    #[error("Lost connection to relay server")]
    Established { source: RunError },
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
enum RunError {
    #[error("Send timeout")]
    SendTimeout,
    #[error("Ping timeout")]
    PingTimeout,
    #[error("Local IP no longer valid")]
    LocalIpInvalid,
    #[error("No local address")]
    LocalAddrMissing,
    #[error("Stream closed by server.")]
    StreamClosedServer,
    #[error("Client stream read failed")]
    ClientStreamRead {
        #[error(std_err)]
        source: RecvError,
    },
    #[error("Client stream write failed")]
    ClientStreamWrite {
        #[error(std_err)]
        source: SendError,
    },
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
enum DialError {
    #[error("timeout (>{timeout:?}) trying to establish a connection")]
    Timeout { timeout: Duration },
    #[error("unable to connect")]
    Connect { source: ConnectError },
}

impl ActiveRelayActor {
    fn new(opts: ActiveRelayActorOptions) -> Self {
        let ActiveRelayActorOptions {
            url,
            prio_inbox_: prio_inbox,
            inbox,
            relay_datagrams_send,
            relay_datagrams_recv,
            connection_opts,
            stop_token,
            metrics,
            my_relay,
            upgrade_failures,
            suspensions,
            interfaces,
        } = opts;
        let relay_map = connection_opts.relay_map.clone();
        let relay_client_builder = Self::create_relay_builder(url.clone(), connection_opts);
        ActiveRelayActor {
            prio_inbox,
            inbox,
            relay_datagrams_recv,
            relay_datagrams_send,
            url,
            relay_client_builder,
            relay_map,
            is_home_relay: false,
            inactive_timeout: Box::pin(time::sleep(RELAY_INACTIVE_CLEANUP_TIME)),
            stop_token,
            metrics,
            my_relay,
            upgrade_failures,
            dial_checks: DialChecks::default(),
            dial_token: None,
            dial_read: 0,
            nudged: None,
            suspended: suspensions.watch(),
            interfaces,
        }
    }

    fn create_relay_builder(
        url: RelayUrl,
        opts: RelayConnectionOptions,
    ) -> relay::client::ClientBuilder {
        let RelayConnectionOptions {
            secret_key,
            #[cfg(not(wasm_browser))]
            dns_resolver,
            proxy_url,
            prefer_ipv6,
            tls_config,
            relay_map: _,
        } = opts;

        let mut builder = relay::client::ClientBuilder::new(
            url,
            secret_key,
            #[cfg(not(wasm_browser))]
            dns_resolver,
        )
        .tls_client_config(tls_config)
        .address_family_selector(move || prefer_ipv6.load(Ordering::Relaxed));
        if let Some(proxy_url) = proxy_url {
            builder = builder.proxy_url(proxy_url);
        }
        builder
    }

    /// The main actor run loop.
    ///
    /// Primarily switches between the dialing and connected states.
    async fn run(mut self) {
        let mut backoff = Self::build_backoff();

        while let Err(err) = self.run_once().await {
            debug!("{err:#}");
            let was_established = matches!(err, RelayConnectionError::Established { .. });
            let failed_upgrade = matches!(
                err,
                RelayConnectionError::Dial { .. } | RelayConnectionError::Handshake { .. }
            );
            let failure = Arc::new(RelayConnectionFailure::new(err));
            if failed_upgrade && self.relay_map.contains(&self.url) {
                self.upgrade_failures.record(&self.url, failure.clone());
            }
            let last_failure = Some(failure);
            self.my_relay.set_status(
                &self.url,
                RelayConnectionState::Disconnected { last_failure },
            );
            if !was_established {
                // If dialing failed, or if the relay connection failed before we received a pong,
                // we wait an exponentially increasing time until we attempt to reconnect again.
                let Some(delay) = backoff.next() else {
                    debug!("retries exceeded");
                    break;
                };
                debug!("retry in {delay:?}");
                if !self.sleep_backoff(delay).await {
                    break;
                }
            } else {
                // If the relay connection remained established long enough so that we received a pong
                // from the relay server, we reset the backoff and attempt to reconnect immediately.
                backoff = Self::build_backoff();
            }
        }
        if !self.relay_map.contains(&self.url) {
            // A relay that left the map keeps no record past its actor.
            self.upgrade_failures.clear(&self.url);
        }
        debug!("exiting");
    }

    /// Waits out a reconnect backoff delay while still answering priority messages.
    ///
    /// Other active relays may query [`ActiveRelayPrioMessage::HasEndpointRoute`] on this
    /// relay while it is backing off, e.g. when [`RelayActor`] is looking for an existing
    /// relay connection to an endpoint. Answering immediately (with `false`, since a
    /// disconnected relay cannot have an endpoint route) keeps that lookup from stalling
    /// for however long is left of this relay's own unrelated backoff.
    ///
    /// The inbox and the inactivity timeout are served as in [`Self::run_dialing`], whose
    /// dial can fail before it gets to them: a check ends the backoff if
    /// [`DialChecks::acts`].
    ///
    /// A backoff after a dial that presented other credentials than the relay map holds now does
    /// not wait at all, and a retry ends one whatever [`DialChecks::retry`] says: the token was
    /// replaced, say because the relay denied the old one, and the next dial presents the new one.
    ///
    /// Returns `false` if the actor should shut down instead of retrying.
    async fn sleep_backoff(&mut self, delay: Duration) -> bool {
        if self.token_replaced() && !self.stop_token.is_cancelled() {
            debug!(
                "The relay map holds other credentials than the last dial presented, no backoff."
            );
            return true;
        }
        let sleep = time::sleep(delay);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                biased;
                _ = self.stop_token.cancelled() => {
                    debug!("Shutdown.");
                    return false;
                }
                msg = self.prio_inbox.recv() => {
                    let Some(msg) = msg else {
                        warn!("Priority inbox closed, shutdown.");
                        return false;
                    };
                    match msg {
                        ActiveRelayPrioMessage::HasEndpointRoute(_peer, sender) => {
                            sender.send(false).ok();
                        }
                    }
                }
                Ok(()) = self.suspended.changed() => {
                    debug!("The device was suspended, ending backoff.");
                    self.nudged = Some(self.interfaces.latest());
                    return true;
                }
                msg = self.inbox.recv() => {
                    let Some(msg) = msg else {
                        debug!("Inbox closed, shutdown.");
                        return false;
                    };
                    match self.handle_msg_while_disconnected(msg) {
                        Some(Nudge::Check { sample }) => {
                            if self.check_acts(sample.clone()) {
                                debug!("Network changed, ending backoff.");
                                self.nudged = Some(sample);
                                return true;
                            }
                            debug!("Same network as a recent check that ended a wait, backing off.");
                        }
                        Some(Nudge::Retry) => {
                            if self.token_replaced() {
                                debug!("Retry asked for with credentials the last dial did not present, ending backoff.");
                                return true;
                            }
                            if self.dial_checks.retry() {
                                debug!("Retry asked for, ending backoff.");
                                return true;
                            }
                            debug!("Retried once already since the last connection, backing off.");
                        }
                        None => {}
                    }
                }
                _ = &mut self.inactive_timeout, if !self.is_home_relay => {
                    debug!(?RELAY_INACTIVE_CLEANUP_TIME, "Inactive, exiting.");
                    return false;
                }
                _ = &mut sleep => return true,
            }
        }
    }

    /// Handles an inbox message while not connected to the relay server.
    ///
    /// Returns the local IPs of a [`ActiveRelayMessage::CheckConnection`]: the network changed,
    /// so a dial in flight may be stuck on a dead socket and a backoff delay is stale; the caller
    /// starts a new dial at once instead of waiting out [`CONNECT_TIMEOUT`] or the delay, unless
    /// [`DialChecks::acts`] says a recent check did so already.
    ///
    /// A [`ActiveRelayMessage::Retry`] returns [`Nudge::Retry`]: only a backoff it ends takes
    /// the one retry per failure episode, see [`DialChecks::retry`], and a dial ignores it.
    fn handle_msg_while_disconnected(&mut self, msg: ActiveRelayMessage) -> Option<Nudge> {
        match msg {
            ActiveRelayMessage::SetHomeRelay(is_home) => {
                self.set_home_relay(is_home);
            }
            ActiveRelayMessage::CheckConnection { sample } => {
                return Some(Nudge::Check { sample });
            }
            ActiveRelayMessage::Retry => return Some(Nudge::Retry),
            #[cfg(test)]
            ActiveRelayMessage::GetLocalAddr(sender) => {
                sender.send(None).ok();
            }
            #[cfg(test)]
            ActiveRelayMessage::PingServer(sender) => {
                drop(sender);
            }
        }
        None
    }

    fn build_backoff() -> impl Backoff {
        ExponentialBuilder::new()
            .with_min_delay(Duration::from_millis(10))
            .with_max_delay(Duration::from_secs(16))
            .with_jitter()
            .without_max_times()
            .build()
    }

    /// Attempt to connect to the relay, and run the connected actor loop.
    ///
    /// Returns `Ok(())` if the actor loop should shut down. Returns an error if dialing failed,
    /// or if the relay connection failed while connected. In both cases, the connection should
    /// be retried with a backoff.
    #[allow(clippy::result_large_err)]
    async fn run_once(&mut self) -> Result<(), RelayConnectionError> {
        self.my_relay
            .set_status(&self.url, RelayConnectionState::Connecting);
        let client = match self.run_dialing().instrument(info_span!("dialing")).await {
            Some(Ok(client)) => client,
            Some(Err(err)) => {
                self.metrics.relay_conns_failed.inc();
                return Err(e!(RelayConnectionError::Dial, err));
            }
            None => return Ok(()),
        };
        self.my_relay
            .set_status(&self.url, RelayConnectionState::Connected);
        self.metrics.relay_conns_success.inc();
        let res = self
            .run_connected(client)
            .instrument(info_span!("connected"))
            .await;
        self.metrics.relay_conns_closed.inc();
        res
    }

    fn reset_inactive_timeout(&mut self) {
        self.inactive_timeout
            .as_mut()
            .reset(Instant::now() + RELAY_INACTIVE_CLEANUP_TIME);
    }

    fn set_home_relay(&mut self, is_home: bool) {
        let prev = std::mem::replace(&mut self.is_home_relay, is_home);
        if self.is_home_relay != prev {
            event!(
                target: "iroh::_events::relay::home_changed",
                Level::DEBUG,
                url = %self.url,
                home_relay = self.is_home_relay,
            );
        }
    }

    /// Actor loop when connecting to the relay server.
    ///
    /// Returns `None` if the actor needs to shut down.  Returns `Some(Ok(client))` when the
    /// connection is established, and `Some(Err(err))` if dialing the relay failed.
    async fn run_dialing(&mut self) -> Option<Result<iroh_relay::client::Client, DialError>> {
        trace!("Actor loop: connecting to relay.");

        // We regularly flush the relay_datagrams_send queue so it is not full of stale
        // packets while reconnecting.  Those datagrams are dropped and the QUIC congestion
        // controller will have to handle this (DISCO packets do not yet have retry).  This
        // is not an ideal mechanism, an alternative approach would be to use
        // e.g. ConcurrentQueue with force_push, though now you might still send very stale
        // packets when eventually connected.  So perhaps this is a reasonable compromise.
        let mut send_datagram_flush = time::interval(UNDELIVERABLE_DATAGRAM_TIMEOUT);
        send_datagram_flush.set_missed_tick_behavior(MissedTickBehavior::Delay);
        send_datagram_flush.reset(); // Skip the immediate interval

        let dialing_fut = self.dial_relay();
        tokio::pin!(dialing_fut);
        loop {
            tokio::select! {
                biased;
                _ = self.stop_token.cancelled() => {
                    debug!("Shutdown.");
                    break None;
                }
                msg = self.prio_inbox.recv() => {
                    let Some(msg) = msg else {
                        warn!("Priority inbox closed, shutdown.");
                        break None;
                    };
                    match msg {
                        ActiveRelayPrioMessage::HasEndpointRoute(_peer, sender) => {
                            sender.send(false).ok();
                        }
                    }
                }
                res = &mut dialing_fut => {
                    match res {
                        Ok(client) => {
                            break Some(Ok(client));
                        }
                        Err(err) => {
                            break Some(Err(err));
                        }
                    }
                }
                Ok(()) = self.suspended.changed() => {
                    debug!("The device was suspended, restarting dial.");
                    self.nudged = Some(self.interfaces.latest());
                    dialing_fut.set(self.dial_relay());
                }
                msg = self.inbox.recv() => {
                    let Some(msg) = msg else {
                        debug!("Inbox closed, shutdown.");
                        break None;
                    };
                    // A retry leaves a dial in flight alone.
                    if let Some(Nudge::Check { sample }) =
                        self.handle_msg_while_disconnected(msg)
                    {
                        if self.check_acts(sample.clone()) {
                            debug!("Network changed, restarting dial.");
                            self.nudged = Some(sample);
                            dialing_fut.set(self.dial_relay());
                        } else {
                            debug!("Same network as a recent check that dialed, letting the dial finish.");
                        }
                    }
                }
                _ = send_datagram_flush.tick() => {
                    self.reset_inactive_timeout();
                    let mut logged = false;
                    while self.relay_datagrams_send.try_recv().is_ok() {
                        if !logged {
                            debug!(?UNDELIVERABLE_DATAGRAM_TIMEOUT, "Dropping datagrams to send.");
                            logged = true;
                        }
                    }
                }
                _ = &mut self.inactive_timeout, if !self.is_home_relay => {
                    debug!(?RELAY_INACTIVE_CLEANUP_TIME, "Inactive, exiting.");
                    break None;
                }
            }
        }
    }

    /// Whether a check that read `sample` makes the actor dial at once. Not if the last dial ran
    /// on that read or a newer one, unless the relay map holds other credentials than that dial
    /// presents; otherwise as [`DialChecks::acts`] says.
    fn check_acts(&mut self, sample: Sample) -> bool {
        let forced = self.token_replaced();
        if !forced && sample.read <= self.dial_read {
            debug!("A check of interfaces the last dial ran on, leaving it alone.");
            return false;
        }
        self.dial_checks.acts(SystemTime::now(), sample.ips, forced)
    }

    /// Whether the relay map holds another auth token for this relay than the last dial presented.
    fn token_replaced(&self) -> bool {
        self.dial_token != self.current_token()
    }

    /// The auth token the relay map holds for this relay now.
    fn current_token(&self) -> Option<String> {
        self.relay_map
            .get(&self.url)
            .and_then(|config| config.auth_token.clone())
    }

    /// Returns a future which will complete once connected to the relay server.
    ///
    /// The future only completes once the connection is established and retries
    /// connections.  It currently does not ever return `Err` as the retries continue
    /// forever.
    // This is using `impl Future` to return a future without a reference to self.
    fn dial_relay(&mut self) -> impl Future<Output = Result<Client, DialError>> + use<> {
        let mut client_builder = self.relay_client_builder.clone();
        self.dial_token = self.current_token();
        // One snapshot for the read the dial counts as its own and, if a check or a suspension
        // asked for it, the interfaces it records for later checks.
        let latest = self.interfaces.latest();
        match self.nudged.take() {
            Some(nudge) => {
                let snapshot = if nudge.read > latest.read {
                    nudge
                } else {
                    latest
                };
                self.dial_read = snapshot.read;
                self.dial_checks.dialed(SystemTime::now(), snapshot.ips);
            }
            None => self.dial_read = latest.read,
        }
        if let Some(token) = self.dial_token.clone() {
            client_builder = client_builder.auth_token(token);
        }
        async move {
            match time::timeout(CONNECT_TIMEOUT, client_builder.connect()).await {
                Ok(Ok(client)) => Ok(client),
                Ok(Err(err)) => Err(e!(DialError::Connect, err)),
                Err(_) => Err(e!(DialError::Timeout {
                    timeout: CONNECT_TIMEOUT
                })),
            }
        }
    }

    /// Runs the actor loop when connected to a relay server.
    ///
    /// Returns `Ok` if the actor needs to shut down.  `Err` is returned if the connection
    /// to the relay server is lost.
    #[allow(clippy::result_large_err)]
    async fn run_connected(
        &mut self,
        client: iroh_relay::client::Client,
    ) -> Result<(), RelayConnectionError> {
        trace!("Actor loop: connected to relay");
        event!(
            target: "iroh::_events::relay::connected",
            Level::DEBUG,
            url = %self.url,
            home_relay = self.is_home_relay,
        );

        let (mut client_stream, client_sink) = client.split();
        let mut client_sink = client_sink.sink_map_err(|e| e!(RunError::ClientStreamWrite, e));

        let mut state = ConnectedRelayState {
            ping_tracker: PingTracker::default(),
            endpoints_present: BTreeSet::new(),
            last_packet_src: None,
            pong_pending: None,
            ping_pending: None,
            established: false,
            rate_limited: false,
            #[cfg(test)]
            test_pong: None,
        };

        // A buffer to pass through multiple datagrams at once as an optimisation.
        let mut send_datagrams_buf = Vec::with_capacity(SEND_DATAGRAM_BATCH_SIZE);

        // Regularly send pings so we know the connection is healthy.
        // The first ping will be sent immediately.
        let mut ping_interval = time::interval(PING_INTERVAL);
        ping_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let res = loop {
            if let Some(data) = state.pong_pending.take() {
                let fut = client_sink.send(ClientToRelayMsg::Pong(data));
                self.run_sending(fut, &mut state, &mut client_stream)
                    .await?;
            }
            if let Some(data) = state.ping_pending.take() {
                let fut = client_sink.send(ClientToRelayMsg::Ping(data));
                self.run_sending(fut, &mut state, &mut client_stream)
                    .await?;
            }
            tokio::select! {
                biased;
                _ = self.stop_token.cancelled() => {
                    debug!("Shutdown.");
                    break Ok(());
                }
                msg = self.prio_inbox.recv() => {
                    let Some(msg) = msg else {
                        warn!("Priority inbox closed, shutdown.");
                        break Ok(());
                    };
                    match msg {
                        ActiveRelayPrioMessage::HasEndpointRoute(peer, sender) => {
                            let has_peer = state.endpoints_present.contains(&peer);
                            sender.send(has_peer).ok();
                        }
                    }
                }
                _ = state.ping_tracker.timeout() => {
                    break Err(e!(RunError::PingTimeout));
                }
                _ = ping_interval.tick() => {
                    if let Some(data) = state.ping_tracker.new_ping() {
                        let fut = client_sink.send(ClientToRelayMsg::Ping(data));
                        self.run_sending(fut, &mut state, &mut client_stream).await?;
                    }
                }
                Ok(()) = self.suspended.changed() => {
                    Self::check_after_suspension(&mut state);
                }
                msg = self.inbox.recv() => {
                    let Some(msg) = msg else {
                        warn!("Inbox closed, shutdown.");
                        break Ok(());
                    };
                    let local_addr = client_stream.local_addr();
                    if let Err(err) = self.handle_msg_while_connected(msg, &mut state, local_addr) {
                        break Err(err);
                    }
                }
                count = self.relay_datagrams_send.recv_many(
                    &mut send_datagrams_buf,
                    SEND_DATAGRAM_BATCH_SIZE,
                ) => {
                    if count == 0 {
                        warn!("Datagram inbox closed, shutdown");
                        break Ok(());
                    };
                    self.reset_inactive_timeout();
                    // TODO(frando): can we avoid the clone here?
                    let metrics = self.metrics.clone();
                    let packet_iter = send_datagrams_buf.drain(..).map(|item| {
                        metrics.send_relay.inc_by(item.datagrams.contents.len() as _);
                        Ok(ClientToRelayMsg::Datagrams {
                            dst_endpoint_id: item.remote_endpoint,
                            datagrams: item.datagrams,
                        })
                    });
                    let mut packet_stream = n0_future::stream::iter(packet_iter);
                    let fut = client_sink.send_all(&mut packet_stream);
                    self.run_sending(fut, &mut state, &mut client_stream).await?;
                }
                msg = client_stream.next() => {
                    let Some(msg) = msg else {
                        break Err(e!(RunError::StreamClosedServer));
                    };
                    match msg {
                        Ok(msg) => {
                            self.handle_relay_msg(msg, &mut state);
                            // reset the ping timer, we have just received a message
                            ping_interval.reset();
                        },
                        Err(err) => break Err(e!(RunError::ClientStreamRead, err)),
                    }
                }
                _ = &mut self.inactive_timeout, if !self.is_home_relay => {
                    debug!("Inactive for {RELAY_INACTIVE_CLEANUP_TIME:?}, exiting (running).");
                    break Ok(());
                }
            }
        };

        if res.is_ok() {
            self.run_closing(client_sink.close()).await;
        }

        res.map_err(|err| state.map_err(err))
    }

    /// Closes the relay connection, answering priority messages until it closes or
    /// [`CLOSE_TIMEOUT`] passes.
    async fn run_closing(&mut self, close: impl Future<Output = Result<(), RunError>>) {
        let mut close = pin!(time::timeout(CLOSE_TIMEOUT, close));
        loop {
            tokio::select! {
                biased;
                res = &mut close => {
                    match res {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => debug!("Failed to close client sink gracefully: {err:#}"),
                        Err(_) => debug!("Relay server did not close within {CLOSE_TIMEOUT:?}."),
                    }
                    return;
                }
                Some(msg) = self.prio_inbox.recv() => {
                    match msg {
                        ActiveRelayPrioMessage::HasEndpointRoute(_peer, sender) => {
                            sender.send(false).ok();
                        }
                    }
                }
            }
        }
    }

    /// Handles a message from the relay server.
    ///
    /// Any message answers a check, not only its pong: a socket that receives is not silent,
    /// and under an upload the check's ping can wait long behind what the socket holds. A
    /// check's ping not sent yet is then not sent. Only its pong answers a periodic ping.
    fn handle_relay_msg(&mut self, msg: RelayToClientMsg, state: &mut ConnectedRelayState) {
        self.handle_relay_msg_inner(msg, state);
        if let Some(data) = state.ping_tracker.answered()
            && state.ping_pending == Some(data)
        {
            state.ping_pending = None;
        }
    }

    fn handle_relay_msg_inner(&mut self, msg: RelayToClientMsg, state: &mut ConnectedRelayState) {
        match msg {
            RelayToClientMsg::Datagrams {
                remote_endpoint_id,
                datagrams,
            } => {
                trace!(len = datagrams.contents.len(), "received msg");
                // If this is a new sender, register a route for this peer.
                if state
                    .last_packet_src
                    .as_ref()
                    .map(|p| *p != remote_endpoint_id)
                    .unwrap_or(true)
                {
                    // Avoid map lookup with high throughput single peer.
                    state.last_packet_src = Some(remote_endpoint_id);
                    state.endpoints_present.insert(remote_endpoint_id);
                }

                if let Err(err) = self.relay_datagrams_recv.try_send(RelayRecvDatagram {
                    url: self.url.clone(),
                    src: remote_endpoint_id,
                    datagrams,
                }) {
                    warn!("Dropping received relay packet: {err:#}");
                }
            }
            RelayToClientMsg::EndpointGone(endpoint_id) => {
                state.endpoints_present.remove(&endpoint_id);
            }
            RelayToClientMsg::Ping(data) => state.pong_pending = Some(data),
            RelayToClientMsg::Pong(data) => {
                #[cfg(test)]
                {
                    if let Some((expected_data, sender)) = state.test_pong.take() {
                        if data == expected_data {
                            sender.send(()).ok();
                        } else {
                            state.test_pong = Some((expected_data, sender));
                        }
                    }
                }
                state.ping_tracker.pong_received(data);
                if !state.established {
                    self.upgrade_failures.clear(&self.url);
                    self.dial_checks.established();
                }
                state.established = true;
            }
            RelayToClientMsg::Status(status) => match status {
                Status::Healthy => info!("Relay server reports: {status}"),
                Status::RateLimited => {
                    warn!("{status}");
                    // The relay sends this at most once per connection, but do not rely
                    // on the remote for the metric to count connections.
                    if !state.rate_limited {
                        state.rate_limited = true;
                        self.metrics.relay_conns_ratelimited.inc();
                    }
                }
                _ => warn!("Relay server reports problem: {status}"),
            },
            RelayToClientMsg::Restarting { .. } => {
                trace!("Ignoring {msg:?}")
            }
            // Deprecated variants, kept for backwards compatibility with older relay protocol versions.
            RelayToClientMsg::Health { problem } => {
                warn!("Relay server reports problem: {problem}");
            }
            _ => unreachable!(
                "got unknown RelayToClientMsg but iroh is released in sync with iroh-relay"
            ),
        }
    }

    /// A suspension of the device can have killed the connection's socket: it proves itself
    /// within a check's deadline, with a ping the connected loop sends next.
    fn check_after_suspension(state: &mut ConnectedRelayState) {
        debug!("The device was suspended, checking the connection.");
        if let Some(data) = state.ping_tracker.check() {
            state.ping_pending = Some(data);
        }
    }

    /// Handles an inbox message while connected, in [`Self::run_connected`] or while a send is
    /// in flight in [`Self::run_sending`].
    ///
    /// A ping it starts goes to [`ConnectedRelayState::ping_pending`], which the connected loop
    /// sends next: a send in flight stays the only writer, and a check's deadline runs from the
    /// check even while that send is blocked.
    fn handle_msg_while_connected(
        &mut self,
        msg: ActiveRelayMessage,
        state: &mut ConnectedRelayState,
        local_addr: Option<SocketAddr>,
    ) -> Result<(), RunError> {
        match msg {
            // A retry is for a relay that failed: this one is connected.
            ActiveRelayMessage::Retry => {}
            ActiveRelayMessage::SetHomeRelay(is_home) => {
                self.set_home_relay(is_home);
                // We are connected, so if we just became the home relay, publish `Connected`
                // (the `RelayActor` only sets `Connecting` on the URL change since it cannot
                // know our actual state).
                if is_home {
                    self.my_relay
                        .set_status(&self.url, RelayConnectionState::Connected);
                }
            }
            ActiveRelayMessage::CheckConnection { sample } if sample.read <= self.dial_read => {
                debug!("A check of interfaces this connection's dial ran on, ignoring it.");
            }
            ActiveRelayMessage::CheckConnection { sample } => match local_addr {
                Some(addr) if sample.ips.contains(&addr.ip()) => {
                    if let Some(data) = state.ping_tracker.check() {
                        state.ping_pending = Some(data);
                    }
                }
                Some(_) => return Err(e!(RunError::LocalIpInvalid)),
                None => return Err(e!(RunError::LocalAddrMissing)),
            },
            #[cfg(test)]
            ActiveRelayMessage::GetLocalAddr(sender) => {
                sender.send(local_addr).ok();
            }
            #[cfg(test)]
            ActiveRelayMessage::PingServer(sender) => {
                let data = rand::random();
                state.test_pong = Some((data, sender));
                state.ping_pending = Some(data);
            }
        }
        Ok(())
    }

    /// Run the actor main loop while sending to the relay server.
    ///
    /// While sending the actor does not read the datagrams to send, and inbox messages that
    /// ask for a ping leave it in [`ConnectedRelayState::ping_pending`]: nothing else writes
    /// to the relay server until this send is done.  It still reads the inbox, so a
    /// [`ActiveRelayMessage::CheckConnection`] arms its ping deadline on a socket whose send
    /// is blocked.
    ///
    /// # Returns
    ///
    /// On `Err` the relay connection should be disconnected.  An `Ok` return means either
    /// the actor should shut down, consult the [`ActiveRelayActor::stop_token`] and
    /// [`ActiveRelayActor::inactive_timeout`] for this, or the send was successful.
    #[instrument(name = "tx", skip_all)]
    #[allow(clippy::result_large_err)]
    async fn run_sending<T>(
        &mut self,
        sending_fut: impl Future<Output = Result<T, RunError>>,
        state: &mut ConnectedRelayState,
        client_stream: &mut iroh_relay::client::ClientStream,
    ) -> Result<(), RelayConnectionError> {
        // we use the same time as for our ping interval
        let send_timeout = PING_INTERVAL;

        let mut timeout = pin!(time::sleep(send_timeout));
        let mut sending_fut = pin!(sending_fut);
        let res = loop {
            tokio::select! {
                biased;
                _ = self.stop_token.cancelled() => {
                    break Ok(());
                }
                _ = &mut timeout => {
                    break Err(e!(RunError::SendTimeout));
                }
                msg = self.prio_inbox.recv() => {
                    let Some(msg) = msg else {
                        warn!("Priority inbox closed, shutdown.");
                        break Ok(());
                    };
                    match msg {
                        ActiveRelayPrioMessage::HasEndpointRoute(peer, sender) => {
                            let has_peer = state.endpoints_present.contains(&peer);
                            sender.send(has_peer).ok();
                        }
                    }
                }
                res = &mut sending_fut => {
                    match res {
                        Ok(_) => break Ok(()),
                        Err(err) => break Err(err),
                    }
                }
                _ = state.ping_tracker.timeout() => {
                    break Err(e!(RunError::PingTimeout));
                }
                Ok(()) = self.suspended.changed() => {
                    Self::check_after_suspension(state);
                }
                msg = self.inbox.recv() => {
                    let Some(msg) = msg else {
                        warn!("Inbox closed, shutdown.");
                        break Ok(());
                    };
                    let local_addr = client_stream.local_addr();
                    if let Err(err) = self.handle_msg_while_connected(msg, state, local_addr) {
                        break Err(err);
                    }
                }
                // No need to read the datagrams to send.
                msg = client_stream.next() => {
                    let Some(msg) = msg else {
                        break Err(e!(RunError::StreamClosedServer));
                    };
                    match msg {
                        Ok(msg) => self.handle_relay_msg(msg, state),
                        Err(err) => break Err(e!(RunError::ClientStreamRead, err)),
                    }
                }
                _ = &mut self.inactive_timeout, if !self.is_home_relay => {
                    debug!("Inactive for {RELAY_INACTIVE_CLEANUP_TIME:?}, exiting (sending).");
                    break Ok(());
                }
            }
        };
        res.map_err(|err| state.map_err(err))
    }
}

/// Shared state when the [`ActiveRelayActor`] is connected to a relay server.
///
/// Common state between [`ActiveRelayActor::run_connected`] and
/// [`ActiveRelayActor::run_sending`].
#[derive(Debug)]
struct ConnectedRelayState {
    /// Tracks pings we have sent, awaits pong replies.
    ping_tracker: PingTracker,
    /// Endpoints which are reachable via this relay server.
    endpoints_present: BTreeSet<EndpointId>,
    /// The [`EndpointId`] from whom we received the last packet.
    ///
    /// This is to avoid a slower lookup in the [`ConnectedRelayState::endpoints_present`] map
    /// when we are only communicating to a single remote endpoint.
    last_packet_src: Option<EndpointId>,
    /// A pong we need to send ASAP.
    pong_pending: Option<[u8; 8]>,
    /// A ping started while a send was in flight, to send once it is done.
    ping_pending: Option<[u8; 8]>,
    /// Whether the connection is to be considered established.
    ///
    /// This is set to `true` once a pong was received from the server.
    established: bool,
    /// Whether the relay reported that it is rate-limiting this connection.
    ///
    /// Used to count each affected connection only once.
    rate_limited: bool,
    #[cfg(test)]
    test_pong: Option<([u8; 8], oneshot::Sender<()>)>,
}

impl ConnectedRelayState {
    /// A connection that ends before its first pong failed its attempt, whatever deadline ended
    /// it: it is recorded and backed off like a failed dial.
    fn map_err(&self, error: RunError) -> RelayConnectionError {
        if self.established {
            e!(RelayConnectionError::Established, error)
        } else {
            e!(RelayConnectionError::Handshake, error)
        }
    }
}

pub(super) enum RelayActorMessage {
    MaybeCloseRelaysOnRebind,
    NetworkChange {
        report: Report,
    },
    /// Trigger an immediate health check on all relay connections.
    ///
    /// Sent after a major network change to detect broken connections faster
    /// using RTT-based timeouts instead of the default 5s ping timeout.
    CheckConnectionAfterNetworkChange,
    /// Ask the actor of this relay, if there is one, to dial now if it is backing off, without
    /// touching any other relay: [`ActiveRelayMessage::Retry`].
    Retry(RelayUrl),
}

#[derive(Debug, Clone)]
pub(crate) struct RelaySendItem {
    /// The destination for the datagrams.
    pub(crate) remote_endpoint: EndpointId,
    /// The home relay of the remote endpoint.
    pub(crate) url: RelayUrl,
    /// One or more datagrams to send.
    pub(crate) datagrams: Datagrams,
}

pub(super) struct RelayActor {
    config: Config,
    /// Queue on which to put received datagrams.
    relay_datagram_recv_queue: mpsc::Sender<RelayRecvDatagram>,
    /// The actors managing each currently used relay server.
    ///
    /// These actors will exit when they have any inactivity.  Otherwise they will keep
    /// trying to maintain a connection to the relay server as needed.
    active_relays: BTreeMap<RelayUrl, ActiveRelayHandle>,
    /// The tasks for the [`ActiveRelayActor`]s in `active_relays` above.
    active_relay_tasks: JoinSet<()>,
    /// The reads of the interfaces for connection checks, which run beside the loop, so a hung
    /// one stalls no message and no dial.
    check_reads: JoinSet<Sample>,
    /// The read of the newest sample sent in a connection check: a read that ends after a newer
    /// one's check is dropped.
    last_check_read: u64,
    cancel_token: CancellationToken,
}

#[derive(Debug, Clone)]
pub(crate) struct Config {
    pub my_relay: HomeRelayWatch,
    /// Relays whose connection failed before it was established, shared with net_report.
    pub upgrade_failures: RelayUpgradeFailures,
    /// The suspensions the caller reported, which every relay actor watches.
    pub suspensions: Suspensions,
    /// The local interfaces, which every relay actor reads.
    pub interfaces: Interfaces,
    pub secret_key: SecretKey,
    #[cfg(not(wasm_browser))]
    pub dns_resolver: DnsResolver,
    /// Proxy
    pub proxy_url: Option<Url>,
    /// If the last net_report report, reports IPv6 to be available.
    pub ipv6_reported: Arc<AtomicBool>,
    pub tls_config: rustls::ClientConfig,
    pub metrics: Arc<SocketMetrics>,
    /// Per-relay configuration. Consulted when starting a connection to
    /// look up the auth token and any future per-relay options.
    pub relay_map: RelayMap,
}

/// Connection state of the home relay.
///
/// Published via [`HomeRelayWatch`] so that [`Endpoint::online`] and the public
/// [`Endpoint::home_relay_status`] watcher can observe the connection state.
/// This type is `pub(crate)`; the public surface lives on
/// [`crate::endpoint::RelayStatus`], and this enum is intentionally free to
/// evolve without affecting the public API.
///
/// [`Endpoint::online`]: crate::Endpoint::online
/// [`Endpoint::home_relay_status`]: crate::Endpoint::home_relay_status
#[derive(Debug, Clone)]
pub(crate) enum RelayConnectionState {
    /// Dialing or performing the relay handshake.
    Connecting,
    /// Connected and handshaked.
    Connected,
    /// Not connected. Either the connection was lost after having been
    /// established, or an attempt to connect failed.
    ///
    /// `last_failure` carries the most recent connection failure, if any. The
    /// initial transition into this state (before any attempt has produced
    /// an error) carries `None`.
    ///
    /// The `Arc` is compared by pointer identity: each new failure produces
    /// a fresh allocation, so the watcher fires on every new error.
    Disconnected {
        last_failure: Option<Arc<RelayConnectionFailure>>,
    },
}

impl RelayConnectionState {
    pub(crate) fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }

    pub(crate) fn last_failure(&self) -> Option<&RelayConnectionFailure> {
        match self {
            Self::Disconnected { last_failure } => last_failure.as_deref(),
            _ => None,
        }
    }
}

impl PartialEq for RelayConnectionState {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Connecting, Self::Connecting) | (Self::Connected, Self::Connected) => true,
            (Self::Disconnected { last_failure: a }, Self::Disconnected { last_failure: b }) => {
                match (a, b) {
                    (None, None) => true,
                    (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

impl Eq for RelayConnectionState {}

/// A failed attempt to connect to a relay server, or a lost connection.
///
/// Contains the type-erased error, together with whatever we could classify from it
/// while the concrete error type was still at hand.
#[derive(Debug)]
pub(crate) struct RelayConnectionFailure {
    error: AnyError,
    auth_denied_reason: Option<String>,
}

impl RelayConnectionFailure {
    fn new(error: RelayConnectionError) -> Self {
        Self {
            auth_denied_reason: auth_denied_reason(&error).map(ToOwned::to_owned),
            error: AnyError::from(error),
        }
    }

    /// Returns the type-erased error.
    pub(crate) fn error(&self) -> &AnyError {
        &self.error
    }

    /// Returns the reason if the relay server denied our authentication.
    pub(crate) fn auth_denied_reason(&self) -> Option<&str> {
        self.auth_denied_reason.as_deref()
    }
}

/// Returns the reason if `error` was caused by the relay server denying our authentication:
/// the reason its access check after the handshake gave, or `401 Unauthorized` if it refused the
/// upgrade.
fn auth_denied_reason(error: &RelayConnectionError) -> Option<&str> {
    match error {
        RelayConnectionError::Dial {
            source:
                DialError::Connect {
                    source: ConnectError::Unauthorized { .. },
                    ..
                },
            ..
        } => Some("401 Unauthorized"),
        RelayConnectionError::Dial {
            source:
                DialError::Connect {
                    source:
                        ConnectError::Handshake {
                            source: handshake::Error::ServerDeniedAuth { reason, .. },
                            ..
                        },
                    ..
                },
            ..
        } => Some(reason),
        _ => None,
    }
}

/// Shared watchable for the home relay URL and connection status.
///
/// Owned by [`RelayActor`] and cloned into each [`ActiveRelayActor`].
///
/// # Write discipline
///
/// The [`RelayActor`] writes the URL (via [`Self::set`] and [`Self::clear`]).
/// Each [`ActiveRelayActor`] updates only the status (via [`Self::set_status`]),
/// which guards against stale writes: if another relay has become home since this actor
/// was designated, the write is silently dropped.
#[derive(Debug, Clone)]
pub(crate) struct HomeRelayWatch {
    inner: Watchable<Option<RelayStatus>>,
}

impl Default for HomeRelayWatch {
    fn default() -> Self {
        Self {
            inner: Watchable::new(None),
        }
    }
}

impl HomeRelayWatch {
    /// Set the home relay URL and status. Used by [`RelayActor`] on relay changes.
    fn set(&self, url: RelayUrl, state: RelayConnectionState) {
        let _ = self.inner.set(Some(RelayStatus::new(url, state)));
    }

    /// Clear the home relay (no preferred relay). Used by [`RelayActor`].
    fn clear(&self) {
        let _ = self.inner.set(None);
    }

    /// Update the status, but only if `url` is still the current home relay.
    ///
    /// This is the only write method [`ActiveRelayActor`] should use. It prevents a
    /// demoted actor from overwriting a newer home relay's status: the [`RelayActor`]
    /// updates the URL in the watchable *before* sending `SetHomeRelay(false)`, so by
    /// the time the old actor tries to write, the URL no longer matches.
    fn set_status(&self, url: &RelayUrl, state: RelayConnectionState) {
        if self.inner.get().as_ref().map(RelayStatus::url) == Some(url) {
            let _ = self.inner.set(Some(RelayStatus::new(url.clone(), state)));
        }
    }

    fn get(&self) -> Option<RelayStatus> {
        self.inner.get()
    }

    pub(crate) fn watch(&self) -> n0_watcher::Direct<Option<RelayStatus>> {
        self.inner.watch()
    }
}

/// The relay map's relays whose latest connection failed before it was established (a
/// failed dial or relay handshake), each with that failure and when it happened.
///
/// Each [`ActiveRelayActor`] of a relay in the relay map records its relay's failure and
/// clears it once a connection is established (its first pong); a relay outside the map (a
/// peer's) is never recorded, and an actor whose relay has left the map clears its record
/// when it ends. A lost established connection, or a failed connection check, is not
/// recorded. net_report reads this to pass over a failing relay while another relay is
/// eligible, so a relay that answers probes but refuses connections does not stay home.
///
/// The record that starts a failure episode (its relay was not recorded) also wakes
/// [`Self::first_failure`], which the socket actor answers with a full report: the request is
/// made where the failure is recorded, so an episode that starts and ends between two reads
/// of the map is not missed.
#[derive(Debug, Clone)]
pub(crate) struct RelayUpgradeFailures {
    inner: Watchable<BTreeMap<RelayUrl, UpgradeFailure>>,
    /// Serializes the read-modify-write of `inner` between actors.
    lock: Arc<std::sync::Mutex<()>>,
    first_failure: Arc<Notify>,
}

/// One relay's latest failed connection, see [`RelayUpgradeFailures`].
#[derive(Debug, Clone)]
pub(crate) struct UpgradeFailure {
    pub(crate) failure: Arc<RelayConnectionFailure>,
    pub(crate) at: Instant,
}

impl PartialEq for UpgradeFailure {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.failure, &other.failure) && self.at == other.at
    }
}

impl Eq for UpgradeFailure {}

impl Default for RelayUpgradeFailures {
    fn default() -> Self {
        Self {
            inner: Watchable::new(BTreeMap::new()),
            lock: Default::default(),
            first_failure: Default::default(),
        }
    }
}

impl RelayUpgradeFailures {
    pub(crate) fn record(&self, url: &RelayUrl, failure: Arc<RelayConnectionFailure>) {
        let _guard = self.lock.lock().expect("poisoned");
        let mut failures = self.inner.get();
        let previous = failures.insert(
            url.clone(),
            UpgradeFailure {
                failure,
                at: Instant::now(),
            },
        );
        let _ = self.inner.set(failures);
        if previous.is_none() {
            // Stores a permit if the socket actor is busy, so the request is not lost.
            self.first_failure.notify_one();
        }
    }

    /// Completes once a relay's failure episode has started since the last time it completed
    /// (once for any number of episodes in between).
    pub(crate) async fn first_failure(&self) {
        self.first_failure.notified().await
    }

    fn clear(&self, url: &RelayUrl) {
        let _guard = self.lock.lock().expect("poisoned");
        let mut failures = self.inner.get();
        if failures.remove(url).is_some() {
            let _ = self.inner.set(failures);
        }
    }

    pub(crate) fn get(&self) -> BTreeMap<RelayUrl, UpgradeFailure> {
        self.inner.get()
    }

    /// Records a dial timeout for `url`, as its actor would.
    #[cfg(test)]
    pub(crate) fn record_dial_timeout(&self, url: &RelayUrl) {
        let error = e!(
            RelayConnectionError::Dial,
            e!(DialError::Timeout {
                timeout: CONNECT_TIMEOUT
            })
        );
        self.record(url, Arc::new(RelayConnectionFailure::new(error)));
    }

    /// Clears `url`, as its actor does once a connection is established.
    #[cfg(test)]
    pub(crate) fn clear_for_test(&self, url: &RelayUrl) {
        self.clear(url);
    }

    pub(crate) fn watch(&self) -> n0_watcher::Direct<BTreeMap<RelayUrl, UpgradeFailure>> {
        self.inner.watch()
    }
}

impl RelayActor {
    pub(super) fn new(
        config: Config,
        relay_datagram_recv_queue: mpsc::Sender<RelayRecvDatagram>,
        cancel_token: CancellationToken,
    ) -> Self {
        Self {
            config,
            relay_datagram_recv_queue,
            active_relays: Default::default(),
            active_relay_tasks: JoinSet::new(),
            check_reads: JoinSet::new(),
            last_check_read: 0,
            cancel_token,
        }
    }

    pub(super) async fn run(
        mut self,
        mut receiver: mpsc::Receiver<RelayActorMessage>,
        mut datagram_send_channel: mpsc::Receiver<RelaySendItem>,
    ) {
        // When this future is present, it is sending pending datagrams to an
        // ActiveRelayActor.  We can not process further datagrams during this time.
        let mut datagram_send_fut = std::pin::pin!(MaybeFuture::None);

        // A first read of the interfaces runs beside the loop, so a hung one stalls no dial.
        let interfaces = self.config.interfaces.clone();
        let mut first_read = std::pin::pin!(MaybeFuture::Some(async move {
            interfaces.read().await;
        }));

        loop {
            tokio::select! {
                biased;
                _ = self.cancel_token.cancelled() => {
                    debug!("shutting down");
                    break;
                }
                Some(res) = self.active_relay_tasks.join_next() => {
                    log_active_relay_task_result(res);
                    self.reap_active_relays();
                }
                Some(res) = self.check_reads.join_next() => {
                    if let Ok(sample) = res {
                        let token = self.cancel_token.child_token();
                        token.run_until_cancelled(self.send_check_connection(sample)).await;
                    }
                }
                msg = receiver.recv() => {
                    let Some(msg) = msg else {
                        debug!("Inbox dropped, shutting down.");
                        break;
                    };
                    let cancel_token = self.cancel_token.child_token();
                    cancel_token.run_until_cancelled(self.handle_msg(msg)).await;
                }
                // Only poll for new datagrams if we are not blocked on sending them.
                item = datagram_send_channel.recv(), if datagram_send_fut.is_none() => {
                    let Some(item) = item else {
                        debug!("Datagram send channel dropped, shutting down.");
                        break;
                    };
                    let token = self.cancel_token.child_token();
                    if let Some(Some(fut)) = token.run_until_cancelled(
                        self.try_send_datagram(item)
                    ).await {
                        datagram_send_fut.as_mut().set_future(fut);
                    }
                }
                // Only poll this future if it is in use.
                _ = &mut datagram_send_fut, if datagram_send_fut.is_some() => {
                    datagram_send_fut.as_mut().set_none();
                }
                _ = &mut first_read, if first_read.is_some() => {
                    first_read.as_mut().set_none();
                }
            }
        }

        // try shutdown
        if time::timeout(Duration::from_secs(3), self.close_all_active_relays())
            .await
            .is_err()
        {
            warn!("Failed to shut down all ActiveRelayActors");
        }
    }

    async fn handle_msg(&mut self, msg: RelayActorMessage) {
        match msg {
            RelayActorMessage::NetworkChange { report } => {
                self.on_network_change(report).await;
            }
            RelayActorMessage::MaybeCloseRelaysOnRebind => {
                self.maybe_close_relays_on_rebind();
            }
            RelayActorMessage::CheckConnectionAfterNetworkChange => {
                self.start_check_connection();
            }
            RelayActorMessage::Retry(url) => {
                if let Some(handle) = self.active_relays.get(&url) {
                    handle.inbox_addr.send(ActiveRelayMessage::Retry).await.ok();
                }
            }
        }
    }

    /// Sends datagrams to the correct [`ActiveRelayActor`], or returns a future.
    ///
    /// If the datagram can not be sent immediately, because the destination channel is
    /// full, a future is returned that will complete once the datagrams have been sent to
    /// the [`ActiveRelayActor`].
    async fn try_send_datagram(
        &mut self,
        item: RelaySendItem,
    ) -> Option<impl Future<Output = ()> + use<>> {
        let url = item.url.clone();
        let handle = self
            .active_relay_handle_for_endpoint(&item.url, &item.remote_endpoint)
            .await;
        match handle.datagrams_send_queue.try_send(item) {
            Ok(()) => None,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                warn!(?url, "Dropped datagram(s): ActiveRelayActor closed.");
                None
            }
            Err(mpsc::error::TrySendError::Full(item)) => {
                let sender = handle.datagrams_send_queue.clone();
                let fut = async move {
                    if sender.send(item).await.is_err() {
                        warn!(?url, "Dropped datagram(s): ActiveRelayActor closed.");
                    }
                };
                Some(fut)
            }
        }
    }

    async fn on_network_change(&mut self, report: Report) {
        let prev = self.config.my_relay.get();
        let prev_url = prev.as_ref().map(RelayStatus::url);
        if report.preferred_relay.as_ref() == prev_url {
            // No change.
            return;
        }

        if let Some(relay_url) = report.preferred_relay {
            self.config.metrics.relay_home_change.inc();

            // On change, notify all currently connected relay servers and
            // start connecting to our home relay if we are not already.
            info!("home is now relay {}, was {:?}", relay_url, prev_url);
            // Publish `Connecting` initially. If an `ActiveRelayActor` already
            // exists for this URL it will republish its actual status (e.g.
            // `Connected`) when it receives the `SetHomeRelay(true)` message
            // sent below.
            self.config
                .my_relay
                .set(relay_url.clone(), RelayConnectionState::Connecting);
            self.set_home_relay(relay_url).await;
        } else {
            self.config.my_relay.clear();
        }
    }

    async fn set_home_relay(&mut self, home_url: RelayUrl) {
        let home_url_ref = &home_url;
        n0_future::join_all(self.active_relays.iter().map(|(url, handle)| async move {
            let is_preferred = url == home_url_ref;
            handle
                .inbox_addr
                .send(ActiveRelayMessage::SetHomeRelay(is_preferred))
                .await
                .ok()
        }))
        .await;
        // Ensure we have an ActiveRelayActor for the current home relay.
        self.active_relay_handle(home_url);
    }

    /// Returns the handle for the [`ActiveRelayActor`] to reach `remote_endpoint`.
    ///
    /// The endpoint is expected to be reachable on `url`, but if no [`ActiveRelayActor`] for
    /// `url` exists but another existing [`ActiveRelayActor`] already knows about the endpoint,
    /// that other endpoint is used.
    async fn active_relay_handle_for_endpoint(
        &mut self,
        url: &RelayUrl,
        remote_endpoint: &EndpointId,
    ) -> ActiveRelayHandle {
        if let Some(handle) = self.active_relays.get(url) {
            return handle.clone();
        }

        let mut found_relay: Option<RelayUrl> = None;
        // If we don't have an open connection to the remote endpoint's home relay, see if
        // we have an open connection to a relay endpoint where we'd heard from that peer
        // already.  E.g. maybe they dialed our home relay recently.
        {
            // Futures which return Some(RelayUrl) if the relay knows about the remote endpoint.
            let check_futs = self.active_relays.iter().map(|(url, handle)| async move {
                let (tx, rx) = oneshot::channel();
                handle
                    .prio_inbox_addr
                    .send(ActiveRelayPrioMessage::HasEndpointRoute(
                        *remote_endpoint,
                        tx,
                    ))
                    .await
                    .ok();
                match rx.await {
                    Ok(true) => Some(url.clone()),
                    _ => None,
                }
            });
            let mut futures = FuturesUnorderedBounded::from_iter(check_futs);
            while let Some(maybe_url) = futures.next().await {
                if maybe_url.is_some() {
                    found_relay = maybe_url;
                    break;
                }
            }
        }
        let url = found_relay.unwrap_or(url.clone());
        self.active_relay_handle(url)
    }

    /// Returns the handle of the [`ActiveRelayActor`].
    fn active_relay_handle(&mut self, url: RelayUrl) -> ActiveRelayHandle {
        match self.active_relays.get(&url) {
            Some(e) => e.clone(),
            None => {
                let handle = self.start_active_relay(url.clone());
                if Some(&url) == self.config.my_relay.get().as_ref().map(RelayStatus::url)
                    && let Err(err) = handle
                        .inbox_addr
                        .try_send(ActiveRelayMessage::SetHomeRelay(true))
                {
                    error!("Home relay not set, send to new actor failed: {err:#}.");
                }
                self.active_relays.insert(url, handle.clone());
                self.log_active_relay();
                handle
            }
        }
    }

    fn start_active_relay(&mut self, url: RelayUrl) -> ActiveRelayHandle {
        debug!(?url, "Adding relay connection");

        let connection_opts = RelayConnectionOptions {
            secret_key: self.config.secret_key.clone(),
            #[cfg(not(wasm_browser))]
            dns_resolver: self.config.dns_resolver.clone(),
            proxy_url: self.config.proxy_url.clone(),
            prefer_ipv6: self.config.ipv6_reported.clone(),
            tls_config: self.config.tls_config.clone(),
            relay_map: self.config.relay_map.clone(),
        };

        // TODO: Replace 64 with PER_CLIENT_SEND_QUEUE_DEPTH once that's unused
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(64);
        let (prio_inbox_tx, prio_inbox_rx) = mpsc::channel(32);
        let (inbox_tx, inbox_rx) = mpsc::channel(64);
        let span = info_span!("active-relay", %url);
        let opts = ActiveRelayActorOptions {
            url,
            prio_inbox_: prio_inbox_rx,
            inbox: inbox_rx,
            relay_datagrams_send: send_datagram_rx,
            relay_datagrams_recv: self.relay_datagram_recv_queue.clone(),
            connection_opts,
            stop_token: self.cancel_token.child_token(),
            metrics: self.config.metrics.clone(),
            my_relay: self.config.my_relay.clone(),
            upgrade_failures: self.config.upgrade_failures.clone(),
            suspensions: self.config.suspensions.clone(),
            interfaces: self.config.interfaces.clone(),
        };
        let actor = ActiveRelayActor::new(opts);
        self.active_relay_tasks.spawn(
            async move {
                actor.run().await;
            }
            .instrument(span),
        );
        let handle = ActiveRelayHandle {
            prio_inbox_addr: prio_inbox_tx,
            inbox_addr: inbox_tx,
            datagrams_send_queue: send_datagram_tx,
        };
        self.log_active_relay();
        handle
    }

    /// Closes the relay connections not originating from a local IP address.
    ///
    /// Called in response to a rebind, any relay connection originating from an address
    /// that's not known to be currently a local IP address should be closed.  All the other
    /// relay connections are pinged.
    fn maybe_close_relays_on_rebind(&mut self) {
        self.start_check_connection();
        self.log_active_relay();
    }

    /// Starts a read of the local IPs beside the loop, whose sample
    /// [`Self::send_check_connection`] sends once it ends.
    fn start_check_connection(&mut self) {
        let interfaces = self.config.interfaces.clone();
        self.check_reads
            .spawn(async move { interfaces.read().await });
    }

    /// Sends a [`ActiveRelayMessage::CheckConnection`] with `sample` to all active relays,
    /// unless a newer read's check went first.
    async fn send_check_connection(&mut self, sample: Sample) {
        if sample.read <= self.last_check_read {
            return;
        }
        self.last_check_read = sample.read;
        let send_futs = self.active_relays.values().map(|handle| {
            let sample = sample.clone();
            async move {
                handle
                    .inbox_addr
                    .send(ActiveRelayMessage::CheckConnection { sample })
                    .await
                    .ok();
            }
        });
        n0_future::join_all(send_futs).await;
    }

    /// Cleans up [`ActiveRelayActor`]s which have stopped running.
    fn reap_active_relays(&mut self) {
        self.active_relays
            .retain(|_url, handle| !handle.inbox_addr.is_closed());

        // Make sure home relay exists
        if let Some(status) = self.config.my_relay.get() {
            self.active_relay_handle(status.url().clone());
        }
        self.log_active_relay();
    }

    /// Stops all [`ActiveRelayActor`]s and awaits for them to finish.
    async fn close_all_active_relays(&mut self) {
        self.cancel_token.cancel();
        let mut tasks = std::mem::take(&mut self.active_relay_tasks);
        // Drain instead of `join_all`, which panics on any `JoinError`.
        while let Some(res) = tasks.join_next().await {
            log_active_relay_task_result(res);
        }

        self.log_active_relay();
    }

    fn log_active_relay(&self) {
        debug!("{} active relay conns{}", self.active_relays.len(), {
            let mut s = String::new();
            if !self.active_relays.is_empty() {
                s += ":";
                for endpoint in self.active_relay_sorted() {
                    s += &format!(" relay-{endpoint}");
                }
            }
            s
        });
    }

    fn active_relay_sorted(&self) -> impl Iterator<Item = RelayUrl> + use<> {
        let mut ids: Vec<_> = self.active_relays.keys().cloned().collect();
        ids.sort();

        ids.into_iter()
    }
}

/// Reports how one [`ActiveRelayActor`] task ended, in the run loop and on shutdown.
fn log_active_relay_task_result(res: Result<(), JoinError>) {
    match res {
        Ok(()) => (),
        Err(err) if err.is_panic() => error!("ActiveRelayActor task panicked: {err:#?}"),
        Err(err) if err.is_cancelled() => error!("ActiveRelayActor cancelled: {err:#?}"),
        Err(err) => error!("ActiveRelayActor failed: {err:#?}"),
    }
}

/// Handle to one [`ActiveRelayActor`].
#[derive(Debug, Clone)]
struct ActiveRelayHandle {
    prio_inbox_addr: mpsc::Sender<ActiveRelayPrioMessage>,
    inbox_addr: mpsc::Sender<ActiveRelayMessage>,
    datagrams_send_queue: mpsc::Sender<RelaySendItem>,
}

/// A single datagram received from a relay server.
///
/// This could be either a QUIC or DISCO packet.
#[derive(Debug)]
pub(crate) struct RelayRecvDatagram {
    pub(crate) url: RelayUrl,
    pub(crate) src: EndpointId,
    pub(crate) datagrams: Datagrams,
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, atomic::AtomicBool},
        time::Duration,
    };

    use iroh_base::{EndpointId, RelayUrl, SecretKey};
    use iroh_relay::{
        PingTracker, RelayConfig,
        protos::relay::Datagrams,
        server::{Access, AccessControl, ClientRequest},
        tls::{CaTlsConfig, default_provider},
    };
    use n0_error::{AnyError as Error, Result, StackResultExt, StdResultExt};
    use n0_tracing_test::traced_test;
    use tokio::sync::{mpsc, oneshot};
    use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
    use tracing::{Instrument, info, info_span};

    use super::{
        ActiveRelayActor, ActiveRelayActorOptions, ActiveRelayMessage, ActiveRelayPrioMessage,
        Config, RELAY_INACTIVE_CLEANUP_TIME, RelayActor, RelayActorMessage, RelayConnectionOptions,
        RelayMap, RelayRecvDatagram, RelaySendItem, Sample, UNDELIVERABLE_DATAGRAM_TIMEOUT,
    };
    use crate::{
        dns::DnsResolver,
        metrics::SocketMetrics,
        test_utils::{
            self,
            relay_proxies::{pong_dropping_proxy, run_plain_relay_server},
        },
    };

    /// Abort stands in for the runtime drop that triggers this in the wild:
    /// `join_next` yields a cancelled `JoinError` either way.
    #[tokio::test]
    #[traced_test]
    async fn close_all_active_relays_survives_a_cancelled_task() {
        let (relay_datagram_recv_queue, _recv_rx) = mpsc::channel(1);
        let config = Config {
            my_relay: Default::default(),
            upgrade_failures: Default::default(),
            suspensions: Default::default(),
            interfaces: Default::default(),
            secret_key: SecretKey::from_bytes(&[0u8; 32]),
            dns_resolver: DnsResolver::new(),
            proxy_url: None,
            ipv6_reported: Arc::new(AtomicBool::new(false)),
            tls_config: CaTlsConfig::insecure_skip_verify()
                .client_config(default_provider())
                .expect("infallible"),
            metrics: Default::default(),
            relay_map: RelayMap::empty(),
        };
        let mut actor =
            RelayActor::new(config, relay_datagram_recv_queue, CancellationToken::new());

        let handle = actor.active_relay_tasks.spawn(std::future::pending::<()>());
        handle.abort();

        // Panicked with `join_all`.
        actor.close_all_active_relays().await;

        assert!(actor.active_relay_tasks.is_empty());
        assert!(logs_contain("ActiveRelayActor cancelled"));
    }

    /// Starts a new [`ActiveRelayActor`].
    #[allow(clippy::too_many_arguments)]
    fn start_active_relay_actor(
        secret_key: SecretKey,
        stop_token: CancellationToken,
        url: RelayUrl,
        prio_inbox_rx: mpsc::Receiver<ActiveRelayPrioMessage>,
        inbox_rx: mpsc::Receiver<ActiveRelayMessage>,
        relay_datagrams_send: mpsc::Receiver<RelaySendItem>,
        relay_datagrams_recv: mpsc::Sender<RelayRecvDatagram>,
        metrics: Arc<SocketMetrics>,
        span: tracing::Span,
    ) -> AbortOnDropHandle<()> {
        let opts = ActiveRelayActorOptions {
            url,
            prio_inbox_: prio_inbox_rx,
            inbox: inbox_rx,
            relay_datagrams_send,
            relay_datagrams_recv,
            connection_opts: RelayConnectionOptions {
                secret_key,
                dns_resolver: DnsResolver::new(),
                proxy_url: None,
                prefer_ipv6: Arc::new(AtomicBool::new(true)),
                tls_config: CaTlsConfig::insecure_skip_verify()
                    .client_config(default_provider())
                    .expect("infallible"),
                relay_map: RelayMap::empty(),
            },
            stop_token,
            metrics,
            my_relay: Default::default(),
            upgrade_failures: Default::default(),
            suspensions: Default::default(),
            interfaces: Default::default(),
        };
        let task = tokio::spawn(ActiveRelayActor::new(opts).run().instrument(span));
        AbortOnDropHandle::new(task)
    }

    /// Starts an [`ActiveRelayActor`] as an "iroh echo endpoint".
    ///
    /// This actor will connect to the relay server, pretending to be an iroh endpoint, and echo
    /// back any datagram it receives from the relay.  This is used by the
    /// [`ActiveRelayActor`] under test to check connectivity works.
    fn start_echo_endpoint(relay_url: RelayUrl) -> (EndpointId, AbortOnDropHandle<()>) {
        let secret_key = SecretKey::from_bytes(&[8u8; 32]);
        let (recv_datagram_tx, mut recv_datagram_rx) = mpsc::channel(16);
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let cancel_token = CancellationToken::new();
        let actor_task = start_active_relay_actor(
            secret_key.clone(),
            cancel_token.clone(),
            relay_url.clone(),
            prio_inbox_rx,
            inbox_rx,
            send_datagram_rx,
            recv_datagram_tx,
            Default::default(),
            info_span!("echo-endpoint"),
        );
        let echo_task = tokio::spawn({
            let relay_url = relay_url.clone();
            async move {
                loop {
                    let datagram = recv_datagram_rx.recv().await;
                    if let Some(recv) = datagram {
                        let RelayRecvDatagram {
                            url: _,
                            src,
                            datagrams,
                        } = recv;
                        info!(from = %src.fmt_short(), "Received datagram");
                        let send = RelaySendItem {
                            remote_endpoint: src,
                            url: relay_url.clone(),
                            datagrams,
                        };
                        send_datagram_tx.send(send).await.ok();
                    }
                }
            }
            .instrument(info_span!("echo-task"))
        });
        let echo_task = AbortOnDropHandle::new(echo_task);
        let supervisor_task = tokio::spawn(async move {
            let _guard = cancel_token.drop_guard();
            // move the inboxes here so it is not dropped, as this stops the actor.
            let _prio_inbox_tx = prio_inbox_tx;
            let _inbox_tx = inbox_tx;
            tokio::select! {
                biased;
                _ = actor_task => (),
                _ = echo_task => (),
            };
        });
        let supervisor_task = AbortOnDropHandle::new(supervisor_task);
        (secret_key.public(), supervisor_task)
    }

    /// Sends a message to the echo endpoint, receives the response.
    ///
    /// This takes care of retry and timeout.  Because we don't know when both the
    /// endpoint-under-test and the echo endpoint will be ready and datagrams aren't queued to send
    /// forever, we have to retry a few times.
    async fn send_recv_echo(
        item: RelaySendItem,
        tx: &mpsc::Sender<RelaySendItem>,
        rx: &mut mpsc::Receiver<RelayRecvDatagram>,
    ) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(10), async move {
            loop {
                let res = tokio::time::timeout(UNDELIVERABLE_DATAGRAM_TIMEOUT, async {
                    tx.send(item.clone()).await.std_context("send item")?;
                    let RelayRecvDatagram {
                        url: _,
                        src: _,
                        datagrams,
                    } = rx.recv().await.unwrap();

                    assert_eq!(datagrams, item.datagrams);

                    Ok::<_, Error>(())
                })
                .await;
                if res.is_ok() {
                    break;
                }
            }
        })
        .await
        .expect("overall timeout exceeded");
        Ok(())
    }

    /// Starts a [`RelayActor`] and returns its inbox, both datagram queues and its task.
    fn setup_relay_actor() -> (
        mpsc::Sender<RelayActorMessage>,
        mpsc::Sender<RelaySendItem>,
        mpsc::Receiver<RelayRecvDatagram>,
        AbortOnDropHandle<()>,
    ) {
        relay_actor_with(Default::default(), Default::default(), Default::default())
    }

    /// [`setup_relay_actor`], whose relay actors read `interfaces`, watch `suspensions` and
    /// publish to `my_relay`.
    fn relay_actor_with(
        interfaces: super::Interfaces,
        suspensions: super::Suspensions,
        my_relay: super::HomeRelayWatch,
    ) -> (
        mpsc::Sender<RelayActorMessage>,
        mpsc::Sender<RelaySendItem>,
        mpsc::Receiver<RelayRecvDatagram>,
        AbortOnDropHandle<()>,
    ) {
        let (datagram_recv_tx, datagram_recv_rx) = mpsc::channel(16);
        let config = Config {
            my_relay,
            upgrade_failures: Default::default(),
            suspensions,
            interfaces,
            secret_key: SecretKey::from_bytes(&[1u8; 32]),
            dns_resolver: DnsResolver::new(),
            proxy_url: None,
            ipv6_reported: Arc::new(AtomicBool::new(false)),
            tls_config: CaTlsConfig::insecure_skip_verify()
                .client_config(default_provider())
                .expect("infallible"),
            metrics: Default::default(),
            relay_map: RelayMap::empty(),
        };
        let actor = RelayActor::new(config, datagram_recv_tx, CancellationToken::new());
        let (msg_tx, msg_rx) = mpsc::channel(128);
        let (datagram_send_tx, datagram_send_rx) = mpsc::channel(256);
        let task = AbortOnDropHandle::new(tokio::spawn(actor.run(msg_rx, datagram_send_rx)));
        (msg_tx, datagram_send_tx, datagram_recv_rx, task)
    }

    #[tokio::test]
    #[traced_test]
    async fn test_active_relay_reconnect() -> Result {
        let (_relay_map, relay_url, _server) = test_utils::run_relay_server().await?;
        let (peer_endpoint, _echo_endpoint_task) = start_echo_endpoint(relay_url.clone());

        let secret_key = SecretKey::from_bytes(&[1u8; 32]);
        let (datagram_recv_tx, mut datagram_recv_rx) = mpsc::channel(16);
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (_prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let cancel_token = CancellationToken::new();
        let metrics = Arc::new(SocketMetrics::default());
        let task = start_active_relay_actor(
            secret_key,
            cancel_token.clone(),
            relay_url.clone(),
            prio_inbox_rx,
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx.clone(),
            metrics.clone(),
            info_span!("actor-under-test"),
        );

        // Send a datagram to our echo endpoint.
        info!("first echo");
        let hello_send_item = RelaySendItem {
            remote_endpoint: peer_endpoint,
            url: relay_url.clone(),
            datagrams: Datagrams::from(b"hello"),
        };
        send_recv_echo(
            hello_send_item.clone(),
            &send_datagram_tx,
            &mut datagram_recv_rx,
        )
        .await?;

        // Now ask to check the connection, triggering a ping but no reconnect.
        let (tx, rx) = oneshot::channel();
        inbox_tx
            .send(ActiveRelayMessage::GetLocalAddr(tx))
            .await
            .std_context("send get local addr msg")?;

        let local_addr = rx
            .await
            .std_context("wait for local addr msg")?
            .context("no local addr")?;
        info!(?local_addr, "check connection with addr");
        inbox_tx
            .send(ActiveRelayMessage::CheckConnection {
                sample: Sample::fresh(vec![local_addr.ip()]),
            })
            .await
            .std_context("send check connection message")?;

        // Sync the ActiveRelayActor. Ping blocks it and we want to be sure it has handled
        // another inbox message before continuing.
        let (tx, rx) = oneshot::channel();
        inbox_tx
            .send(ActiveRelayMessage::GetLocalAddr(tx))
            .await
            .std_context("send get local addr msg")?;
        rx.await.std_context("recv send local addr msg")?;

        // Echo should still work.
        info!("second echo");
        send_recv_echo(
            hello_send_item.clone(),
            &send_datagram_tx,
            &mut datagram_recv_rx,
        )
        .await?;

        // Now ask to check the connection, this will reconnect without pinging because we
        // do not supply any "valid" local IP addresses.
        info!("check connection");
        inbox_tx
            .send(ActiveRelayMessage::CheckConnection {
                sample: Sample::fresh(Vec::new()),
            })
            .await
            .std_context("send check connection msg")?;

        // Give some time to reconnect, mostly to sort logs rather than functional.
        tokio::time::sleep(Duration::from_millis(10)).await;

        // Echo should still work.
        info!("third echo");
        send_recv_echo(
            hello_send_item.clone(),
            &send_datagram_tx,
            &mut datagram_recv_rx,
        )
        .await?;

        // Shut down the actor.
        cancel_token.cancel();
        task.await.std_context("wait for task to finish")?;

        // The actor connected once at startup and once more after the connection check
        // failed.
        assert_eq!(metrics.relay_conns_success.get(), 2);
        assert_eq!(
            metrics.relay_conns_closed.get(),
            2,
            "the connections are counted as closed once the actor stops"
        );

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_active_relay_inactive() -> Result {
        let (_relay_map, relay_url, _server) = test_utils::run_relay_server().await?;

        let secret_key = SecretKey::from_bytes(&[1u8; 32]);
        let (datagram_recv_tx, _datagram_recv_rx) = mpsc::channel(16);
        let (_send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (_prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let cancel_token = CancellationToken::new();
        let metrics = Arc::new(SocketMetrics::default());
        let mut task = start_active_relay_actor(
            secret_key,
            cancel_token.clone(),
            relay_url,
            prio_inbox_rx,
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx,
            metrics.clone(),
            info_span!("actor-under-test"),
        );

        // Wait until the actor is connected to the relay server.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (tx, rx) = oneshot::channel();
                inbox_tx.send(ActiveRelayMessage::PingServer(tx)).await.ok();
                if tokio::time::timeout(Duration::from_millis(200), rx)
                    .await
                    .map(|resp| resp.is_ok())
                    .unwrap_or_default()
                {
                    break;
                }
            }
        })
        .await
        .std_context("timeout")?;

        assert_eq!(metrics.relay_conns_success.get(), 1);
        assert_eq!(
            metrics.relay_conns_closed.get(),
            0,
            "the connection is only counted as closed once it is gone"
        );

        // We now have an idling ActiveRelayActor.  If we advance time just a little it
        // should stay alive.
        info!("Stepping time forwards by RELAY_INACTIVE_CLEANUP_TIME / 2");
        tokio::time::pause();
        tokio::time::advance(RELAY_INACTIVE_CLEANUP_TIME / 2).await;
        tokio::time::resume();

        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut task)
                .await
                .is_err(),
            "actor task terminated"
        );

        // If we advance time a lot it should finish.
        info!("Stepping time forwards by RELAY_INACTIVE_CLEANUP_TIME");
        tokio::time::pause();
        tokio::time::advance(RELAY_INACTIVE_CLEANUP_TIME).await;
        tokio::time::resume();

        // We resume time for these timeouts, as there's actual I/O happening,
        // for example closing the TCP stream, so we actually need the tokio
        // runtime to idle a bit while the kernel is doing its thing.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .is_ok(),
            "actor task still running"
        );

        // The actor may have reconnected while we advanced time, because a ping to the relay
        // server can time out while time is frozen, so we do not assert an exact count here.
        assert_eq!(
            metrics.relay_conns_closed.get(),
            metrics.relay_conns_success.get(),
            "all connections are counted as closed once the actor stops"
        );

        cancel_token.cancel();
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn undialable_relay_does_not_stall_relay_actor_on_network_changes() -> Result {
        let (_relay_map, relay_url, _server) = test_utils::run_relay_server().await?;
        let (peer_endpoint, _echo_endpoint_task) = start_echo_endpoint(relay_url.clone());
        let (msg_tx, datagram_send_tx, mut datagram_recv_rx, _task) = setup_relay_actor();
        let undialable = RelaySendItem {
            remote_endpoint: SecretKey::from_bytes(&[2u8; 32]).public(),
            url: "x://h/".parse().unwrap(),
            datagrams: Datagrams::from(b"lost"),
        };
        datagram_send_tx
            .send(undialable)
            .await
            .std_context("relay actor alive")?;
        let hello = RelaySendItem {
            remote_endpoint: peer_endpoint,
            url: relay_url,
            datagrams: Datagrams::from(b"hello"),
        };
        send_recv_echo(hello.clone(), &datagram_send_tx, &mut datagram_recv_rx).await?;

        for _ in 0..100 {
            assert!(
                msg_tx
                    .send(RelayActorMessage::CheckConnectionAfterNetworkChange)
                    .await
                    .is_ok(),
                "relay actor alive"
            );
        }

        send_recv_echo(hello, &datagram_send_tx, &mut datagram_recv_rx).await
    }

    #[tokio::test(start_paused = true)]
    #[traced_test]
    async fn undialable_relay_actor_exits_when_inactive() -> Result {
        let (datagram_recv_tx, _datagram_recv_rx) = mpsc::channel(16);
        let (_send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (_prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (_inbox_tx, inbox_rx) = mpsc::channel(16);
        let task = start_active_relay_actor(
            SecretKey::from_bytes(&[1u8; 32]),
            CancellationToken::new(),
            "x://h/".parse().unwrap(),
            prio_inbox_rx,
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx,
            Default::default(),
            info_span!("actor-under-test"),
        );
        tokio::time::timeout(RELAY_INACTIVE_CLEANUP_TIME * 2, task)
            .await
            .std_context("actor task still running")?
            .std_context("actor task failed")?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn active_relay_answers_routes_and_exits_when_server_ignores_close() -> Result {
        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let server_addr = server.https_addr().context("no https addr")?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let proxy_url: RelayUrl = format!("https://{}", listener.local_addr()?)
            .parse()
            .unwrap();
        let (freeze_tx, freeze_rx) = oneshot::channel::<()>();
        let proxy = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await?;
            let mut server = tokio::net::TcpStream::connect(server_addr).await?;
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                _ = freeze_rx => {}
            }
            Ok::<_, std::io::Error>((client, server))
        });

        let (datagram_recv_tx, _datagram_recv_rx) = mpsc::channel(16);
        let (_send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let stop = CancellationToken::new();
        let task = start_active_relay_actor(
            SecretKey::from_bytes(&[1u8; 32]),
            stop.clone(),
            proxy_url,
            prio_inbox_rx,
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx,
            Default::default(),
            info_span!("actor-under-test"),
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (tx, rx) = oneshot::channel();
                inbox_tx.send(ActiveRelayMessage::PingServer(tx)).await.ok();
                if tokio::time::timeout(Duration::from_millis(200), rx)
                    .await
                    .map(|resp| resp.is_ok())
                    .unwrap_or_default()
                {
                    break;
                }
            }
        })
        .await
        .std_context("timeout")?;

        freeze_tx.send(()).ok();
        let _frozen_streams = proxy
            .await
            .std_context("proxy task failed")?
            .std_context("proxy io failed")?;
        stop.cancel();

        let (tx, rx) = oneshot::channel();
        let peer = SecretKey::from_bytes(&[2u8; 32]).public();
        prio_inbox_tx
            .send(ActiveRelayPrioMessage::HasEndpointRoute(peer, tx))
            .await
            .std_context("actor gone")?;
        let has_route = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .std_context("no route reply while closing")?
            .std_context("route query dropped")?;
        assert!(!has_route);

        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .std_context("actor task still running")?
            .std_context("actor task failed")?;
        Ok(())
    }

    #[tokio::test]
    async fn a_connection_check_coalesces_and_fits_its_budget_before_a_round_trip_was_measured() {
        tokio::time::pause();
        let mut tracker = PingTracker::default();
        let started = tokio::time::Instant::now();
        assert!(tracker.check().is_some());
        assert!(tracker.check().is_none(), "the outstanding ping answers");
        tracker.timeout().await;
        let within_budget = |elapsed: Duration| {
            elapsed.abs_diff(Duration::from_millis(1500)) < Duration::from_millis(10)
        };
        assert!(within_budget(started.elapsed()), "{:?}", started.elapsed());

        let started = tokio::time::Instant::now();
        let _ = tracker.new_ping();
        assert!(tracker.check().is_none(), "the outstanding ping answers");
        tracker.timeout().await;
        assert!(
            within_budget(started.elapsed()),
            "the check brings the ping's 5s deadline in: {:?}",
            started.elapsed()
        );

        let data = tracker.new_ping().expect("the timeout ended the last ping");
        tracker.pong_received(data);
        assert!(
            tracker.check().is_some(),
            "no ping outstanding: a check sends one"
        );
    }

    /// A periodic ping while a check's ping is outstanding neither replaces that ping nor moves
    /// its deadline out: the check's 1.5s budget holds, and the check's pong still answers.
    #[tokio::test]
    async fn a_periodic_ping_keeps_an_outstanding_checks_ping_and_deadline() {
        tokio::time::pause();
        let mut tracker = PingTracker::default();
        let started = tokio::time::Instant::now();
        assert!(tracker.check().is_some());
        tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = tracker.new_ping();
        tracker.timeout().await;
        assert!(
            started.elapsed() < Duration::from_millis(1510),
            "the periodic ping moved the check's deadline to {:?}",
            started.elapsed()
        );

        let checked = tracker.check().expect("no ping outstanding");
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = tracker.new_ping();
        tracker.pong_received(checked);
        let res = tokio::time::timeout(Duration::from_secs(10), tracker.timeout()).await;
        assert!(
            res.is_err(),
            "the check's pong answered the outstanding ping"
        );
    }

    /// Something received other than the pong answers a check, not a periodic ping: a check's
    /// own ping is dropped, with its data returned, and a periodic ping the check brought in gets
    /// its own deadline back and still times out without its pong.
    #[tokio::test]
    async fn a_received_frame_answers_a_check_and_leaves_a_periodic_ping_to_its_pong() {
        tokio::time::pause();
        let mut tracker = PingTracker::default();

        let checked = tracker.check().expect("no ping outstanding");
        assert_eq!(
            tracker.answered(),
            Some(checked),
            "the check's ping is answered"
        );
        let res = tokio::time::timeout(Duration::from_secs(10), tracker.timeout()).await;
        assert!(res.is_err(), "an answered check's ping timed out");

        let started = tokio::time::Instant::now();
        let _periodic = tracker.new_ping().expect("no ping outstanding");
        assert_eq!(
            tracker.answered(),
            None,
            "a frame answered the periodic ping"
        );
        assert!(
            tracker.check().is_none(),
            "the periodic ping is outstanding"
        );
        assert_eq!(
            tracker.answered(),
            None,
            "a frame answered the periodic ping"
        );
        tracker.timeout().await;
        let periodic = |elapsed: Duration| {
            elapsed.abs_diff(Duration::from_secs(5)) < Duration::from_millis(10)
        };
        assert!(
            periodic(started.elapsed()),
            "the periodic ping's own deadline, after its check was answered: {:?}",
            started.elapsed()
        );

        // A periodic tick while a check's ping is outstanding makes that ping the periodic one.
        let started = tokio::time::Instant::now();
        let _checked = tracker.check().expect("no ping outstanding");
        assert!(
            tracker.new_ping().is_none(),
            "the check's ping is outstanding"
        );
        assert_eq!(
            tracker.answered(),
            None,
            "a frame answered the periodic ping"
        );
        tracker.timeout().await;
        assert!(periodic(started.elapsed()), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn test_ping_tracker() {
        tokio::time::pause();
        let mut tracker = PingTracker::default();

        let ping0 = tracker.new_ping().expect("no ping outstanding");

        let res = tokio::time::timeout(Duration::from_secs(1), tracker.timeout()).await;
        assert!(res.is_err(), "no ping timeout has elapsed yet");

        tracker.pong_received(ping0);
        let res = tokio::time::timeout(Duration::from_secs(10), tracker.timeout()).await;
        assert!(res.is_err(), "ping completed before timeout");

        let _ping1 = tracker.new_ping();

        let res = tokio::time::timeout(Duration::from_secs(10), tracker.timeout()).await;
        assert!(res.is_ok(), "ping timeout should have happened");

        let _ping2 = tracker.new_ping();

        tokio::time::sleep(Duration::from_secs(10)).await;
        let res = tokio::time::timeout(Duration::from_millis(1), tracker.timeout()).await;
        assert!(res.is_ok(), "ping timeout happened in the past");

        let res = tokio::time::timeout(Duration::from_secs(10), tracker.timeout()).await;
        assert!(res.is_err(), "ping timeout should only happen once");
    }

    /// The ends of an [`ActiveRelayActor`]'s channels that its owner holds; dropping them stops it.
    struct ActorChannels {
        prio_inbox: mpsc::Sender<ActiveRelayPrioMessage>,
        inbox: mpsc::Sender<ActiveRelayMessage>,
        _send_datagrams: mpsc::Sender<RelaySendItem>,
        _recv_datagrams: mpsc::Receiver<RelayRecvDatagram>,
    }

    /// A relay map of `url` alone, without a token.
    fn map_of(url: &RelayUrl) -> RelayMap {
        let map = RelayMap::empty();
        map.insert(url.clone(), Arc::new(RelayConfig::new(url.clone(), None)));
        map
    }

    /// An [`ActiveRelayActor`] for `url` that reads its auth token from `relay_map`.
    fn test_actor(url: RelayUrl, relay_map: RelayMap) -> (ActiveRelayActor, ActorChannels) {
        let (prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (recv_datagram_tx, recv_datagram_rx) = mpsc::channel(16);
        let opts = ActiveRelayActorOptions {
            url,
            prio_inbox_: prio_inbox_rx,
            inbox: inbox_rx,
            relay_datagrams_send: send_datagram_rx,
            relay_datagrams_recv: recv_datagram_tx,
            connection_opts: RelayConnectionOptions {
                secret_key: SecretKey::from_bytes(&[1u8; 32]),
                dns_resolver: DnsResolver::new(),
                proxy_url: None,
                prefer_ipv6: Arc::new(AtomicBool::new(true)),
                tls_config: CaTlsConfig::insecure_skip_verify()
                    .client_config(default_provider())
                    .expect("infallible"),
                relay_map,
            },
            stop_token: CancellationToken::new(),
            metrics: Default::default(),
            my_relay: Default::default(),
            upgrade_failures: Default::default(),
            suspensions: Default::default(),
            interfaces: Default::default(),
        };
        let channels = ActorChannels {
            prio_inbox: prio_inbox_tx,
            inbox: inbox_tx,
            _send_datagrams: send_datagram_tx,
            _recv_datagrams: recv_datagram_rx,
        };
        (ActiveRelayActor::new(opts), channels)
    }

    /// Interfaces whose every read waits for the IPs the test hands the sender it receives, in
    /// the order the reads started; a read whose sender is dropped never ends.
    fn scripted_interfaces() -> (
        super::Interfaces,
        mpsc::UnboundedReceiver<oneshot::Sender<Vec<std::net::IpAddr>>>,
    ) {
        let (requests_tx, requests_rx) = mpsc::unbounded_channel();
        let interfaces = super::Interfaces::reading(move || {
            let (tx, rx) = oneshot::channel();
            requests_tx.send(tx).ok();
            Box::pin(async move {
                match rx.await {
                    Ok(ips) => ips,
                    Err(_) => std::future::pending().await,
                }
            })
        });
        (interfaces, requests_rx)
    }

    /// Reads `interfaces`, whose next read `reads` hands out, as finding `ips`.
    async fn read_as(
        interfaces: &super::Interfaces,
        reads: &mut mpsc::UnboundedReceiver<oneshot::Sender<Vec<std::net::IpAddr>>>,
        ips: Vec<std::net::IpAddr>,
    ) -> Sample {
        let reading = tokio::spawn({
            let interfaces = interfaces.clone();
            async move { interfaces.read().await }
        });
        reads.recv().await.expect("a read").send(ips).ok();
        reading.await.expect("read")
    }

    fn undialable_actor() -> (ActiveRelayActor, ActorChannels) {
        test_actor("https://relay.invalid".parse().unwrap(), RelayMap::empty())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_prio_inbox_answered_during_backoff() {
        tokio::time::pause();
        let peer = SecretKey::from_bytes(&[2u8; 32]).public();
        let (mut actor, channels) = undialable_actor();

        let backoff = tokio::spawn(async move {
            let keep_running = actor.sleep_backoff(Duration::from_secs(10)).await;
            (actor, keep_running)
        });

        // Query the actor while it waits out the backoff delay. The reply must
        // arrive well before the delay elapses; before the backoff wait
        // serviced the priority inbox, this reply only arrived after the
        // remaining backoff delay (up to 16s).
        let (tx, rx) = oneshot::channel();
        channels
            .prio_inbox
            .send(ActiveRelayPrioMessage::HasEndpointRoute(peer, tx))
            .await
            .expect("actor alive");
        let reply = tokio::time::timeout(Duration::from_secs(1), rx)
            .await
            .expect("no reply within 1s of a 10s backoff")
            .expect("sender dropped");
        assert!(!reply, "a disconnected relay has no endpoint routes");

        // The backoff itself still runs to completion.
        let (_actor, keep_running) = backoff.await.expect("backoff task panicked");
        assert!(keep_running, "backoff should complete normally");
    }

    /// A connection check means the network changed: the backoff delay ends and the
    /// actor dials again at once.
    #[tokio::test]
    #[traced_test]
    async fn check_connection_ends_backoff() {
        tokio::time::pause();
        let (mut actor, channels) = undialable_actor();

        let backoff =
            tokio::spawn(async move { actor.sleep_backoff(Duration::from_secs(10)).await });
        channels
            .inbox
            .send(ActiveRelayMessage::CheckConnection {
                sample: Sample::fresh(Vec::new()),
            })
            .await
            .expect("actor alive");

        let keep_running = tokio::time::timeout(Duration::from_secs(1), backoff)
            .await
            .expect("backoff still waiting 1s into a 10s delay after a connection check")
            .expect("backoff task panicked");
        assert!(
            keep_running,
            "a connection check retries, it does not shut down"
        );
    }

    /// A connection check during a dial that the relay never answers abandons that dial
    /// and starts a new one, instead of waiting out the 10s connect timeout.
    #[tokio::test]
    #[traced_test]
    async fn check_connection_restarts_a_stalled_dial() -> Result {
        let (_relay_map, relay_url, server) = test_utils::run_relay_server().await?;
        let relay_addr = server.https_addr().expect("configured");
        let (peer_endpoint, _echo_endpoint_task) = start_echo_endpoint(relay_url);

        // Accepts the first connection and never answers it; forwards later ones to the relay.
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .std_context("bind proxy")?;
        let proxy_url: RelayUrl = format!("https://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let (stalled_tx, stalled_rx) = oneshot::channel();
        let _proxy = AbortOnDropHandle::new(tokio::spawn(async move {
            let (_stalled, _) = listener.accept().await.expect("accept");
            stalled_tx.send(()).ok();
            let mut forwards = tokio::task::JoinSet::new();
            loop {
                let (mut client, _) = listener.accept().await.expect("accept");
                forwards.spawn(async move {
                    let mut relay = tokio::net::TcpStream::connect(relay_addr)
                        .await
                        .expect("connect relay");
                    tokio::io::copy_bidirectional(&mut client, &mut relay)
                        .await
                        .ok();
                });
            }
        }));

        let (datagram_recv_tx, mut datagram_recv_rx) = mpsc::channel(16);
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (_prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let _task = start_active_relay_actor(
            SecretKey::from_bytes(&[1u8; 32]),
            CancellationToken::new(),
            proxy_url.clone(),
            prio_inbox_rx,
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx,
            Default::default(),
            info_span!("actor-under-test"),
        );

        stalled_rx.await.std_context("first dial never arrived")?;
        inbox_tx
            .send(ActiveRelayMessage::CheckConnection {
                sample: Sample::fresh(Vec::new()),
            })
            .await
            .std_context("send check connection")?;

        let hello = RelaySendItem {
            remote_endpoint: peer_endpoint,
            url: proxy_url,
            datagrams: Datagrams::from(b"hello"),
        };
        tokio::time::timeout(
            Duration::from_secs(5),
            send_recv_echo(hello, &send_datagram_tx, &mut datagram_recv_rx),
        )
        .await
        .std_context("no echo 5s after the connection check")??;
        Ok(())
    }

    /// Every dial presents the relay's auth token as the relay map holds it then, so a token
    /// replaced while the actor runs is the one its next connection presents.
    #[tokio::test]
    #[traced_test]
    async fn dial_presents_the_current_auth_token() -> Result {
        #[derive(Debug)]
        struct RecordTokens(mpsc::UnboundedSender<Option<String>>);

        impl AccessControl for RecordTokens {
            async fn on_connect(&self, request: &ClientRequest) -> Access {
                self.0.send(request.auth_token()).ok();
                Access::Allow
            }
        }

        let (tokens_tx, mut tokens) = mpsc::unbounded_channel();
        let (_relay_map, relay_url, _server) =
            test_utils::run_relay_server_with_access(false, Arc::new(RecordTokens(tokens_tx)))
                .await?;
        let token = |token: &str| {
            Arc::new(RelayConfig::new(relay_url.clone(), None).with_auth_token(token))
        };
        let relay_map = RelayMap::empty();
        relay_map.insert(relay_url.clone(), token("first"));
        let (actor, channels) = test_actor(relay_url.clone(), relay_map.clone());
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));

        let mut next_token = async || {
            tokio::time::timeout(Duration::from_secs(5), tokens.recv())
                .await
                .expect("no connection within 5s")
                .expect("relay gone")
        };
        assert_eq!(next_token().await.as_deref(), Some("first"));

        relay_map.insert(relay_url.clone(), token("second"));
        channels
            .inbox
            .send(ActiveRelayMessage::CheckConnection {
                sample: Sample::fresh(Vec::new()),
            })
            .await
            .std_context("send check connection")?;
        assert_eq!(next_token().await.as_deref(), Some("second"));
        Ok(())
    }

    /// A connection whose first ping goes unanswered failed its attempt, whichever deadline ended
    /// it: one a check shortened is no exception, so the failure is recorded and the actor
    /// backs off before it dials again.
    #[tokio::test]
    #[traced_test]
    async fn a_checks_deadline_before_the_first_pong_fails_the_attempt_which_is_recorded_and_backed_off()
    -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (relay_url, _server) = run_plain_relay_server().await?;
        let target = relay_url
            .port()
            .map(|port| std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)))
            .unwrap();
        let (url, flows, _proxy) = pong_dropping_proxy(target, 0).await;
        let (actor, channels) = test_actor(url.clone(), map_of(&url));
        let failures = actor.upgrade_failures.clone();
        let home = actor.my_relay.clone();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));

        tokio::time::timeout(Duration::from_secs(5), async {
            while !home.get().is_some_and(|status| status.is_connected()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("not connected through the proxy")?;
        assert!(failures.get().is_empty(), "nothing failed yet");
        channels
            .inbox
            .send(ActiveRelayMessage::CheckConnection {
                sample: Sample::fresh(vec![std::net::Ipv4Addr::LOCALHOST.into()]),
            })
            .await
            .std_context("send check connection")?;
        tokio::time::timeout(Duration::from_secs(3), async {
            while !failures.get().contains_key(&url) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("the attempt the check's deadline ended was not recorded within 3s")?;
        tokio::time::timeout(Duration::from_secs(1), async {
            while flows.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("no redial after the first backoff")?;
        assert!(logs_contain("retry in"), "the redial waited out no backoff");
        assert!(
            failures.get().contains_key(&url),
            "a connection without a pong cleared the record"
        );
        Ok(())
    }

    /// A retry during a dial leaves the one retry per failure episode alone: when that attempt
    /// fails, the next retry still ends the backoff.
    #[tokio::test]
    #[traced_test]
    async fn a_retry_during_a_dial_leaves_the_backoff_after_it_to_the_next_retry() -> Result {
        // A relay that accepts the connection and never answers: the dial waits out its timeout.
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let _relay = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        }));
        let url: RelayUrl = format!("http://127.0.0.1:{port}").parse()?;
        let (mut actor, channels) = test_actor(url.clone(), map_of(&url));
        tokio::time::pause();
        let retry = || async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            channels.inbox.send(ActiveRelayMessage::Retry).await.ok();
        };

        let (dial, ()) = tokio::join!(actor.run_dialing(), retry());
        assert!(
            matches!(dial, Some(Err(_))),
            "the dial to a silent relay did not fail"
        );

        let started = tokio::time::Instant::now();
        let (keep, ()) = tokio::join!(actor.sleep_backoff(Duration::from_secs(10)), retry());
        assert!(
            keep && started.elapsed() < Duration::from_secs(1),
            "the retry during the dial used up the backoff's: it ended after {:?}",
            started.elapsed()
        );
        Ok(())
    }

    /// A retry ends one backoff per failure episode: a second one, with no connection established
    /// in between, leaves the backoff to run.
    #[tokio::test]
    #[traced_test]
    async fn a_retry_ends_one_backoff_until_a_connection_is_established() {
        tokio::time::pause();
        let (mut actor, channels) = undialable_actor();
        let retry = || async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            channels.inbox.send(ActiveRelayMessage::Retry).await.ok();
        };

        let started = tokio::time::Instant::now();
        let (keep, ()) = tokio::join!(actor.sleep_backoff(Duration::from_secs(10)), retry());
        assert!(
            keep && started.elapsed() < Duration::from_secs(1),
            "the first retry"
        );

        let started = tokio::time::Instant::now();
        let (keep, ()) = tokio::join!(actor.sleep_backoff(Duration::from_secs(5)), retry());
        assert!(
            keep && started.elapsed() >= Duration::from_secs(5),
            "a second retry ended a backoff after {:?}",
            started.elapsed()
        );

        actor.dial_checks.established();
        let started = tokio::time::Instant::now();
        let (keep, ()) = tokio::join!(actor.sleep_backoff(Duration::from_secs(10)), retry());
        assert!(
            keep && started.elapsed() < Duration::from_secs(1),
            "after a connection"
        );
    }

    /// An actor for a relay whose map holds `token`, whose last dial presented `presented`, and
    /// whose one retry of the failure episode is spent.
    fn actor_after_a_dial_that_presented(
        presented: Option<&str>,
        token: &str,
    ) -> (ActiveRelayActor, ActorChannels) {
        let url: RelayUrl = "https://relay.invalid".parse().unwrap();
        let map = RelayMap::empty();
        map.insert(
            url.clone(),
            Arc::new(RelayConfig::new(url.clone(), None).with_auth_token(token)),
        );
        let (mut actor, channels) = test_actor(url, map);
        actor.dial_token = presented.map(ToOwned::to_owned);
        assert!(
            actor.dial_checks.retry(),
            "a fresh actor's retry is unspent"
        );
        (actor, channels)
    }

    /// A backoff after a dial that presented other credentials than the relay map holds now ends
    /// at once: the token was replaced during the dial, say after the relay denied the old one,
    /// and nothing else would tell the actor while it waits.
    #[tokio::test]
    #[traced_test]
    async fn a_backoff_after_a_dial_that_presented_a_replaced_token_ends_at_once() {
        tokio::time::pause();
        let (mut actor, _channels) = actor_after_a_dial_that_presented(Some("first"), "second");
        let started = tokio::time::Instant::now();
        let keep = actor.sleep_backoff(Duration::from_secs(10)).await;
        assert!(
            keep && started.elapsed() < Duration::from_secs(1),
            "the backoff ended after {:?}",
            started.elapsed()
        );

        // The same token as the dial presented leaves the backoff to run.
        let (mut actor, _channels) = actor_after_a_dial_that_presented(Some("same"), "same");
        let started = tokio::time::Instant::now();
        let keep = actor.sleep_backoff(Duration::from_secs(5)).await;
        assert!(
            keep && started.elapsed() >= Duration::from_secs(5),
            "a backoff with an unchanged token ended after {:?}",
            started.elapsed()
        );
    }

    /// A retry ends a backoff after a dial that presented other credentials than the relay map
    /// holds now, even with the failure episode's one retry spent: a token replaced during the
    /// backoff is how a relay that denied the old one gets the new one at once.
    #[tokio::test]
    #[traced_test]
    async fn a_retry_ends_a_backoff_once_the_map_holds_a_new_token_even_with_the_retry_spent() {
        tokio::time::pause();
        let url: RelayUrl = "https://relay.invalid".parse().unwrap();
        let map = map_of(&url);
        let (mut actor, channels) = test_actor(url.clone(), map.clone());
        assert!(
            actor.dial_checks.retry(),
            "a fresh actor's retry is unspent"
        );
        actor.dial_token = None;
        let replace_and_retry = || async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            map.insert(
                url.clone(),
                Arc::new(RelayConfig::new(url.clone(), None).with_auth_token("new")),
            );
            channels.inbox.send(ActiveRelayMessage::Retry).await.ok();
        };

        let started = tokio::time::Instant::now();
        let (keep, ()) = tokio::join!(
            actor.sleep_backoff(Duration::from_secs(10)),
            replace_and_retry()
        );
        assert!(
            keep && started.elapsed() < Duration::from_secs(1),
            "the retry after the token was replaced ended the backoff after {:?}",
            started.elapsed()
        );
    }

    /// Once a check ended a backoff, later checks on the same interfaces leave the next backoff
    /// to run, whatever failed in between, until a connection is established: a relay that keeps
    /// failing is not retried at the pace of the checks.
    #[tokio::test]
    #[traced_test]
    async fn checks_every_300ms_end_one_backoff_per_window_until_a_connection_is_established() {
        tokio::time::pause();
        let (mut actor, channels) = undialable_actor();
        let check = || ActiveRelayMessage::CheckConnection {
            sample: Sample::fresh(vec![std::net::Ipv4Addr::new(192, 168, 1, 2).into()]),
        };
        let checks = {
            let inbox = channels.inbox.clone();
            AbortOnDropHandle::new(tokio::spawn(async move {
                loop {
                    if inbox.send(check()).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            }))
        };

        let started = tokio::time::Instant::now();
        assert!(actor.sleep_backoff(Duration::from_secs(10)).await);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the first check ends the first backoff"
        );

        // The attempt it let through failed, and the next backoff starts.
        let started = tokio::time::Instant::now();
        assert!(actor.sleep_backoff(Duration::from_secs(5)).await);
        assert!(
            started.elapsed() >= Duration::from_secs(5),
            "a check {:?} into a backoff, after one ended the last, ended it",
            started.elapsed()
        );

        actor.dial_checks.established();
        let started = tokio::time::Instant::now();
        assert!(actor.sleep_backoff(Duration::from_secs(10)).await);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the first check after a connection was established ends a backoff"
        );
        drop(checks);
    }

    /// A relay's failed dial is recorded until a connection to it is established: a connection
    /// whose pings go unanswered leaves the record, the first pong clears it.
    #[tokio::test]
    #[traced_test]
    async fn a_failed_dial_is_recorded_until_a_connection_to_the_relay_is_established() -> Result {
        use super::RelayConnectionState;

        let (relay_url, _server) = run_plain_relay_server().await?;
        let target = relay_url
            .port()
            .map(|port| std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)))
            .unwrap();
        let failures = super::RelayUpgradeFailures::default();
        let wait = |what: &'static str, done: Box<dyn Fn() -> bool>| async move {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !done() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .std_context(what)
        };

        // Through a proxy that refuses the first flow and drops every pong after it.
        let (proxied, _flows, _proxy) = pong_dropping_proxy(target, 1).await;
        let (mut actor, channels) = test_actor(proxied.clone(), map_of(&proxied));
        actor.upgrade_failures = failures.clone();
        let home = actor.my_relay.clone();
        home.set(proxied.clone(), RelayConnectionState::Connecting);
        let _proxied_actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let recorded = {
            let (failures, proxied) = (failures.clone(), proxied.clone());
            move || failures.get().contains_key(&proxied)
        };
        wait(
            "the refused dial was not recorded",
            Box::new(recorded.clone()),
        )
        .await?;
        channels
            .inbox
            .send(ActiveRelayMessage::CheckConnection {
                sample: Sample::fresh(Vec::new()),
            })
            .await
            .std_context("send check connection")?;
        let connected = {
            let home = home.clone();
            move || home.get().is_some_and(|status| status.is_connected())
        };
        wait("no connection after the refused flow", Box::new(connected)).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(recorded(), "a connection without a pong cleared the record");

        // Straight to the relay, with a failure recorded earlier: the first pong clears it.
        failures.record_dial_timeout(&relay_url);
        let (mut actor, _channels) = test_actor(relay_url.clone(), map_of(&relay_url));
        actor.upgrade_failures = failures.clone();
        actor
            .my_relay
            .set(relay_url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let cleared = {
            let (failures, relay_url) = (failures.clone(), relay_url.clone());
            move || !failures.get().contains_key(&relay_url)
        };
        wait(
            "the established connection left its record",
            Box::new(cleared),
        )
        .await?;
        assert!(recorded(), "another relay's record was cleared");
        Ok(())
    }

    /// Only the relay map's relays are recorded: a refusing relay outside it (a peer's) leaves
    /// no record, and one that left the map leaves its record when its actor ends.
    #[tokio::test]
    #[traced_test]
    async fn a_relay_outside_the_map_is_not_recorded_and_one_that_left_it_is_cleared_when_its_actor_ends()
    -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (relay_url, _server) = run_plain_relay_server().await?;
        let target = relay_url
            .port()
            .map(|port| std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)))
            .unwrap();
        let (url, flows, _proxy) = pong_dropping_proxy(target, usize::MAX).await;
        let wait = |what: &'static str, done: Box<dyn Fn() -> bool>| async move {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !done() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .std_context(what)
        };

        // Outside the map: refused, and not recorded.
        let (actor, _channels) = test_actor(url.clone(), RelayMap::empty());
        let failures = actor.upgrade_failures.clone();
        let home = actor.my_relay.clone();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let outside = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let failed = {
            let home = home.clone();
            move || {
                home.get()
                    .is_some_and(|status| !status.is_connected() && status.last_error().is_some())
            }
        };
        wait("the outside relay's dial did not fail", Box::new(failed)).await?;
        assert!(flows.load(Ordering::SeqCst) >= 1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            failures.get().is_empty(),
            "a relay outside the map was recorded"
        );
        drop(outside);

        // In the map, recorded; out of it, cleared when its actor ends.
        let map = map_of(&url);
        let (actor, _channels) = test_actor(url.clone(), map.clone());
        let failures = actor.upgrade_failures.clone();
        let stop = actor.stop_token.clone();
        let task = tokio::spawn(actor.run());
        let recorded = {
            let (failures, url) = (failures.clone(), url.clone());
            move || failures.get().contains_key(&url)
        };
        wait(
            "the map relay's refusal was not recorded",
            Box::new(recorded),
        )
        .await?;
        map.remove(&url);
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .std_context("the actor did not end")?
            .std_context("the actor panicked")?;
        assert!(
            failures.get().is_empty(),
            "a relay that left the map kept its record past its actor"
        );
        Ok(())
    }

    /// A TCP forwarder to `target` that holds each chunk the relay sends for `delay` before
    /// passing it on, in order, and stalls its first `stalled` flows: they are accepted and never
    /// answered. Returns its URL and a count of the flows it accepted.
    async fn slow_proxy(
        target: std::net::SocketAddr,
        delay: Duration,
        stalled: usize,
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
        let url = format!("https://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let flows = Arc::new(AtomicUsize::new(0));
        let counter = flows.clone();
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (client, _) = listener.accept().await.expect("accept");
                if counter.fetch_add(1, Ordering::SeqCst) < stalled {
                    held.push(client);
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
                let (chunks_tx, mut chunks) = mpsc::unbounded_channel();
                tokio::spawn(async move {
                    let mut chunk = vec![0u8; 16 * 1024];
                    loop {
                        match relay_read.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                let due = tokio::time::Instant::now() + delay;
                                if chunks_tx.send((due, chunk[..n].to_vec())).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
                tokio::spawn(async move {
                    while let Some((due, bytes)) = chunks.recv().await {
                        tokio::time::sleep_until(due).await;
                        if client_write.write_all(&bytes).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (url, flows, AbortOnDropHandle::new(task))
    }

    /// Checks on unchanged interfaces, faster than a slow relay handshake completes, leave the
    /// dial a check started alone, so it completes.
    #[tokio::test]
    #[traced_test]
    async fn checks_every_300ms_on_unchanged_interfaces_let_a_slow_handshake_complete() -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::from_millis(400), 0).await;
        let (actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let home = actor.my_relay.clone();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));

        let started = std::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(4), async {
            while !home.get().is_some_and(|status| status.is_connected()) {
                channels
                    .inbox
                    .send(ActiveRelayMessage::CheckConnection {
                        sample: Sample::fresh(vec![std::net::Ipv4Addr::LOCALHOST.into()]),
                    })
                    .await
                    .ok();
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        })
        .await
        .std_context("a slow handshake never completed under checks every 300ms")?;
        info!(
            "connected after {:?} and {} dials",
            started.elapsed(),
            flows.load(Ordering::SeqCst)
        );
        assert!(
            flows.load(Ordering::SeqCst) <= 2,
            "the first check restarts the first dial only"
        );
        Ok(())
    }

    /// Sends a check finding the loopback interface.
    async fn check_loopback(channels: &ActorChannels) {
        channels
            .inbox
            .send(ActiveRelayMessage::CheckConnection {
                sample: Sample::fresh(vec![std::net::Ipv4Addr::LOCALHOST.into()]),
            })
            .await
            .ok();
    }

    /// A dial a check started whose upgrade takes over 5 s (well inside its 10 s budget)
    /// completes while checks on the same interfaces arrive every 300 ms.
    #[tokio::test]
    #[traced_test]
    async fn a_check_started_dial_whose_upgrade_takes_6s_completes_under_checks_every_300ms()
    -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::from_millis(3000), 0).await;
        let (actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let home = actor.my_relay.clone();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));

        let started = std::time::Instant::now();
        tokio::time::timeout(Duration::from_millis(9500), async {
            while !home.get().is_some_and(|status| status.is_connected()) {
                check_loopback(&channels).await;
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        })
        .await
        .std_context("a 6 s upgrade never completed under checks every 300ms")?;
        let took = started.elapsed();
        info!(
            "connected after {took:?} and {} dials",
            flows.load(Ordering::SeqCst)
        );
        assert!(
            took > Duration::from_millis(5500),
            "the upgrade took {took:?}: too fast to reach past 5 s"
        );
        assert!(
            flows.load(Ordering::SeqCst) <= 2,
            "the first check restarts the first dial only"
        );
        Ok(())
    }

    /// A suspension restarts the dial a check started a second earlier on the same interfaces,
    /// which a plain check leaves alone: the suspension may have killed its socket. No check
    /// comes with it.
    #[tokio::test]
    #[traced_test]
    async fn a_suspension_restarts_the_dial_a_check_started_on_the_same_interfaces() -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 2).await;
        let (mut actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let suspensions = super::Suspensions::default();
        actor.suspended = suspensions.watch();
        let home = actor.my_relay.clone();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let flows_reach = |n: usize, within: Duration| {
            let flows = flows.clone();
            tokio::time::timeout(within, async move {
                while flows.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };

        flows_reach(1, Duration::from_secs(2))
            .await
            .std_context("no first dial")?;
        check_loopback(&channels).await;
        flows_reach(2, Duration::from_secs(2))
            .await
            .std_context("the check did not restart the first dial")?;
        tokio::time::sleep(Duration::from_secs(1)).await;
        check_loopback(&channels).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            flows.load(Ordering::SeqCst),
            2,
            "a plain check leaves the dial a check started alone"
        );
        suspensions.note();
        flows_reach(3, Duration::from_secs(1))
            .await
            .std_context("the suspension left the dial alone")?;
        tokio::time::timeout(Duration::from_secs(3), async {
            while !home.get().is_some_and(|status| status.is_connected()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("not connected over the restarted dial")?;
        Ok(())
    }

    /// A check restarts a dial a check started on the same interfaces when the relay map's token
    /// for the relay changed since: that dial presents the old one.
    #[tokio::test]
    #[traced_test]
    async fn a_check_restarts_a_dial_that_presents_a_token_the_map_no_longer_holds() -> Result {
        use std::sync::atomic::Ordering;

        #[derive(Debug)]
        struct RecordTokens(mpsc::UnboundedSender<Option<String>>);

        impl AccessControl for RecordTokens {
            async fn on_connect(&self, request: &ClientRequest) -> Access {
                self.0.send(request.auth_token()).ok();
                Access::Allow
            }
        }

        let (tokens_tx, mut tokens) = mpsc::unbounded_channel();
        let (_relay_map, _relay_url, server) =
            test_utils::run_relay_server_with_access(false, Arc::new(RecordTokens(tokens_tx)))
                .await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 2).await;
        let token =
            |token: &str| Arc::new(RelayConfig::new(url.clone(), None).with_auth_token(token));
        let relay_map = RelayMap::empty();
        relay_map.insert(url.clone(), token("first"));
        let (actor, channels) = test_actor(url.clone(), relay_map.clone());
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let flows_reach = |n: usize| {
            let flows = flows.clone();
            tokio::time::timeout(Duration::from_secs(2), async move {
                while flows.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        flows_reach(1).await.std_context("no first dial")?;
        check_loopback(&channels).await;
        flows_reach(2)
            .await
            .std_context("the check did not restart the first dial")?;

        relay_map.insert(url.clone(), token("second"));
        check_loopback(&channels).await;
        let presented = tokio::time::timeout(Duration::from_secs(3), tokens.recv())
            .await
            .std_context("no dial reached the relay within 3 s: the check left the dial alone")?;
        assert_eq!(presented.flatten().as_deref(), Some("second"));
        Ok(())
    }

    /// A check that finds other interfaces than the check before it restarts the dial that check
    /// started: that dial may sit on the interface that went away.
    #[tokio::test]
    #[traced_test]
    async fn a_check_after_an_interface_change_restarts_the_dial_a_check_started() -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 2).await;
        let (actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let home = actor.my_relay.clone();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let check = |ip: std::net::Ipv4Addr| ActiveRelayMessage::CheckConnection {
            sample: Sample::fresh(vec![ip.into()]),
        };
        let flow = async |n: usize| {
            tokio::time::timeout(Duration::from_secs(2), async {
                while flows.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
        };

        flow(1).await.std_context("no first dial")?;
        channels
            .inbox
            .send(check([192, 168, 1, 2].into()))
            .await
            .ok();
        flow(2)
            .await
            .std_context("the first check left the first dial alone")?;
        channels.inbox.send(check([10, 0, 0, 2].into())).await.ok();
        flow(3)
            .await
            .std_context("a check on other interfaces left the dial alone")?;
        tokio::time::timeout(Duration::from_secs(2), async {
            while !home.get().is_some_and(|status| status.is_connected()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("the third dial did not connect")?;
        Ok(())
    }

    /// A TCP forwarder to `target` whose first flow goes silent once `freeze` is set: it stops
    /// reading what the client sends and stops passing on what the relay sends, holding both
    /// sockets open, like a path that went dead without a reset. Later flows forward normally.
    /// Returns its URL and a count of the flows it accepted.
    async fn freezing_proxy(
        target: std::net::SocketAddr,
        freeze: Arc<AtomicBool>,
    ) -> (
        RelayUrl,
        Arc<std::sync::atomic::AtomicUsize>,
        AbortOnDropHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

        async fn forward(
            mut from: impl AsyncRead + Unpin,
            mut to: impl AsyncWrite + Unpin,
            freeze: Option<Arc<AtomicBool>>,
        ) {
            let mut chunk = vec![0u8; 16 * 1024];
            loop {
                if freeze.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) {
                    // Hold both ends open and never touch them again.
                    std::future::pending::<()>().await;
                }
                let read = tokio::time::timeout(Duration::from_millis(20), from.read(&mut chunk));
                match read.await {
                    Err(_) => continue,
                    Ok(Ok(0)) | Ok(Err(_)) => return,
                    Ok(Ok(n)) => {
                        if freeze.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) {
                            std::future::pending::<()>().await;
                        }
                        if to.write_all(&chunk[..n]).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }

        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind proxy");
        let url = format!("https://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let flows = Arc::new(AtomicUsize::new(0));
        let counter = flows.clone();
        let task = tokio::spawn(async move {
            loop {
                let (client, _) = listener.accept().await.expect("accept");
                let first = counter.fetch_add(1, Ordering::SeqCst) == 0;
                let relay = tokio::net::TcpStream::connect(target).await.expect("relay");
                let freeze = first.then(|| freeze.clone());
                let (client_read, client_write) = client.into_split();
                let (relay_read, relay_write) = relay.into_split();
                tokio::spawn(forward(client_read, relay_write, freeze.clone()));
                tokio::spawn(forward(relay_read, client_write, freeze));
            }
        });
        (url, flows, AbortOnDropHandle::new(task))
    }

    /// A check reaches a connection whose send is blocked on a socket gone silent, with no ping
    /// outstanding, and its deadline redials: the check does not wait for the blocked send.
    #[tokio::test]
    #[traced_test]
    async fn a_check_redials_a_silent_socket_with_an_upload_blocked_in_flight() -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let freeze = Arc::new(AtomicBool::new(false));
        let (url, flows, _proxy) = freezing_proxy(target, freeze.clone()).await;
        let (actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let home = actor.my_relay.clone();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));

        let connected = async || {
            tokio::time::timeout(Duration::from_secs(2), async {
                while !home.get().is_some_and(|status| status.is_connected()) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
        };
        connected().await.std_context("not connected")?;
        // Let the first ping, sent on connecting, get its pong, so none is outstanding.
        tokio::time::sleep(Duration::from_millis(200)).await;

        freeze.store(true, Ordering::SeqCst);
        let peer = SecretKey::from_bytes(&[7u8; 32]).public();
        let item = RelaySendItem {
            remote_endpoint: peer,
            url: url.clone(),
            datagrams: Datagrams::from(vec![0u8; 32 * 1024]),
        };
        // Upload until the actor stops taking datagrams: its send is blocked on the full socket.
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let sent = tokio::time::timeout(
                    Duration::from_millis(500),
                    channels._send_datagrams.send(item.clone()),
                );
                if sent.await.is_err() {
                    break;
                }
            }
        })
        .await
        .std_context("the upload never blocked")?;
        assert_eq!(flows.load(Ordering::SeqCst), 1);

        let started = std::time::Instant::now();
        channels
            .inbox
            .send(ActiveRelayMessage::CheckConnection {
                sample: Sample::fresh(vec![std::net::Ipv4Addr::LOCALHOST.into()]),
            })
            .await
            .std_context("send check connection")?;
        tokio::time::timeout(Duration::from_secs(3), async {
            while flows.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("no redial within 3s of the check: it waited for the blocked send")?;
        info!("redialled {:?} after the check", started.elapsed());
        Ok(())
    }

    /// A suspension, with no check, checks a connection's socket: one gone silent redials within
    /// a check's deadline, not at the periodic ping's.
    #[tokio::test]
    #[traced_test]
    async fn a_suspension_redials_a_connection_whose_socket_went_silent() -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let freeze = Arc::new(AtomicBool::new(false));
        let (url, flows, _proxy) = freezing_proxy(target, freeze.clone()).await;
        let (mut actor, _channels) = test_actor(url.clone(), RelayMap::empty());
        let suspensions = super::Suspensions::default();
        actor.suspended = suspensions.watch();
        let home = actor.my_relay.clone();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));

        tokio::time::timeout(Duration::from_secs(2), async {
            while !home.get().is_some_and(|status| status.is_connected()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("not connected")?;
        // Let the first ping, sent on connecting, get its pong, so none is outstanding.
        tokio::time::sleep(Duration::from_millis(200)).await;

        freeze.store(true, Ordering::SeqCst);
        let started = std::time::Instant::now();
        suspensions.note();
        tokio::time::timeout(Duration::from_secs(3), async {
            while flows.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("no redial within 3s of the suspension")?;
        info!("redialled {:?} after the suspension", started.elapsed());
        Ok(())
    }

    /// A suspension, with no check, ends a backoff.
    #[tokio::test]
    #[traced_test]
    async fn a_suspension_ends_a_backoff() {
        tokio::time::pause();
        let (mut actor, _channels) = undialable_actor();
        let suspensions = super::Suspensions::default();
        actor.suspended = suspensions.watch();
        let note = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            suspensions.note();
        };
        let started = tokio::time::Instant::now();
        let (keep, ()) = tokio::join!(actor.sleep_backoff(Duration::from_secs(10)), note);
        assert!(
            keep && started.elapsed() < Duration::from_secs(1),
            "the suspension left the backoff to run for {:?}",
            started.elapsed()
        );
    }

    /// The dial a suspension starts runs on the interfaces the newest finished read found: a
    /// later check that finds other interfaces restarts it, one that finds those leaves it alone.
    #[tokio::test]
    #[traced_test]
    async fn a_suspensions_dial_runs_on_the_interfaces_last_read() -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 100).await;
        let (mut actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let suspensions = super::Suspensions::default();
        actor.suspended = suspensions.watch();
        let read = actor.interfaces.read().await.ips;
        actor
            .my_relay
            .set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let flows_reach = |n: usize, within: Duration| {
            let flows = flows.clone();
            tokio::time::timeout(within, async move {
                while flows.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        let check = async |local_ips: Vec<std::net::IpAddr>| {
            channels
                .inbox
                .send(ActiveRelayMessage::CheckConnection {
                    sample: Sample::fresh(local_ips),
                })
                .await
                .ok();
        };
        let other: Vec<std::net::IpAddr> = vec![std::net::Ipv4Addr::new(10, 99, 0, 2).into()];
        assert!(!read.contains(&other[0]));

        flows_reach(1, Duration::from_secs(2))
            .await
            .std_context("no first dial")?;
        suspensions.note();
        flows_reach(2, Duration::from_secs(2))
            .await
            .std_context("the suspension left the dial alone")?;
        check(other).await;
        flows_reach(3, Duration::from_secs(1))
            .await
            .std_context("a check on other interfaces left the suspension's dial alone")?;

        suspensions.note();
        flows_reach(4, Duration::from_secs(2))
            .await
            .std_context("the second suspension left the dial alone")?;
        check(read).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            flows.load(Ordering::SeqCst),
            4,
            "a check on the interfaces the actor read restarted the suspension's dial"
        );
        Ok(())
    }

    /// A check whose read of the interfaces started before a suspension's dial and ended after it
    /// is newer than the interfaces that dial ran on: when it found others, it restarts the dial.
    #[tokio::test]
    #[traced_test]
    async fn a_check_whose_read_ends_after_a_suspensions_dial_restarts_it_when_it_found_other_interfaces()
    -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 100).await;
        let (mut actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let suspensions = super::Suspensions::default();
        actor.suspended = suspensions.watch();
        let (interfaces, mut reads) = scripted_interfaces();
        actor.interfaces = interfaces.clone();
        actor
            .my_relay
            .set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let flows_reach = |n: usize, within: Duration| {
            let flows = flows.clone();
            tokio::time::timeout(within, async move {
                while flows.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        let other: std::net::IpAddr = std::net::Ipv4Addr::new(10, 99, 0, 2).into();

        flows_reach(1, Duration::from_secs(2))
            .await
            .std_context("no first dial")?;
        let checking = tokio::spawn({
            let interfaces = interfaces.clone();
            async move { interfaces.read().await }
        });
        let first = reads.recv().await.expect("the check's read");
        suspensions.note();
        flows_reach(2, Duration::from_secs(2))
            .await
            .std_context("the suspension left the dial alone")?;
        first.send(vec![other]).ok();
        let sample = checking.await.expect("read");
        channels
            .inbox
            .send(ActiveRelayMessage::CheckConnection { sample })
            .await
            .ok();
        flows_reach(3, Duration::from_secs(1)).await.std_context(
            "a check that found other interfaces after the suspension's dial started left it alone",
        )?;
        Ok(())
    }

    /// A check whose read ended before a suspension's dial started leaves that dial alone,
    /// whatever it found: the dial ran on what it read.
    #[tokio::test]
    #[traced_test]
    async fn a_check_whose_read_ended_before_a_suspensions_dial_leaves_it_alone() -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 100).await;
        let (mut actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let suspensions = super::Suspensions::default();
        actor.suspended = suspensions.watch();
        let (interfaces, mut reads) = scripted_interfaces();
        actor.interfaces = interfaces.clone();
        actor
            .my_relay
            .set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let flows_reach = |n: usize, within: Duration| {
            let flows = flows.clone();
            tokio::time::timeout(within, async move {
                while flows.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        let other: std::net::IpAddr = std::net::Ipv4Addr::new(10, 99, 0, 2).into();

        flows_reach(1, Duration::from_secs(2))
            .await
            .std_context("no first dial")?;
        let checking = tokio::spawn({
            let interfaces = interfaces.clone();
            async move { interfaces.read().await }
        });
        reads
            .recv()
            .await
            .expect("the check's read")
            .send(vec![other])
            .ok();
        let sample = checking.await.expect("read");
        suspensions.note();
        flows_reach(2, Duration::from_secs(2))
            .await
            .std_context("the suspension left the dial alone")?;
        channels
            .inbox
            .send(ActiveRelayMessage::CheckConnection { sample })
            .await
            .ok();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            flows.load(Ordering::SeqCst),
            2,
            "a check read before the suspension's dial started restarted it"
        );
        Ok(())
    }

    /// A check that restarts a dial while a newer read than its own has ended records that read's
    /// interfaces with that read for the dial: a later check on those interfaces leaves the dial
    /// alone.
    #[tokio::test]
    #[traced_test]
    async fn a_dial_a_check_restarts_records_the_interfaces_of_the_read_it_counts_as_its_own()
    -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 100).await;
        let (mut actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let (interfaces, mut reads) = scripted_interfaces();
        actor.interfaces = interfaces.clone();
        actor
            .my_relay
            .set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let flows_reach = |n: usize, within: Duration| {
            let flows = flows.clone();
            tokio::time::timeout(within, async move {
                while flows.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        let wifi: Vec<std::net::IpAddr> = vec![std::net::Ipv4Addr::new(192, 168, 1, 2).into()];
        let cell: Vec<std::net::IpAddr> = vec![std::net::Ipv4Addr::new(10, 99, 0, 2).into()];

        flows_reach(1, Duration::from_secs(2))
            .await
            .std_context("no first dial")?;
        let on_wifi = read_as(&interfaces, &mut reads, wifi).await;
        let _on_cell = read_as(&interfaces, &mut reads, cell.clone()).await;
        channels
            .inbox
            .send(ActiveRelayMessage::CheckConnection { sample: on_wifi })
            .await
            .ok();
        flows_reach(2, Duration::from_secs(2))
            .await
            .std_context("the check left the dial alone")?;
        let again_on_cell = read_as(&interfaces, &mut reads, cell).await;
        channels
            .inbox
            .send(ActiveRelayMessage::CheckConnection {
                sample: again_on_cell,
            })
            .await
            .ok();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            flows.load(Ordering::SeqCst),
            2,
            "a check on the interfaces of the read the check's dial counts as its own restarted it"
        );
        Ok(())
    }

    /// A check that ends a backoff while a newer read than its own has ended: the dial after the
    /// backoff records that read's interfaces with that read, so a later check on those interfaces
    /// leaves it alone.
    #[tokio::test]
    #[traced_test]
    async fn the_dial_after_a_backoff_a_check_ended_records_the_interfaces_of_the_read_it_counts_as_its_own()
     {
        let (mut actor, channels) = undialable_actor();
        let (interfaces, mut reads) = scripted_interfaces();
        actor.interfaces = interfaces.clone();
        let wifi: Vec<std::net::IpAddr> = vec![std::net::Ipv4Addr::new(192, 168, 1, 2).into()];
        let cell: Vec<std::net::IpAddr> = vec![std::net::Ipv4Addr::new(10, 99, 0, 2).into()];

        let on_wifi = read_as(&interfaces, &mut reads, wifi).await;
        let _on_cell = read_as(&interfaces, &mut reads, cell.clone()).await;
        channels
            .inbox
            .send(ActiveRelayMessage::CheckConnection { sample: on_wifi })
            .await
            .ok();
        assert!(
            actor.sleep_backoff(Duration::from_secs(10)).await,
            "the check left the backoff to run"
        );
        // What the dial after the backoff starts with, see `run_dialing`.
        let _dial = actor.dial_relay();
        let again_on_cell = read_as(&interfaces, &mut reads, cell).await;
        assert!(
            !actor.check_acts(again_on_cell),
            "a check on the interfaces of the read the dial counts as its own restarts it"
        );
    }

    /// A check whose read of the interfaces ended before the dial of the connection started leaves
    /// the connection alone, though the interfaces it found do not hold the connection's address.
    #[tokio::test]
    #[traced_test]
    async fn a_check_read_before_a_connections_dial_leaves_it_alone() -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 0).await;
        let (mut actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let (interfaces, mut reads) = scripted_interfaces();
        actor.interfaces = interfaces.clone();
        let home = actor.my_relay.clone();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let checking = tokio::spawn({
            let interfaces = interfaces.clone();
            async move { interfaces.read().await }
        });
        reads
            .recv()
            .await
            .expect("the check's read")
            .send(vec![std::net::Ipv4Addr::new(10, 99, 0, 2).into()])
            .ok();
        let sample = checking.await.expect("read");
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !home.get().is_some_and(|status| status.is_connected()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("not connected")?;

        channels
            .inbox
            .send(ActiveRelayMessage::CheckConnection { sample })
            .await
            .ok();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            flows.load(Ordering::SeqCst),
            1,
            "a check read before the connection's dial ended it"
        );
        assert!(home.get().is_some_and(|status| status.is_connected()));
        Ok(())
    }

    /// A wake through a [`RelayActor`] on a relay that never answers: its relay actor dials, then
    /// the wake's check starts reading the interfaces, the actor handles the suspension, and only
    /// once the suspension's dial started does that read end, finding `found`. Returns the dials.
    async fn a_wake_whose_read_ends_after_the_suspensions_dial(
        found: Vec<std::net::IpAddr>,
    ) -> Result<usize> {
        use std::sync::atomic::Ordering;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 100).await;
        let (interfaces, mut reads) = scripted_interfaces();
        let suspensions = super::Suspensions::default();
        let (inbox, datagrams, _recv, _actor) =
            relay_actor_with(interfaces, suspensions.clone(), Default::default());
        let flows_reach = |n: usize, within: Duration| {
            let flows = flows.clone();
            tokio::time::timeout(within, async move {
                while flows.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };

        reads
            .recv()
            .await
            .expect("the relay actor's first read")
            .send(vec![std::net::Ipv4Addr::LOCALHOST.into()])
            .ok();
        datagrams
            .send(RelaySendItem {
                remote_endpoint: SecretKey::from_bytes(&[2u8; 32]).public(),
                url,
                datagrams: Datagrams::from(&b"hello"[..]),
            })
            .await
            .std_context("relay actor alive")?;
        flows_reach(1, Duration::from_secs(2))
            .await
            .std_context("no first dial")?;
        inbox
            .send(RelayActorMessage::CheckConnectionAfterNetworkChange)
            .await
            .std_context("relay actor alive")?;
        let wakes_read = reads.recv().await.expect("the wake's read");
        suspensions.note();
        flows_reach(2, Duration::from_secs(2))
            .await
            .std_context("the suspension left the dial alone")?;
        wakes_read.send(found).ok();
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok(flows.load(Ordering::SeqCst))
    }

    /// A wake's read that ends after the suspension's dial started, on other interfaces than that
    /// dial ran on, restarts it: from Wi-Fi to cellular, the dial on Wi-Fi is stale.
    #[tokio::test]
    #[traced_test]
    async fn a_wakes_read_that_ends_after_the_suspensions_dial_on_other_interfaces_restarts_it()
    -> Result {
        let dials = a_wake_whose_read_ends_after_the_suspensions_dial(vec![
            std::net::Ipv4Addr::new(10, 99, 0, 2).into(),
        ])
        .await?;
        assert_eq!(
            dials, 3,
            "the wake's read of other interfaces left the dial alone"
        );
        Ok(())
    }

    /// A wake's read that ends after the suspension's dial started, on the interfaces that dial
    /// ran on, leaves it alone.
    #[tokio::test]
    #[traced_test]
    async fn a_wakes_read_that_ends_after_the_suspensions_dial_on_the_same_interfaces_leaves_it_alone()
    -> Result {
        let dials = a_wake_whose_read_ends_after_the_suspensions_dial(vec![
            std::net::Ipv4Addr::LOCALHOST.into(),
        ])
        .await?;
        assert_eq!(
            dials, 2,
            "the wake's read of the same interfaces restarted the dial"
        );
        Ok(())
    }

    /// A wake whose read ends, on other interfaces, before the actor handles the suspension: its
    /// check restarts the dial, the suspension restarts it once more, and nothing after.
    #[tokio::test]
    #[traced_test]
    async fn a_wakes_read_that_ends_before_the_suspension_restarts_the_dial_once_and_the_suspension_once()
    -> Result {
        use std::sync::atomic::Ordering;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 100).await;
        let (interfaces, mut reads) = scripted_interfaces();
        let suspensions = super::Suspensions::default();
        let (inbox, datagrams, _recv, _actor) =
            relay_actor_with(interfaces, suspensions.clone(), Default::default());
        let flows_reach = |n: usize, within: Duration| {
            let flows = flows.clone();
            tokio::time::timeout(within, async move {
                while flows.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };

        reads
            .recv()
            .await
            .expect("the relay actor's first read")
            .send(vec![std::net::Ipv4Addr::LOCALHOST.into()])
            .ok();
        datagrams
            .send(RelaySendItem {
                remote_endpoint: SecretKey::from_bytes(&[2u8; 32]).public(),
                url,
                datagrams: Datagrams::from(&b"hello"[..]),
            })
            .await
            .std_context("relay actor alive")?;
        flows_reach(1, Duration::from_secs(2))
            .await
            .std_context("no first dial")?;
        inbox
            .send(RelayActorMessage::CheckConnectionAfterNetworkChange)
            .await
            .std_context("relay actor alive")?;
        reads
            .recv()
            .await
            .expect("the wake's read")
            .send(vec![std::net::Ipv4Addr::new(10, 99, 0, 2).into()])
            .ok();
        flows_reach(2, Duration::from_secs(2))
            .await
            .std_context("the wake's check left the dial alone")?;
        suspensions.note();
        flows_reach(3, Duration::from_secs(2))
            .await
            .std_context("the suspension left the dial alone")?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            flows.load(Ordering::SeqCst),
            3,
            "a dial after the suspension's"
        );
        Ok(())
    }

    /// A wake whose read ends after the suspension's dial connected, finding interfaces that do
    /// not hold that connection's address, ends the connection: the dial ran on an address the
    /// device no longer has.
    #[tokio::test]
    #[traced_test]
    async fn a_wakes_read_that_ends_after_the_suspensions_dial_connected_checks_its_address()
    -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 1).await;
        let (interfaces, mut reads) = scripted_interfaces();
        let suspensions = super::Suspensions::default();
        let home = super::HomeRelayWatch::default();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let (inbox, datagrams, _recv, _actor) =
            relay_actor_with(interfaces, suspensions.clone(), home.clone());
        let flows_reach = |n: usize, within: Duration| {
            let flows = flows.clone();
            tokio::time::timeout(within, async move {
                while flows.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };

        reads
            .recv()
            .await
            .expect("the relay actor's first read")
            .send(vec![std::net::Ipv4Addr::LOCALHOST.into()])
            .ok();
        datagrams
            .send(RelaySendItem {
                remote_endpoint: SecretKey::from_bytes(&[2u8; 32]).public(),
                url,
                datagrams: Datagrams::from(&b"hello"[..]),
            })
            .await
            .std_context("relay actor alive")?;
        flows_reach(1, Duration::from_secs(2))
            .await
            .std_context("no first dial")?;
        inbox
            .send(RelayActorMessage::CheckConnectionAfterNetworkChange)
            .await
            .std_context("relay actor alive")?;
        let wakes_read = reads.recv().await.expect("the wake's read");
        suspensions.note();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !home.get().is_some_and(|status| status.is_connected()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("the suspension's dial did not connect")?;
        wakes_read
            .send(vec![std::net::Ipv4Addr::new(10, 99, 0, 2).into()])
            .ok();
        flows_reach(3, Duration::from_secs(1))
            .await
            .std_context("the wake's read of other interfaces left the connection alone")?;
        Ok(())
    }

    /// A fresh relay actor whose first read of the interfaces hangs still starts a relay actor
    /// for a datagram, which dials.
    #[tokio::test]
    #[traced_test]
    async fn a_fresh_relay_actor_dials_while_its_first_read_of_the_interfaces_hangs() -> Result {
        use std::sync::atomic::Ordering;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 100).await;
        let (interfaces, mut reads) = scripted_interfaces();
        let (_inbox, datagrams, _recv, _actor) =
            relay_actor_with(interfaces, Default::default(), Default::default());
        let _first_read = reads.recv().await.expect("the relay actor's first read");
        datagrams
            .send(RelaySendItem {
                remote_endpoint: SecretKey::from_bytes(&[2u8; 32]).public(),
                url,
                datagrams: Datagrams::from(&b"hello"[..]),
            })
            .await
            .std_context("relay actor alive")?;
        tokio::time::timeout(Duration::from_secs(1), async {
            while flows.load(Ordering::SeqCst) < 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("no dial while the first read hangs")?;
        Ok(())
    }

    /// A relay actor whose wake's read of the interfaces hangs still starts a relay actor for a
    /// datagram, which dials.
    #[tokio::test]
    #[traced_test]
    async fn a_relay_actor_dials_for_a_datagram_while_a_wakes_read_of_the_interfaces_hangs()
    -> Result {
        use std::sync::atomic::Ordering;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 100).await;
        let (interfaces, mut reads) = scripted_interfaces();
        let (inbox, datagrams, _recv, _actor) =
            relay_actor_with(interfaces, Default::default(), Default::default());
        reads
            .recv()
            .await
            .expect("the relay actor's first read")
            .send(vec![std::net::Ipv4Addr::LOCALHOST.into()])
            .ok();
        inbox
            .send(RelayActorMessage::CheckConnectionAfterNetworkChange)
            .await
            .std_context("relay actor alive")?;
        let _wake_read = reads.recv().await.expect("the wake's read");
        datagrams
            .send(RelaySendItem {
                remote_endpoint: SecretKey::from_bytes(&[2u8; 32]).public(),
                url,
                datagrams: Datagrams::from(&b"hello"[..]),
            })
            .await
            .std_context("relay actor alive")?;
        tokio::time::timeout(Duration::from_secs(1), async {
            while flows.load(Ordering::SeqCst) < 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("no dial while the wake's read hangs")?;
        Ok(())
    }

    /// A suspension restarts the dial while a read of the interfaces hangs, and the actor goes
    /// on answering whether it has a route.
    #[tokio::test]
    #[traced_test]
    async fn a_suspension_restarts_the_dial_while_a_read_of_the_interfaces_hangs() -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (url, flows, _proxy) = slow_proxy(target, Duration::ZERO, 100).await;
        let (mut actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let suspensions = super::Suspensions::default();
        actor.suspended = suspensions.watch();
        let (interfaces, mut reads) = scripted_interfaces();
        actor.interfaces = interfaces;
        actor
            .my_relay
            .set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let _hang = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut held = Vec::new();
            while let Some(read) = reads.recv().await {
                held.push(read);
            }
        }));
        let flows_reach = |n: usize, within: Duration| {
            let flows = flows.clone();
            tokio::time::timeout(within, async move {
                while flows.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };

        flows_reach(1, Duration::from_secs(2))
            .await
            .std_context("no first dial")?;
        suspensions.note();
        flows_reach(2, Duration::from_secs(1))
            .await
            .std_context("the suspension left the dial alone")?;
        let (tx, rx) = oneshot::channel();
        channels
            .prio_inbox
            .send(ActiveRelayPrioMessage::HasEndpointRoute(
                SecretKey::from_bytes(&[2u8; 32]).public(),
                tx,
            ))
            .await
            .expect("actor alive");
        let reply = tokio::time::timeout(Duration::from_secs(1), rx)
            .await
            .std_context("no route answer within 1s")?
            .expect("sender dropped");
        assert!(!reply, "a dialing relay has no endpoint routes");
        Ok(())
    }

    /// A suspension ends a backoff while a read of the interfaces hangs.
    #[tokio::test]
    #[traced_test]
    async fn a_suspension_ends_a_backoff_while_a_read_of_the_interfaces_hangs() {
        tokio::time::pause();
        let (mut actor, _channels) = undialable_actor();
        let suspensions = super::Suspensions::default();
        actor.suspended = suspensions.watch();
        let (interfaces, mut reads) = scripted_interfaces();
        actor.interfaces = interfaces;
        let hang = async move {
            let mut held = Vec::new();
            while let Some(read) = reads.recv().await {
                held.push(read);
            }
        };
        let note = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            suspensions.note();
        };
        let started = tokio::time::Instant::now();
        let backoff = async {
            tokio::time::timeout(
                Duration::from_secs(1),
                actor.sleep_backoff(Duration::from_secs(10)),
            )
            .await
        };
        let ended = tokio::select! {
            (ended, ()) = async { tokio::join!(backoff, note) } => ended,
            () = hang => unreachable!("the reads never end"),
        };
        assert!(
            ended == Ok(true),
            "the suspension left the backoff to run for {:?}",
            started.elapsed()
        );
    }

    /// Without any check, a write blocked on a relay socket gone silent ends the connection at
    /// the send timer, [`PING_INTERVAL`] after the write started, and the actor redials: the
    /// bound on a relay that stopped taking what this end sends, with the socket full.
    #[tokio::test]
    #[traced_test]
    async fn a_write_blocked_on_a_silent_socket_redials_at_the_send_timer() -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let freeze = Arc::new(AtomicBool::new(false));
        let (url, flows, _proxy) = freezing_proxy(target, freeze.clone()).await;
        let (actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let home = actor.my_relay.clone();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));

        let connected = async || {
            tokio::time::timeout(Duration::from_secs(2), async {
                while !home.get().is_some_and(|status| status.is_connected()) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
        };
        connected().await.std_context("not connected")?;
        // Let the first ping, sent on connecting, get its pong, so none is outstanding.
        tokio::time::sleep(Duration::from_millis(200)).await;

        freeze.store(true, Ordering::SeqCst);
        let peer = SecretKey::from_bytes(&[7u8; 32]).public();
        let item = RelaySendItem {
            remote_endpoint: peer,
            url: url.clone(),
            datagrams: Datagrams::from(vec![0u8; 32 * 1024]),
        };
        // Upload until the actor stops taking datagrams: its send is blocked on the full socket.
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let sent = tokio::time::timeout(
                    Duration::from_millis(500),
                    channels._send_datagrams.send(item.clone()),
                );
                if sent.await.is_err() {
                    break;
                }
            }
        })
        .await
        .std_context("the upload never blocked")?;
        assert_eq!(flows.load(Ordering::SeqCst), 1);

        // No check: the send timer of the blocked write is the bound.
        let started = std::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(18), async {
            while flows.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("no redial within 18s of the blocked write")?;
        let elapsed = started.elapsed();
        info!("redialled {elapsed:?} after the write blocked");
        assert!(
            elapsed >= Duration::from_secs(10),
            "redialled after {elapsed:?}: something other than the send timer"
        );
        Ok(())
    }

    /// A TCP forwarder to `target` whose first flow, once `cut` is set, still takes what the
    /// client sends but passes none of it on, and keeps passing on what the relay sends; when the
    /// relay closes, it holds the client's socket open. Later flows forward normally. Returns its
    /// URL and a count of the flows it accepted.
    async fn downlink_only_proxy(
        target: std::net::SocketAddr,
        cut: Arc<AtomicBool>,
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
        let url = format!("https://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let flows = Arc::new(AtomicUsize::new(0));
        let counter = flows.clone();
        let task = tokio::spawn(async move {
            loop {
                let (client, _) = listener.accept().await.expect("accept");
                let first = counter.fetch_add(1, Ordering::SeqCst) == 0;
                let relay = tokio::net::TcpStream::connect(target).await.expect("relay");
                let cut = first.then(|| cut.clone());
                let (mut client_read, mut client_write) = client.into_split();
                let (mut relay_read, mut relay_write) = relay.into_split();
                let held = cut.is_some();
                tokio::spawn(async move {
                    let mut chunk = vec![0u8; 16 * 1024];
                    loop {
                        let n = match client_read.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        if cut.as_ref().is_some_and(|c| c.load(Ordering::SeqCst)) {
                            continue;
                        }
                        if relay_write.write_all(&chunk[..n]).await.is_err() {
                            return;
                        }
                    }
                });
                tokio::spawn(async move {
                    tokio::io::copy(&mut relay_read, &mut client_write)
                        .await
                        .ok();
                    if held {
                        // Hold the client's socket open: it hears nothing more.
                        std::future::pending::<()>().await;
                    }
                });
            }
        });
        (url, flows, AbortOnDropHandle::new(task))
    }

    /// A relay path that still delivers what the relay sends, a peer's datagrams among them, but
    /// no longer forwards what this end sends, and answers checks with those frames: the relay
    /// server drops a client that does not answer its pings, the frames stop, and this end's
    /// periodic ping, which they no longer postpone, goes unanswered and redials. That bound is
    /// long, the server's ping interval and deadline, then ours, with no check after the
    /// frames stop: this prints it.
    #[tokio::test]
    #[traced_test]
    async fn a_relay_path_that_forwards_only_downlink_redials_once_the_relay_drops_the_client()
    -> Result {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use super::RelayConnectionState;

        let (_relay_map, relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let cut = Arc::new(AtomicBool::new(false));
        let (url, flows, _proxy) = downlink_only_proxy(target, cut.clone()).await;
        let (actor, mut channels) = test_actor(url.clone(), RelayMap::empty());
        let me = SecretKey::from_bytes(&[1u8; 32]).public();
        let home = actor.my_relay.clone();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));
        let received = Arc::new(AtomicUsize::new(0));
        let _receiver = {
            let received = received.clone();
            let mut recv = std::mem::replace(&mut channels._recv_datagrams, mpsc::channel(1).1);
            AbortOnDropHandle::new(tokio::spawn(async move {
                while recv.recv().await.is_some() {
                    received.fetch_add(1, Ordering::SeqCst);
                }
            }))
        };

        // A peer on the relay that streams datagrams to this end.
        let (peer_send, peer_send_rx) = mpsc::channel(16);
        let (peer_recv_tx, _peer_recv) = mpsc::channel(16);
        let (_peer_prio, peer_prio_rx) = mpsc::channel(8);
        let (_peer_inbox, peer_inbox_rx) = mpsc::channel(16);
        let _peer = start_active_relay_actor(
            SecretKey::from_bytes(&[9u8; 32]),
            CancellationToken::new(),
            relay_url.clone(),
            peer_prio_rx,
            peer_inbox_rx,
            peer_send_rx,
            peer_recv_tx,
            Default::default(),
            info_span!("streaming-peer"),
        );
        let _stream = AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                let item = RelaySendItem {
                    remote_endpoint: me,
                    url: relay_url.clone(),
                    datagrams: Datagrams::from(vec![0u8; 100]),
                };
                if peer_send.send(item).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }));

        tokio::time::timeout(Duration::from_secs(5), async {
            while !home.get().is_some_and(|status| status.is_connected())
                || received.load(Ordering::SeqCst) == 0
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("not connected, or the peer's datagrams do not arrive")?;
        cut.store(true, Ordering::SeqCst);
        let started = std::time::Instant::now();
        let before = received.load(Ordering::SeqCst);
        let checks = {
            let inbox = channels.inbox.clone();
            AbortOnDropHandle::new(tokio::spawn(async move {
                loop {
                    let check = ActiveRelayMessage::CheckConnection {
                        sample: Sample::fresh(vec![std::net::Ipv4Addr::LOCALHOST.into()]),
                    };
                    if inbox.send(check).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }))
        };
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            flows.load(Ordering::SeqCst),
            1,
            "redialled while frames arrive"
        );
        assert!(
            received.load(Ordering::SeqCst) > before,
            "the peer's datagrams stopped arriving with the uplink"
        );
        // No more checks: the worst case, where only the periodic ping is left.
        drop(checks);
        tokio::time::timeout(Duration::from_secs(60), async {
            while flows.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .std_context("no redial within 60s of the uplink going dead")?;
        println!(
            "uplink-dead relay path redialled {:?} after the uplink died",
            started.elapsed()
        );
        Ok(())
    }

    /// A frame that answers a check whose ping is not written yet, its send waiting behind
    /// another, leaves that ping unsent: no obsolete ping goes out, and the next check schedules
    /// exactly one.
    #[tokio::test]
    async fn a_frame_that_answers_a_check_not_yet_written_leaves_its_ping_unsent() {
        use super::ConnectedRelayState;
        use iroh_relay::protos::relay::RelayToClientMsg;

        let (mut actor, _channels) = undialable_actor();
        let mut state = ConnectedRelayState {
            ping_tracker: PingTracker::default(),
            endpoints_present: Default::default(),
            last_packet_src: None,
            pong_pending: None,
            ping_pending: None,
            established: true,
            rate_limited: false,
            test_pong: None,
        };
        let local: std::net::SocketAddr = (std::net::Ipv4Addr::LOCALHOST, 4242).into();
        let check = || ActiveRelayMessage::CheckConnection {
            sample: Sample::fresh(vec![local.ip()]),
        };
        let frame = || RelayToClientMsg::EndpointGone(SecretKey::from_bytes(&[3u8; 32]).public());

        actor
            .handle_msg_while_connected(check(), &mut state, Some(local))
            .expect("a check on the same interfaces");
        assert!(
            state.ping_pending.is_some(),
            "the check's ping waits to be sent"
        );
        actor.handle_relay_msg(frame(), &mut state);
        assert_eq!(
            state.ping_pending, None,
            "the answered check's ping is still to be sent"
        );

        actor
            .handle_msg_while_connected(check(), &mut state, Some(local))
            .expect("a check on the same interfaces");
        let next = state.ping_pending.expect("the next check schedules a ping");
        actor
            .handle_msg_while_connected(check(), &mut state, Some(local))
            .expect("a check on the same interfaces");
        assert_eq!(
            state.ping_pending,
            Some(next),
            "a third check scheduled another ping"
        );
    }

    /// A TCP proxy to `target` that passes what the client sends on at 100 KiB/s, and the
    /// rest at once, counting the bytes passed on.
    async fn throttling_proxy(
        target: std::net::SocketAddr,
    ) -> (
        RelayUrl,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
        AbortOnDropHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind proxy");
        let url = format!("https://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let flows = Arc::new(AtomicUsize::new(0));
        let passed = Arc::new(AtomicUsize::new(0));
        let (counter, passed_on) = (flows.clone(), passed.clone());
        let task = tokio::spawn(async move {
            loop {
                let (client, _) = listener.accept().await.expect("accept");
                counter.fetch_add(1, Ordering::SeqCst);
                let relay = tokio::net::TcpStream::connect(target).await.expect("relay");
                let (mut client_read, mut client_write) = client.into_split();
                let (mut relay_read, mut relay_write) = relay.into_split();
                let passed_on = passed_on.clone();
                tokio::spawn(async move {
                    let mut chunk = [0u8; 1024];
                    loop {
                        let n = match client_read.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        if relay_write.write_all(&chunk[..n]).await.is_err() {
                            return;
                        }
                        passed_on.fetch_add(n, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                });
                tokio::spawn(async move {
                    tokio::io::copy(&mut relay_read, &mut client_write)
                        .await
                        .ok();
                });
            }
        });
        (url, flows, passed, AbortOnDropHandle::new(task))
    }

    /// The control beside [`a_check_redials_a_silent_socket_with_an_upload_blocked_in_flight`]:
    /// checks every 300 ms during an upload that drains slowly to a peer, the send blocked far
    /// longer than a check's deadline, leave the connection alone. The check's ping waits behind
    /// the upload, but the peer's datagrams coming back through the relay answer the check.
    #[tokio::test]
    #[traced_test]
    async fn checks_every_300ms_leave_a_slowly_draining_upload_to_a_peer_alone() -> Result {
        use std::sync::atomic::Ordering;

        use super::RelayConnectionState;

        let (_relay_map, relay_url, server) = test_utils::run_relay_server().await?;
        let target = server.https_addr().expect("configured");
        let (peer, _echo) = start_echo_endpoint(relay_url);
        let (url, flows, passed, _proxy) = throttling_proxy(target).await;
        let (actor, channels) = test_actor(url.clone(), RelayMap::empty());
        let home = actor.my_relay.clone();
        home.set(url.clone(), RelayConnectionState::Connecting);
        let _actor = AbortOnDropHandle::new(tokio::spawn(actor.run()));

        tokio::time::timeout(Duration::from_secs(2), async {
            while !home.get().is_some_and(|status| status.is_connected()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .std_context("not connected")?;
        // Let the first ping get its pong: the round trip is measured, so a check's deadline
        // is the shortest, 500 ms.
        tokio::time::sleep(Duration::from_millis(500)).await;

        let item = RelaySendItem {
            remote_endpoint: peer,
            url: url.clone(),
            datagrams: Datagrams::from(vec![0u8; 32 * 1024]),
        };
        // Upload until the actor stops taking datagrams at once, and on after that.
        let sender = channels._send_datagrams.clone();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let sent =
                    tokio::time::timeout(Duration::from_millis(200), sender.send(item.clone()));
                if sent.await.is_err() {
                    break;
                }
            }
        })
        .await
        .std_context("the upload never blocked")?;
        let _upload = AbortOnDropHandle::new(tokio::spawn(async move {
            while sender.send(item.clone()).await.is_ok() {}
        }));

        let before = passed.load(Ordering::SeqCst);
        for _ in 0..10 {
            channels
                .inbox
                .send(ActiveRelayMessage::CheckConnection {
                    sample: Sample::fresh(vec![std::net::Ipv4Addr::LOCALHOST.into()]),
                })
                .await
                .std_context("send check connection")?;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert_eq!(
            flows.load(Ordering::SeqCst),
            1,
            "a check redialled a draining upload"
        );
        let drained = passed.load(Ordering::SeqCst) - before;
        assert!(
            drained > 100 * 1024,
            "the upload drained {drained} bytes in 3 s"
        );
        Ok(())
    }

    /// A suspension records the interfaces the actor read before its dial: a check that finds
    /// the same leaves that dial alone, one that finds others restarts it.
    #[test]
    fn a_suspension_records_the_interfaces_read_before_its_dial_and_a_check_on_others_acts() {
        use super::{DialChecks, SystemTime};

        let wifi: Vec<std::net::IpAddr> = vec![std::net::Ipv4Addr::new(192, 168, 1, 2).into()];
        let cell: Vec<std::net::IpAddr> = vec![std::net::Ipv4Addr::new(10, 0, 0, 2).into()];
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let ms = Duration::from_millis(1);

        let mut checks = DialChecks::default();
        checks.dialed(t, wifi.clone());
        assert!(
            !checks.acts(t + 800 * ms, wifi.clone(), false),
            "the check the wake sent beside the suspension, same interfaces"
        );
        assert!(
            checks.acts(t + 1_000 * ms, cell.clone(), false),
            "other interfaces"
        );

        let mut checks = DialChecks::default();
        checks.dialed(t, wifi.clone());
        assert!(
            checks.acts(t + 800 * ms, cell.clone(), false),
            "the first check after the suspension, on other interfaces"
        );
        assert!(
            !checks.acts(t + 1_000 * ms, cell, false),
            "the same interfaces as that check"
        );
    }

    /// A check leaves a dial or a backoff alone only if a check acted on the same interfaces less
    /// than [`DIAL_CHECK_WINDOW`] (a dial's budget) of wall-clock time ago, since a connection was
    /// last established, and is not forced.
    #[test]
    fn a_check_acts_unless_a_recent_check_on_the_same_interfaces_acted_since_the_relay_was_established()
     {
        use super::{CONNECT_TIMEOUT, DIAL_CHECK_WINDOW, DialChecks, SystemTime};

        assert_eq!(DIAL_CHECK_WINDOW, CONNECT_TIMEOUT);
        let wifi: Vec<std::net::IpAddr> = vec![
            std::net::Ipv4Addr::new(192, 168, 1, 2).into(),
            "2001:db8::2".parse().unwrap(),
        ];
        let cell: Vec<std::net::IpAddr> = vec![std::net::Ipv4Addr::new(10, 0, 0, 2).into()];
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let second = Duration::from_secs(1);
        let ms = Duration::from_millis(1);

        let mut checks = DialChecks::default();
        assert!(checks.acts(t, wifi.clone(), false), "no check acted yet");
        assert!(
            !checks.acts(t + second, wifi.clone(), false),
            "same interfaces, 1 s later"
        );
        let mut reordered = wifi.clone();
        reordered.reverse();
        assert!(
            !checks.acts(t + 3 * second, reordered, false),
            "same interfaces in another order"
        );
        assert!(
            !checks.acts(t + 9_999 * ms, wifi.clone(), false),
            "inside the dial's budget"
        );
        assert!(
            checks.acts(t + DIAL_CHECK_WINDOW, wifi.clone(), false),
            "the window ends {DIAL_CHECK_WINDOW:?} after the check that acted"
        );
        let t = t + DIAL_CHECK_WINDOW;
        assert!(
            checks.acts(t + second, cell.clone(), false),
            "other interfaces"
        );
        assert!(
            checks.acts(t + 2 * second, wifi.clone(), false),
            "back on the first interfaces"
        );
        assert!(
            checks.acts(t + 3 * second, wifi.clone(), true),
            "a forced check, 1 s after the check that acted, same interfaces"
        );
        assert!(
            !checks.acts(t + 4 * second, wifi.clone(), false),
            "a check after the forced one is left out"
        );

        // A device that slept 10 minutes: a monotonic clock may have stood still, this does not.
        assert!(
            checks.acts(t + 600 * second, wifi.clone(), false),
            "after a sleep"
        );
        // A wall clock set back.
        assert!(checks.acts(t, wifi.clone(), false), "a clock set back");

        // A failed attempt does not reset it, so a relay that keeps failing is retried at most
        // once per window, not at the pace of the checks; an established connection does.
        assert!(
            !checks.acts(t + second, wifi.clone(), false),
            "a check 1 s after the last that acted, whatever failed in between"
        );
        checks.established();
        assert!(
            checks.acts(t + 2 * second, wifi, false),
            "the first check after a connection was established"
        );
    }

    #[test]
    fn test_home_relay_watch_url_guard() {
        use super::{HomeRelayWatch, RelayConnectionState};
        use crate::endpoint::RelayStatus;

        let watch = HomeRelayWatch::default();
        let a: RelayUrl = "https://a.example.com".parse().unwrap();
        let b: RelayUrl = "https://b.example.com".parse().unwrap();

        // Actor A becomes home and connects
        watch.set(a.clone(), RelayConnectionState::Connecting);
        watch.set_status(&a, RelayConnectionState::Connected);
        assert_eq!(
            watch.get(),
            Some(RelayStatus::new(a.clone(), RelayConnectionState::Connected)),
        );

        // RelayActor migrates home to B
        watch.set(b.clone(), RelayConnectionState::Connecting);

        // Old actor A tries to write -- rejected because URL changed
        watch.set_status(
            &a,
            RelayConnectionState::Disconnected { last_failure: None },
        );
        assert_eq!(
            watch.get(),
            Some(RelayStatus::new(
                b.clone(),
                RelayConnectionState::Connecting
            )),
        );

        // Actor B writes normally
        watch.set_status(&b, RelayConnectionState::Connected);
        assert_eq!(
            watch.get(),
            Some(RelayStatus::new(b, RelayConnectionState::Connected)),
        );
    }
}
