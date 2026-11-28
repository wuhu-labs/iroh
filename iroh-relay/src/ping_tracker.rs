use n0_future::time::{self, Duration, Instant};
use tracing::debug;

/// Maximum time for a ping response in the relay protocol.
const PING_TIMEOUT: Duration = Duration::from_secs(5);

/// Minimum timeout for an RTT-based health check ping.
const MIN_HEALTH_CHECK_TIMEOUT: Duration = Duration::from_millis(500);

/// Timeout of a [`PingTracker::check`] while no round trip was measured yet.
const UNMEASURED_CHECK_TIMEOUT: Duration = Duration::from_millis(1500);

/// Tracks pings on a single relay connection.
///
/// Only the last ping needs is useful, any previously sent ping is forgotten and ignored.
#[derive(Debug)]
pub struct PingTracker {
    inner: Option<PingInner>,
    max_timeout: Duration,
    /// Last measured round-trip time to the relay server.
    last_rtt: Option<Duration>,
}

#[derive(Debug)]
struct PingInner {
    data: [u8; 8],
    deadline: Instant,
    sent_at: Instant,
    /// Whether a [`PingTracker::check`] started this ping, rather than a periodic one.
    by_check: bool,
    /// The deadline of a periodic ping that a check brought in, to restore once the check is
    /// answered.
    periodic_deadline: Option<Instant>,
}

impl Default for PingTracker {
    fn default() -> Self {
        Self::new(PING_TIMEOUT)
    }
}

impl PingTracker {
    /// Creates a new ping tracker with the given maximum ping timeout.
    pub fn new(max_timeout: Duration) -> Self {
        Self {
            inner: None,
            max_timeout,
            last_rtt: None,
        }
    }

    /// Returns the maximum ping timeout.
    pub fn max_timeout(&self) -> Duration {
        self.max_timeout
    }

    /// Starts a new ping with an RTT-based timeout, unless one is outstanding: that ping, and its
    /// deadline, which a [`Self::check`] may have brought in, stay, and nothing is to be sent. A
    /// check's ping outstanding becomes the periodic one: only its pong answers it then, within
    /// the periodic deadline once the check is answered.
    pub fn new_ping(&mut self) -> Option<[u8; 8]> {
        let timeout = self.ping_timeout();
        if let Some(inner) = &mut self.inner {
            if inner.by_check {
                inner.by_check = false;
                inner.periodic_deadline = Some(inner.deadline.max(Instant::now() + timeout));
            }
            return None;
        }
        Some(self.new_ping_with_timeout(timeout))
    }

    /// Starts a new ping with a custom timeout.
    pub fn new_ping_with_timeout(&mut self, timeout: Duration) -> [u8; 8] {
        let ping_data = rand::random();
        let now = Instant::now();
        debug!(data = ?ping_data, "Sending ping to relay server.");
        self.inner = Some(PingInner {
            data: ping_data,
            deadline: now + timeout,
            sent_at: now,
            by_check: false,
            periodic_deadline: None,
        });
        ping_data
    }

    /// Updates the ping tracker with a received pong.
    ///
    /// Only the pong of the most recent ping will do anything.  There is no harm feeding
    /// any pong however.
    pub fn pong_received(&mut self, data: [u8; 8]) {
        if let Some(inner) = &self.inner
            && inner.data == data
        {
            let rtt = inner.sent_at.elapsed();
            debug!(?data, ?rtt, "Pong received from relay server");
            self.last_rtt = Some(rtt);
            self.inner = None;
        }
    }

    /// Makes the connection prove itself soon, as after a network change, and returns the data of
    /// the ping to send, if one is needed.
    ///
    /// Calls coalesce: a ping outstanding is not replaced, its deadline is only brought in to the
    /// check's until [`Self::answered`]. The deadline is the [`Self::ping_timeout`] of the
    /// measured round trip, or [`UNMEASURED_CHECK_TIMEOUT`] while none was measured.
    pub fn check(&mut self) -> Option<[u8; 8]> {
        let timeout = match self.last_rtt {
            Some(_) => self.ping_timeout(),
            None => UNMEASURED_CHECK_TIMEOUT.min(self.max_timeout),
        };
        if let Some(inner) = &mut self.inner {
            if !inner.by_check && inner.periodic_deadline.is_none() {
                inner.periodic_deadline = Some(inner.deadline);
            }
            inner.deadline = inner.deadline.min(Instant::now() + timeout);
            return None;
        }
        let data = self.new_ping_with_timeout(timeout);
        if let Some(inner) = &mut self.inner {
            inner.by_check = true;
        }
        Some(data)
    }

    /// The connection received something other than the pong: that answers a pending
    /// [`Self::check`], not a periodic ping.
    ///
    /// A ping the check started is no longer waited for, and its data is returned, so a caller
    /// that has not sent it yet need not; its pong, if it comes, measures no round trip. A
    /// periodic ping the check brought in gets its own deadline back and still waits for its
    /// pong.
    pub fn answered(&mut self) -> Option<[u8; 8]> {
        let inner = self.inner.as_mut()?;
        if inner.by_check {
            return self.inner.take().map(|inner| inner.data);
        }
        if let Some(deadline) = inner.periodic_deadline.take() {
            inner.deadline = deadline;
        }
        None
    }

    /// Returns the timeout for the next ping.
    ///
    /// Uses 3x the last measured RTT (to account for jitter), falling back to
    /// the default timeout if no RTT has been measured yet.
    pub fn ping_timeout(&self) -> Duration {
        self.last_rtt
            .map(|rtt| (rtt * 3).clamp(MIN_HEALTH_CHECK_TIMEOUT, self.max_timeout))
            .unwrap_or(self.max_timeout)
    }

    /// Cancel-safe waiting for a ping timeout.
    ///
    /// Unless the most recent sent ping times out, this will never return.
    pub async fn timeout(&mut self) {
        match self.inner {
            Some(PingInner { deadline, data, .. }) => {
                time::sleep_until(deadline).await;
                debug!(?data, "Ping timeout.");
                self.inner = None;
            }
            None => std::future::pending().await,
        }
    }
}
