#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    warn(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "reads syslog a Party sent: a count or a field that does not fit is refused, \
                  never a panic; the tests index bytes they wrote themselves"
    )
)]

//! Streams that arrive as syslog messages. One message is one Stream: the
//! RFC 5424 header is addressing and travels in the origin URI, and MSG —
//! what the application had to say — is what Xmip carries.
//!
//! Syslog is the operations floor's protocol: every server, switch and
//! appliance speaks it, over UDP on port 514 or TCP with octet counting (RFC
//! 6587). A Receive Location listens and takes what the estate reports; a
//! Send Location writes what a Message concluded to the collector everything
//! else already goes to. A payload that is already a syslog message is sent
//! as it is; any other is wrapped in a header naming this node.
//!
//! The origin URI carries what the header knew:
//! `syslog://peer?facility=16&severity=6&host=edge-01&app=xmip&msgid=-`.
//!
//! **Acceptance is at-most-once here** ([`AT_MOST_ONCE`]): neither carrier
//! answers a message — a datagram has nobody to answer, and RFC 6587 over
//! TCP has no acknowledgement either — so the sender is never told how the
//! receive cycle ended. Each message arrives whole.
//!
//! **Over TCP both ends keep the connection.** A Send Location keeps one
//! per collector in the capability's pool (`transport::Pool`), message after
//! message; a Receive Location keeps its senders' connections beside its
//! listener, each framed message one turn ([`connection`]). Until
//! 2026-10-21 every send opened a connection of its own.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "default")]
pub mod connection;
#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
pub mod message;
#[cfg(feature = "default")]
mod settings;

#[cfg(feature = "default")]
use std::borrow::Cow;
#[cfg(feature = "default")]
use std::io::Write;
#[cfg(feature = "default")]
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
pub use connection::Connection;
#[cfg(feature = "default")]
use declaration::{FACILITY, SEVERITY};
#[cfg(feature = "default")]
pub use message::Header;
#[cfg(feature = "default")]
use net::{Target, ceiling};
#[cfg(feature = "default")]
use transport::error::{Result, classify, protocol_error};
#[cfg(feature = "default")]
use transport::listening::{Accepting, Listening};
#[cfg(feature = "default")]
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
#[cfg(feature = "default")]
use transport::{
    Acknowledgement, ArrivalIdentity, Arrived, Carrier, Configured, Directions, Pool, Pooled,
    Taken, Transport, deadline::Within, kept::Kept, pool::alive, sender::Sender, serving::Serving,
    socket,
};

/// Why a syslog message cannot be acknowledged after the receive cycle.
#[cfg(feature = "default")]
pub const AT_MOST_ONCE: &str = "syslog answers no message: a datagram has nobody to answer, and \
                                RFC 6587 over TCP has no acknowledgement";

/// The largest datagram a syslog receiver must take, RFC 5426.
#[cfg(feature = "default")]
pub const MAX_DATAGRAM: usize = 65_535;

/// What a header naming this node adds to its names and MSG: `<PRI>1 `, a
/// timestamp to the microsecond, the three nil fields and the spaces.
#[cfg(feature = "default")]
const HEADER_ROOM: usize = 48;

/// The most an octet count and its space take, RFC 6587.
#[cfg(feature = "default")]
const COUNT_ROOM: usize = usize::MAX.ilog10() as usize + 2;

#[cfg(feature = "default")]
#[derive(Clone, Debug)]
pub struct SyslogTransport {
    bind: String,
    carrier: Carrier,
    hostname: String,
    app_name: String,
    facility: u8,
    severity: u8,
    timeout: Option<Duration>,
    /// The socket every datagram send leaves from, bound once.
    sender: Sender,
    /// The connection kept to each collector over TCP, shared by every
    /// clone.
    collectors: Pool<Collector>,
    /// What its open binds for the carrier, and every receive
    /// takes from: the datagram socket, or the listener and the senders'
    /// connections kept open on it.
    datagrams: Kept<UdpSocket>,
    connections: Serving<Connection>,
}

/// A Send Location's connection to one collector over TCP, kept between
/// its messages.
#[cfg(feature = "default")]
struct Collector(TcpStream);

#[cfg(feature = "default")]
impl Pooled for Collector {
    /// A collector answers nothing, so only its close lets the connection
    /// go: a write to it could succeed and be lost.
    fn usable(&mut self) -> bool {
        alive(&self.0)
    }
}

#[cfg(feature = "default")]
impl SyslogTransport {
    /// Listen at `bind` over UDP; `0.0.0.0:514` is the standard port.
    /// Messages sent name `hostname` and `app_name`, under [`FACILITY`] and
    /// [`SEVERITY`].
    #[must_use]
    pub fn new(
        bind: impl Into<String>,
        hostname: impl Into<String>,
        app_name: impl Into<String>,
    ) -> Self {
        Self {
            bind: bind.into(),
            carrier: Carrier::Udp,
            hostname: hostname.into(),
            app_name: app_name.into(),
            facility: FACILITY,
            severity: SEVERITY,
            timeout: None,
            sender: Sender::new(),
            collectors: Pool::new(),
            datagrams: Kept::new(),
            connections: Serving::new(),
        }
    }

    /// Over TCP with octet counting rather than UDP.
    #[must_use]
    pub const fn over(mut self, carrier: Carrier) -> Self {
        self.carrier = carrier;
        self
    }

    /// The facility and severity a wrapped payload is sent under.
    #[must_use]
    pub const fn at_priority(mut self, facility: u8, severity: u8) -> Self {
        self.facility = facility;
        self.severity = severity;
        self
    }

    /// Bind the UDP socket and report the address actually assigned.
    ///
    /// # Errors
    /// Where the address is taken, malformed, or not permitted.
    pub fn bind_udp(&self) -> Result<(UdpSocket, String)> {
        socket::bind_udp(&self.bind, self.timeout)
    }

    /// Take one message from an already-bound socket.
    ///
    /// # Errors
    /// Where nothing arrived in time, or what arrived is not RFC 5424.
    pub fn receive_datagram(socket: &UdpSocket) -> Result<Arrived> {
        // On the heap: 64 KiB is over what a stack array is let take.
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let (datagram, peer) = socket::receive_datagram(socket, &mut buffer)?;
        arrived(peer, datagram)
    }

    /// Bind the TCP listener and report the address actually assigned.
    ///
    /// # Errors
    /// Where the address is taken, malformed, or not permitted.
    pub fn bind_tcp(&self) -> Result<(TcpListener, String)> {
        socket::bind_tcp(&self.bind)
    }

    /// Accept one sender on an already-bound listener.
    ///
    /// # Errors
    /// Where the connection could not be accepted.
    pub fn accept_one(&self, listener: &TcpListener) -> Result<Connection> {
        let (stream, peer) = socket::accept_tcp(listener, self.timeout)?;
        Ok(Connection::new(Within::new(stream), peer))
    }

    /// `bytes` as a syslog message: borrowed as they are when they already
    /// are one, else written after a header naming this node.
    ///
    /// # Errors
    /// Never in practice: the message is written to memory.
    pub fn compose<'a>(&self, bytes: &'a [u8]) -> Result<Cow<'a, [u8]>> {
        if bytes.starts_with(b"<") && message::parse(bytes).is_ok() {
            return Ok(Cow::Borrowed(bytes));
        }
        let header = Header::now(self.facility, self.severity, &self.hostname, &self.app_name);
        let room = [bytes.len(), self.hostname.len(), self.app_name.len()]
            .into_iter()
            .fold(HEADER_ROOM, usize::saturating_add);
        let mut message = Vec::with_capacity(room);
        message::write(&header, bytes, &mut message)
            .map_err(|e| classify("composing the message", &e))?;
        Ok(Cow::Owned(message))
    }
}

/// The carrier `address` names by its scheme — TCP under `syslog+tcp://`,
/// UDP under `syslog://` — and the authority after it; no carrier, and the
/// address whole, where it names neither. The one reading of a syslog
/// address: a Receive Location's carrier and every send's target. Until
/// 2026-12-05 only a send read it, so a Receive Location addressed
/// `syslog+tcp://` listened over UDP (open problem 296).
#[cfg(feature = "default")]
pub(crate) fn addressed(address: &str) -> (Option<Carrier>, &str) {
    match Target::under(declaration::SCHEMES, address) {
        Some(named) if named.is(&["syslog+tcp"]) => (Some(Carrier::Tcp), named.authority()),
        Some(named) => (Some(Carrier::Udp), named.authority()),
        None => (None, address),
    }
}

/// One message, whole; acceptance is at-most-once ([`AT_MOST_ONCE`]).
#[cfg(feature = "default")]
pub(crate) fn arrived(peer: SocketAddr, raw: &[u8]) -> Result<Arrived> {
    let (header, msg) = message::parse(raw)?;
    Ok(Arrived::whole(
        format!(
            "syslog://{peer}?facility={}&severity={}&host={}&app={}&msgid={}",
            header.facility, header.severity, header.hostname, header.app_name, header.msg_id
        ),
        msg,
        Acknowledgement::at_most_once(AT_MOST_ONCE),
    )
    .observing_peer(peer))
}

#[cfg(feature = "default")]
impl Transport for SyslogTransport {
    fn name(&self) -> &'static str {
        "syslog"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    /// The callers turned away at their own connection (`transport::serving`).
    fn turned_away(&self) -> transport::Turned {
        self.connections.turned_away()
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Unordered("each message is its own, at-most-once")
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Waits("the socket, or the listener and kept connections, wait")
    }

    /// The carrier its address's scheme or its `carrier` setting chose, UDP
    /// where neither says ([`addressed`]): a Receive Location binds that one
    /// alone ([`Configured::listening`]).
    fn listens_over(&self) -> Carrier {
        self.carrier
    }

    /// One datagram, or one TCP message from whichever sender sends first —
    /// one new on the listener, or one whose connection is kept — from the
    /// socket or listener its open bound and kept. Acceptance is
    /// at-most-once here: syslog answers no message ([`AT_MOST_ONCE`]).
    fn receive_up_to(&self, _most: usize) -> Result<Vec<Arrived>> {
        match self.carrier {
            Carrier::Udp => {
                let socket = self.datagrams.listener()?;
                Ok(vec![Self::receive_datagram(socket)?])
            }
            Carrier::Tcp => {
                let arrived = self.connections.next(
                    self.timeout,
                    |stream, peer| Ok(Connection::new(stream, peer)),
                    Connection::turn,
                )?;
                Ok(vec![arrived])
            }
        }
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Gathered("one syslog message carries the whole body")
    }

    /// To `syslog://host:514`, `syslog+tcp://host:514`, or `host:port` over
    /// the configured carrier ([`addressed`]).
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let bytes: &[u8] = &outgoing.gather()?;
        let (named, address) = addressed(target);
        let carrier = named.unwrap_or(self.carrier);
        let message = self.compose(bytes)?;
        match carrier {
            Carrier::Udp => {
                ceiling::within(message.len(), MAX_DATAGRAM, "one datagram carries")?;
                self.sender.send_to(&message, address)
            }
            Carrier::Tcp => {
                // The count and the message go out in one write, so in one
                // buffer: std's `write_all_vectored` is not stable.
                let mut frame = Vec::with_capacity(message.len().saturating_add(COUNT_ROOM));
                write!(frame, "{} ", message.len())
                    .map_err(|e| classify("counting the frame", &e))?;
                frame.extend_from_slice(&message);
                self.collectors.exchange(
                    address,
                    // The connect is bounded as well as the reads. It was
                    // bare until 2026-09-21, and a machine out of ephemeral
                    // ports waited without end.
                    || Ok(Collector(socket::connect_tcp(address, self.timeout)?)),
                    // Written whole to the socket, which keeps no buffer: a
                    // flush after it is no call at all (`TcpStream::flush`).
                    |collector| {
                        collector
                            .0
                            .write_all(&frame)
                            .map_err(|e| classify("writing the frame", &e))
                    },
                )
            }
        }
    }
}

#[cfg(feature = "default")]
impl SyslogTransport {
    /// Both ends on this machine: a collector over TCP with octet counting
    /// on an ephemeral local port — the carrier that holds a megabyte; the
    /// datagram carrier is the one bound by default and it is exercised in
    /// the tests — with the loopback timeout on the accept.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("127.0.0.1:0", "loopback", "xmip")
            .over(Carrier::Tcp)
            .timing_out_after(LOOPBACK_TIMEOUT)
    }
}

#[cfg(feature = "default")]
impl Accepting for SyslogTransport {
    fn take_one(self, listener: &TcpListener) -> Result<Taken> {
        let mut connection = self.accept_one(listener)?;
        connection
            .next_message()?
            .ok_or_else(|| protocol_error("the sender closed without a message"))?
            .taken()
    }
}

#[cfg(feature = "default")]
impl Loopback for SyslogTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::PEER
    }

    /// A payload that already is a syslog message is sent as it is, and what
    /// arrives is its MSG: the header is the origin, never the Stream.
    fn refuses(&self, payload: &[u8]) -> Option<String> {
        (payload.starts_with(b"<") && message::parse(payload).is_ok()).then(|| {
            "already a syslog message: sent as it is, and its MSG is what arrives".to_string()
        })
    }

    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        Ok(Box::new(Listening::new(self.clone(), self.bind_tcp()?)))
    }

    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        Self::new("127.0.0.1:0", &self.hostname, &self.app_name)
            .send(&format!("syslog+tcp://{address}"), payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use transport::payload::edge_payloads;

    fn node() -> SyslogTransport {
        SyslogTransport::new("127.0.0.1:0", "edge-01", "xmip")
            .timing_out_after(Duration::from_secs(2))
    }

    #[test]
    fn every_receive_takes_from_what_the_first_bound_over_either_carrier() {
        let over_udp = node();
        over_udp
            .datagrams
            .bound(|| over_udp.bind_udp())
            .expect("bound");
        let address = over_udp.datagrams.address().expect("address");
        transport::kept::held_across_receives(&over_udp, address, 5, |at, payload| {
            node().send(&format!("syslog://{at}"), payload)
        });
        let over_tcp = SyslogTransport::loopback();
        over_tcp
            .connections
            .bound(|| over_tcp.bind_tcp())
            .expect("bound");
        let address = over_tcp.connections.address().expect("address");
        transport::kept::held_across_receives(&over_tcp, address, 5, |at, payload| {
            over_tcp.send_to(at, payload)
        });
    }

    #[test]
    fn the_loopback_carries_a_stream_as_one_counted_message() {
        let collector = SyslogTransport::loopback();
        let arrived = collector.round(b"counted\nwith newline").expect("round");
        assert_eq!(arrived.bytes, b"counted\nwith newline");
        assert!(arrived.origin_uri.starts_with("syslog://127.0.0.1:"));
        assert!(
            arrived
                .origin_uri
                .contains("facility=16&severity=6&host=loopback&app=xmip")
        );
        let long = vec![0x2a; 100_000];
        assert_eq!(collector.round(&long).expect("long").bytes, long);
    }

    #[test]
    fn the_loopback_returns_the_edge_payloads_whole_and_refuses_a_message() {
        let collector = SyslogTransport::loopback();
        assert_matches!(collector.ceiling(), None);
        for (name, bytes) in edge_payloads() {
            assert_matches!(collector.refuses(&bytes), None, "{name}");
            assert_eq!(collector.round(&bytes).expect(name).bytes, bytes, "{name}");
        }
        // A declared refusal is true: a message goes as it is and its MSG
        // is what comes back.
        let already = b"<13>1 - other app - - - already";
        assert_matches!(collector.refuses(already), Some(_));
        assert_matches!(collector.compose(already), Ok(Cow::Borrowed(_)));
        assert_eq!(collector.round(already).expect("as-is").bytes, b"already");
    }

    #[test]
    fn a_datagram_carries_the_payload_and_the_header_is_the_origin() {
        let far_end = node();
        let (socket, address) = far_end.bind_udp().expect("binding");
        node()
            .send(&format!("syslog://{address}"), b"ping\r\npong")
            .expect("sending");
        let arrived = SyslogTransport::receive_datagram(&socket).expect("receiving");
        assert!(!arrived.defers(), "syslog is at-most-once");
        let arrived = arrived.taken().expect("taken");
        assert_eq!(arrived.bytes, b"ping\r\npong");
        assert!(
            arrived
                .origin_uri
                .contains("facility=16&severity=6&host=edge-01&app=xmip")
        );
        node()
            .send(&address, b"<13>1 - other app - - - already")
            .expect("as-is");
        let arrived = SyslogTransport::receive_datagram(&socket).expect("receiving");
        let arrived = arrived.taken().expect("taken");
        assert_eq!(arrived.bytes, b"already");
        assert!(arrived.origin_uri.contains("severity=5&host=other&app=app"));
    }

    #[test]
    fn a_tcp_sender_frames_by_octet_count_or_by_line() {
        let far_end = node().over(Carrier::Tcp);
        let (listener, address) = far_end.bind_tcp().expect("binding");
        let mut stream = TcpStream::connect(&address).expect("connecting");
        let counted = b"<34>1 - - - - - - counted\nwith newline";
        stream
            .write_all(format!("{} ", counted.len()).as_bytes())
            .expect("writing the count");
        stream.write_all(counted).expect("writing the counted");
        stream
            .write_all(b"<34>1 - - - - - - line one\n<34>1 - - - - - - line two\r\n")
            .expect("writing the lines");
        drop(stream);
        let mut connection = far_end.accept_one(&listener).expect("accepting");
        let mut next = || {
            let arrived = connection.next_message().expect("read").expect("one");
            assert!(!arrived.defers(), "syslog over TCP is at-most-once");
            arrived.taken().expect("taken")
        };
        let (first, one, two) = (next(), next(), next());
        assert_eq!(first.bytes, b"counted\nwith newline");
        assert_eq!(one.bytes, b"line one");
        assert_eq!(two.bytes, b"line two");
        assert_matches!(connection.next_message(), Ok(None));
    }

    #[test]
    fn a_count_claimed_and_never_sent_breaks_off_held_only_as_it_arrives() {
        // Until 2026-12-06 the count was allocated before a byte of it
        // arrived: these few bytes cost the ceiling a connection.
        let far_end = node().over(Carrier::Tcp);
        let (listener, address) = far_end.bind_tcp().expect("binding");
        let mut stream = TcpStream::connect(&address).expect("connecting");
        let claimed = format!("{} <34>1 - - - - - - cut", net::MAX_BODY);
        stream.write_all(claimed.as_bytes()).expect("writing");
        drop(stream);
        let mut connection = far_end.accept_one(&listener).expect("accepting");
        let broken = connection.next_message().expect_err("a frame broken off");
        assert!(broken.message.contains("reading the message"), "{broken}");
    }

    #[test]
    fn a_hundred_messages_to_one_collector_open_one_connection_taken_one_a_receive() {
        // Until 2026-10-21 every send over TCP opened a connection of its
        // own, and a receive read one connection until its sender closed:
        // a sender that kept it would have held that receive for good.
        const ROUNDS: usize = 100;
        let receiver = SyslogTransport::loopback();
        let address = receiver
            .connections
            .bound(|| receiver.bind_tcp())
            .expect("bound")
            .to_string();
        let sender = std::thread::spawn(move || {
            let sender = SyslogTransport::loopback();
            let shared = sender.clone();
            for round in 0..ROUNDS {
                let by = if round % 2 == 0 { &sender } else { &shared };
                by.send(
                    &format!("syslog+tcp://{address}"),
                    format!("m{round}").as_bytes(),
                )
                .expect("sent");
            }
            sender.collectors.opened()
        });
        let mut peers = std::collections::BTreeSet::new();
        for round in 0..ROUNDS {
            let mut arrived = receiver.receive().expect("received");
            assert_eq!(arrived.len(), 1, "one message a receive");
            let taken = arrived.remove(0).taken().expect("taken");
            assert_eq!(taken.bytes, format!("m{round}").as_bytes());
            let peer = taken.origin_uri.split('?').next().map(str::to_string);
            peers.insert(peer.expect("a peer"));
        }
        assert_eq!(sender.join().expect("sender"), 1, "one connection");
        assert_eq!(peers.len(), 1, "every message on the kept connection");
        assert_eq!(receiver.connections.open(), 1);
    }

    #[test]
    fn what_is_not_syslog_is_refused_and_nothing_is_claimed() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let mut stream = TcpStream::connect(listener.local_addr().expect("address")).expect("c");
        stream.write_all(b"x hello\n").expect("writing");
        let mut connection = node().accept_one(&listener).expect("accepting");
        assert!(!connection.next_message().expect_err("refused").retryable);
        assert!(node().claims().is_none());
        assert_eq!(node().name(), "syslog");
    }
}
