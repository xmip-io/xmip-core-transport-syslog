//! Both ends of the `syslog` technology on one machine (ADR-0051): a
//! collector over TCP with octet counting, taking the one message, and the
//! near end that sends it.

use std::net::TcpListener;

use transport::error::{Result, protocol_error};
use transport::listening::{Accepting, Listening};
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
use transport::{ArrivalIdentity, Carrier, Configured, Taken, Transport};

use crate::{SyslogTransport, message};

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

impl Accepting for SyslogTransport {
    fn take_one(self, listener: &TcpListener) -> Result<Taken> {
        let mut connection = self.accept_one(listener)?;
        connection
            .next_message()?
            .ok_or_else(|| protocol_error("the sender closed without a message"))?
            .taken()
    }
}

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
