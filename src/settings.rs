//! The one way a syslog transport is built from the settings its
//! declaration names (`crate::declaration`; ADR-0064, amendments 2026-09-26
//! and 2026-11-26).

use transport::error::{Result, protocol_error};
use transport::{Carrier, Configured};
use xcore::settings::{Read, Settings};

use crate::SyslogTransport;
use crate::declaration::{self, FACILITY, SEVERITY};

impl Configured for SyslogTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    /// The whole address: its scheme says the carrier, a Receive
    /// Location's as every send's ([`crate::addressed`]).
    fn own_terms(address: &str) -> &str {
        address
    }

    /// The carrier the address's scheme names, else the `carrier` setting,
    /// else UDP; a setting the scheme disagrees with is refused rather than
    /// one of the two passed over.
    fn configured(address: &str, settings: &Read) -> Result<Self> {
        let (named, bind) = crate::addressed(address);
        let set = settings.optional_text("carrier").map(|carrier| {
            if carrier == "tcp" {
                Carrier::Tcp
            } else {
                Carrier::Udp
            }
        });
        if let (Some(named), Some(set)) = (named, set)
            && named != set
        {
            return Err(protocol_error(format!(
                "the address {address} says {named} and the carrier setting {set}: leave \
                 the setting out or make the two agree"
            )));
        }
        // A Receive Location reads no header: it names nothing it sends.
        let mut transport = SyslogTransport::new(
            bind,
            settings.optional_text("hostname").unwrap_or_default(),
            settings.optional_text("app_name").unwrap_or_default(),
        )
        .over(named.or(set).unwrap_or(Carrier::Udp));
        // A Send Location's defaults are filled in; a Receive Location's are
        // the constructor's own, since it sends nothing.
        let priority = |name, held: u8| {
            settings.optional_integer(name).map_or(Ok(held), |value| {
                u8::try_from(value).map_err(|_| protocol_error("a priority out of range"))
            })
        };
        let facility = priority("facility", FACILITY)?;
        let severity = priority("severity", SEVERITY)?;
        transport = transport.as_priority(facility, severity);
        Ok(transport)
    }

    /// Each TCP sender's turn on a Receive Location taking at most `turn`.
    fn turning_within(mut self, turn: std::time::Duration) -> Self {
        self.connections = self.connections.turning_within(turn);
        self
    }

    /// Each callers turn on a Receive Location counted on clock.
    fn timed_by(mut self, clock: &std::sync::Arc<dyn xcore::Clock>) -> Self {
        self.connections = self.connections.timed_by(clock);
        self
    }

    /// What every receive takes from, bound where a Receive Location
    /// listens on its carrier: a datagram socket, or a listener over TCP.
    fn listening(&self) -> Result<Option<&str>> {
        match self.carrier {
            Carrier::Udp => self.datagrams.listening(|| self.bind_udp()),
            Carrier::Tcp => self.connections.bound(|| self.bind_tcp()).map(Some),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use transport::Transport;
    use xcore::settings::{Applies, Given};

    #[test]
    fn syslog_declares_its_settings_and_reads_through_them() {
        assert_eq!(SyslogTransport::SETTINGS.problems(), Vec::<String>::new());
        let given = [
            ("carrier".to_string(), Given::Text("tcp".to_string())),
            ("hostname".to_string(), Given::Text("edge-01".to_string())),
            ("severity".to_string(), Given::Integer(3)),
            ("timeout".to_string(), Given::Text("2s".to_string())),
        ];
        let built = SyslogTransport::open("0.0.0.0:514", Applies::Send, &given).expect("built");
        assert_eq!(built.carrier, Carrier::Tcp);
        assert_eq!(
            (built.hostname.as_str(), built.app_name.as_str()),
            ("edge-01", "xmip")
        );
        assert_eq!((built.facility, built.severity), (FACILITY, 3));
        assert_eq!(built.timeout, Some(Duration::from_secs(2)));
        let received = SyslogTransport::open("0.0.0.0:514", Applies::Receive, &[]).expect("r");
        assert_eq!(received.carrier, Carrier::Udp);
        assert_eq!(
            received.listens_over(),
            Carrier::Udp,
            "a Receive Location over UDP"
        );
        let received =
            SyslogTransport::open("0.0.0.0:514", Applies::Receive, &given[..1]).expect("r");
        assert_eq!(
            received.listens_over(),
            Carrier::Tcp,
            "and over TCP where it says"
        );
        let Err(refused) = SyslogTransport::open("0.0.0.0:514", Applies::Send, &[]) else {
            panic!("a Send Location names its host");
        };
        assert!(refused.message.contains("hostname"), "{}", refused.message);
    }

    /// Open problem 296, 2026-12-05: a Receive Location addressed
    /// `syslog+tcp://` with no `carrier` setting bound UDP, and a Send
    /// Location's target reached its send with the scheme taken off.
    #[test]
    fn the_address_says_the_carrier_on_both_sides_and_a_setting_against_it_is_refused() {
        let given = |name: &str, value: &str| (name.to_string(), Given::Text(value.to_string()));
        let waited = [given("timeout", "2s")];
        let receive = SyslogTransport::open("syslog+tcp://127.0.0.1:0", Applies::Receive, &waited)
            .expect("built");
        assert_eq!(receive.listens_over(), Carrier::Tcp);
        let bound = receive.listening().expect("bound").expect("an address");
        let address = format!("syslog+tcp://{bound}");
        let named = [given("hostname", "edge-01"), given("timeout", "2s")];
        let send = SyslogTransport::open(&address, Applies::Send, &named).expect("built");
        let target = SyslogTransport::own_target(&address);
        send.send(target, b"over tcp").expect("sent over tcp");
        let arrived = receive.receive().expect("received").remove(0);
        assert_eq!(arrived.taken().expect("taken").bytes, b"over tcp");

        let udp = SyslogTransport::open("syslog://0.0.0.0:514", Applies::Receive, &[]);
        assert_eq!(udp.expect("built").listens_over(), Carrier::Udp);
        for (address, carrier) in [
            ("syslog://0.0.0.0:514", "tcp"),
            ("syslog+tcp://0.0.0.0:514", "udp"),
        ] {
            let against = [given("carrier", carrier)];
            let Err(refused) = SyslogTransport::open(address, Applies::Receive, &against) else {
                panic!("{address} with the carrier setting {carrier}");
            };
            assert!(
                refused.message.contains("carrier setting"),
                "{}",
                refused.message
            );
        }
        let agreed = [given("carrier", "tcp")];
        let built = SyslogTransport::open("syslog+tcp://0.0.0.0:514", Applies::Receive, &agreed);
        let built = built.expect("agreed");
        assert_eq!(
            (built.carrier, built.bind.as_str()),
            (Carrier::Tcp, "0.0.0.0:514")
        );
    }
}
