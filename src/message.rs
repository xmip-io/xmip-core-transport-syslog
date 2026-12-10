//! RFC 5424: the header a syslog message opens with, read and written.
//!
//! `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA [SP MSG]`
//! — PRI is facility times eight plus severity, every header field is `-`
//! when unknown, structured data is `-` or one or more `[id k="v"]` elements,
//! and MSG is whatever follows the one space after them. This file reads the
//! header and hands MSG back untouched; MSG is the Stream.

use std::borrow::Cow;
use std::fmt;
use std::io::{self, Write};

use codec::civil::CivilTime;
use transport::error::{Result, protocol_error};
use xcore::{Clock, NANOS_A_SECOND, SystemClock};

/// What RFC 5424 writes for a header field nobody knows.
const NIL: &str = "-";

/// Everything before MSG, borrowed from the message it was read from or
/// from the node that writes it; only text that is not UTF-8 is copied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header<'a> {
    pub facility: u8,
    pub severity: u8,
    pub timestamp: Cow<'a, str>,
    pub hostname: Cow<'a, str>,
    pub app_name: Cow<'a, str>,
    pub proc_id: Cow<'a, str>,
    pub msg_id: Cow<'a, str>,
    /// `-`, or the elements as written.
    pub structured_data: Cow<'a, str>,
}

impl<'a> Header<'a> {
    /// A header from `hostname` and `app_name`, stamped now, the rest `-`.
    #[must_use]
    pub fn now(facility: u8, severity: u8, hostname: &'a str, app_name: &'a str) -> Self {
        Self {
            facility,
            severity,
            timestamp: Cow::Owned(timestamp_now()),
            hostname: Cow::Borrowed(nil_if_empty(hostname)),
            app_name: Cow::Borrowed(nil_if_empty(app_name)),
            proc_id: Cow::Borrowed(NIL),
            msg_id: Cow::Borrowed(NIL),
            structured_data: Cow::Borrowed(NIL),
        }
    }

    /// PRI as the wire writes it: the facility times eight plus the
    /// severity.
    #[must_use]
    pub const fn priority(&self) -> u16 {
        ((self.facility as u16) << 3) | (self.severity & 7) as u16
    }
}

/// The header as the wire writes it, MSG left out.
impl fmt::Display for Header<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "<{}>1 {} {} {} {} {} {}",
            self.priority(),
            self.timestamp,
            self.hostname,
            self.app_name,
            self.proc_id,
            self.msg_id,
            self.structured_data
        )
    }
}

/// `header` and `msg` as one syslog message, written to `out`.
///
/// # Errors
/// Where `out` refuses a write.
pub fn write(header: &Header<'_>, msg: &[u8], out: &mut impl Write) -> io::Result<()> {
    write!(out, "{header}")?;
    if !msg.is_empty() {
        out.write_all(b" ")?;
        out.write_all(msg)?;
    }
    Ok(())
}

/// Read one syslog message: the header, and MSG as the bytes that follow it.
///
/// # Errors
/// Not RFC 5424: no PRI, a version that is not 1, a header field missing,
/// or structured data that does not close.
pub fn parse(bytes: &[u8]) -> Result<(Header<'_>, &[u8])> {
    let rest = bytes
        .strip_prefix(b"<")
        .ok_or_else(|| protocol_error("a message that does not open with <PRI>"))?;
    let (digits, rest) = rest
        .iter()
        .position(|b| *b == b'>')
        .filter(|at| (1..=3).contains(at))
        .and_then(|at| rest.split_at_checked(at))
        .ok_or_else(|| protocol_error("a PRI that is not one to three digits"))?;
    let priority: u8 = str::from_utf8(digits)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .filter(|p| *p <= 191)
        .ok_or_else(|| protocol_error("a PRI outside 0 to 191"))?;
    let mut rest = rest
        .strip_prefix(b">1 ")
        .ok_or_else(|| protocol_error("a version that is not 1"))?;
    let mut field = |name: &str| {
        word(&mut rest)
            .map(String::from_utf8_lossy)
            .ok_or_else(|| protocol_error(format!("a header without {name}")))
    };
    let timestamp = field("TIMESTAMP")?;
    let hostname = field("HOSTNAME")?;
    let app_name = field("APP-NAME")?;
    let proc_id = field("PROCID")?;
    let msg_id = field("MSGID")?;
    let structured_data = structured_data(&mut rest)?;
    let msg = match rest.split_first() {
        None => rest,
        Some((b' ', msg)) => msg,
        Some(_) => return Err(protocol_error("structured data not followed by a space")),
    };
    Ok((
        Header {
            facility: priority / 8,
            severity: priority % 8,
            timestamp,
            hostname,
            app_name,
            proc_id,
            msg_id,
            structured_data,
        },
        msg,
    ))
}

/// One space-terminated, non-empty header field, taken off the front of
/// `rest` with its space.
fn word<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let whole: &'a [u8] = rest;
    let end = whole
        .iter()
        .position(|b| *b == b' ')
        .filter(|end| *end > 0)?;
    let (word, after) = whole.split_at_checked(end)?;
    *rest = after.strip_prefix(b" ")?;
    Some(word)
}

/// `-`, or every `[...]` element, quotes and escapes honored, taken off the
/// front of `rest`.
fn structured_data<'a>(rest: &mut &'a [u8]) -> Result<Cow<'a, str>> {
    let whole: &'a [u8] = rest;
    if let Some(after) = whole.strip_prefix(b"-") {
        *rest = after;
        return Ok(Cow::Borrowed(NIL));
    }
    // An element opens with `[` and closes with a `]` outside quotes, where
    // a backslash escapes the byte after it; the first byte after an element
    // that opens no other ends the structured data.
    let mut open = false;
    let mut quoted = false;
    let mut escaped = false;
    let end = whole.iter().position(|byte| {
        if !open {
            open = *byte == b'[';
            return !open;
        }
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted.toggle(),
            b']' if !quoted => open = false,
            _ => {}
        }
        false
    });
    let end = match end {
        None if open => return Err(protocol_error("structured data that does not close")),
        None => whole.len(),
        Some(end) => end,
    };
    let Some((data, after)) = whole
        .split_at_checked(end)
        .filter(|(data, _)| !data.is_empty())
    else {
        return Err(protocol_error(
            "structured data that is neither - nor [element]",
        ));
    };
    *rest = after;
    Ok(String::from_utf8_lossy(data))
}

/// `value`, or `-` where it is empty.
fn nil_if_empty(value: &str) -> &str {
    if value.is_empty() { NIL } else { value }
}

/// Now, as RFC 5424 writes it: `2026-09-08T10:30:00.123456Z`.
#[must_use]
fn timestamp_now() -> String {
    timestamp(SystemClock.unix_timestamp_nanos())
}

/// The moment `unix_nanos` after the epoch as RFC 5424 writes it: to the
/// microsecond, the finest its `TIME-SECFRAC` takes.
#[must_use]
fn timestamp(unix_nanos: i128) -> String {
    let seconds = i64::try_from(unix_nanos.div_euclid(NANOS_A_SECOND)).unwrap_or(0);
    let micros = unix_nanos.rem_euclid(NANOS_A_SECOND) / 1_000;
    let whole = CivilTime::from_unix(seconds).rfc3339();
    format!("{}.{micros:06}Z", whole.trim_suffix('Z'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    fn written(header: &Header<'_>, msg: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write(header, msg, &mut out).expect("written");
        out
    }

    #[test]
    fn a_message_round_trips_through_its_header() {
        let header = Header {
            facility: 20,
            severity: 5,
            timestamp: "2026-09-08T10:30:00Z".into(),
            hostname: "edge-01".into(),
            app_name: "xmip".into(),
            proc_id: "-".into(),
            msg_id: "ORDER".into(),
            structured_data: r#"[x@1 a="b\]c" d="e"][y@2]"#.into(),
        };
        let bytes = written(&header, b"ping\r\npong");
        assert!(bytes.starts_with(b"<165>1 2026-09-08T10:30:00Z edge-01 xmip - ORDER [x@1"));
        let (back, msg) = parse(&bytes).expect("parse");
        assert_eq!(back, header);
        assert_eq!(msg, b"ping\r\npong");
        let bare = written(&header, b"");
        let (_, empty) = parse(&bare).expect("no msg");
        assert_eq!(empty, b"");
    }

    #[test]
    fn what_is_not_rfc_5424_is_refused() {
        assert_matches!(parse(b"hello"), Err(_), "no PRI");
        assert_matches!(parse(b"<>1 - - - - - -"), Err(_), "no digits");
        assert_matches!(parse(b"<1234>1 - - - - - -"), Err(_), "four digits");
        assert_matches!(parse(b"<200>1 - - - - - -"), Err(_), "over 191");
        assert_matches!(parse(b"<34>0 - - - - - -"), Err(_), "version 0");
        assert_matches!(parse(b"<34>1 - - -"), Err(_), "short");
        assert_matches!(parse(b"<34>1 -  - - - -"), Err(_), "an empty field");
        assert_matches!(parse(b"<34>1 - - - - - [a"), Err(_), "unclosed");
        assert_matches!(
            parse(b"<34>1 - - - - - [a][b"),
            Err(_),
            "the second unclosed"
        );
        assert_matches!(parse(b"<34>1 - - - - - x"), Err(_), "bad SD");
        assert_matches!(parse(b"<34>1 - - - - - "), Err(_), "no SD");
        assert_matches!(parse(b"<34>1 - - - - - -x"), Err(_), "no space");
        assert_matches!(parse(b"<34>1 - - - - - [a]x"), Err(_), "no space after [a]");
        let (header, msg) = parse(b"<34>1 - - - - - - ").expect("empty msg");
        assert_eq!((header.facility, header.severity), (4, 2));
        assert_eq!(msg, b"");
    }

    #[test]
    fn structured_data_runs_to_the_end_or_the_space_before_msg() {
        let (header, msg) = parse(br#"<13>1 - - - - - [a k="v]"]"#).expect("to the end");
        assert_eq!(header.structured_data, r#"[a k="v]"]"#);
        assert_eq!(msg, b"");
        let (header, msg) = parse(br#"<191>1 - - - - - [a k="\"]"][b] [c]"#).expect("then MSG");
        assert_eq!(header.structured_data, r#"[a k="\"]"][b]"#);
        assert_eq!((header.facility, header.severity), (23, 7));
        assert_eq!(msg, b"[c]");
    }

    #[test]
    fn a_header_borrows_what_it_read_and_a_node_s_names() {
        let bytes = b"<34>1 2026-09-08T10:30:00Z edge-01 xmip 7 ORDER - hi";
        let (header, _) = parse(bytes).expect("parse");
        assert_matches!(header.hostname, Cow::Borrowed("edge-01"));
        assert_matches!(header.structured_data, Cow::Borrowed("-"));
        let now = Header::now(1, 6, "", "xmip");
        assert_matches!(now.app_name, Cow::Borrowed("xmip"));
        assert_eq!(now.priority(), 14);
    }

    #[test]
    fn the_timestamp_is_utc_iso_8601() {
        let now = timestamp_now();
        assert_eq!(now.len(), "2026-08-29T10:40:00.000000Z".len(), "{now}");
        assert_eq!(&now[10..11], "T");
        assert!(now.ends_with('Z'));
        assert_eq!(
            timestamp(1_800_000_000_123_456_789),
            "2027-01-15T08:00:00.123456Z"
        );
        assert_eq!(Header::now(1, 6, "", "").hostname, "-");
    }
}
