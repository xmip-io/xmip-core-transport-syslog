//! One TCP sender's connection, kept open at a Receive Location between
//! its messages.
//!
//! A sender keeps its connection between messages (`transport::Pool`), so a
//! receive that read one connection until its sender closed would hold
//! that receive for good. Each framed message is one turn instead
//! (`transport::serving::Turn`), taken from whichever sender sends first,
//! and the connection is kept beside the listener for the next
//! (`transport::serving::Serving`). Nothing is answered: acceptance is
//! at-most-once ([`crate::AT_MOST_ONCE`]). Until 2026-10-21 a receive read
//! one connection until its sender closed, and every send opened one.

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpStream};

use net::ceiling;
use net::{MAX_BODY, read};
use transport::Arrived;
use transport::deadline::Within;
use transport::error::{Result, classify, protocol_error};
use transport::serving::{Open, Turn};

/// The most an octet count and its space take: no count Xmip reads has more
/// digits than the ceiling itself.
const COUNTED: usize = MAX_BODY.ilog10() as usize + 2;

/// One TCP sender's messages, octet-counted or newline-terminated, RFC 6587,
/// each read within its turn.
#[derive(Debug)]
pub struct Connection {
    reader: BufReader<Within>,
    peer: SocketAddr,
    /// A newline-terminated message as it is read, kept between messages.
    line: Vec<u8>,
}

impl Connection {
    /// A sender's connection from `peer`.
    #[must_use]
    pub fn new(stream: Within, peer: SocketAddr) -> Self {
        Self {
            reader: BufReader::new(stream),
            peer,
            line: Vec::new(),
        }
    }

    /// The next message, or `None` when the sender closed between messages.
    ///
    /// # Errors
    /// A frame that breaks off, a count or a line over `net::MAX_BODY`, or a
    /// message that is not RFC 5424.
    pub fn next_message(&mut self) -> Result<Option<Arrived>> {
        let first = match self.reader.fill_buf() {
            Ok([]) => return Ok(None),
            Ok([first, ..]) => *first,
            Err(error) => return Err(classify("reading a frame", &error)),
        };
        if first.is_ascii_digit() {
            let mut count = Vec::with_capacity(COUNTED);
            read::until(&mut self.reader, b' ', COUNTED, &mut count)?;
            let count: usize = str::from_utf8(&count)
                .ok()
                .and_then(|c| c.trim().parse().ok())
                .ok_or_else(|| protocol_error("an octet count that is not a number"))?;
            ceiling::within(count, MAX_BODY, "Xmip reads in one frame")?;
            // Held as it arrives, never to the count a sender claimed before
            // it sent a byte of it (the estate code review of 2026-12-06:
            // `vec![0; count]` let 50 bytes cost 64 MiB a connection).
            let raw = read::exact(&mut self.reader, count, "the message")?;
            return crate::arrived(self.peer, &raw).map(Some);
        }
        // Kept between messages, and never more than one read's worth once
        // a long one is gone.
        self.line.clear();
        self.line.shrink_to(read::CHUNK);
        read::until(&mut self.reader, b'\n', MAX_BODY, &mut self.line)?;
        let mut raw: &[u8] = &self.line;
        while let [rest @ .., b'\n' | b'\r'] = raw {
            raw = rest;
        }
        crate::arrived(self.peer, raw).map(Some)
    }

    /// One turn for a kept listener: the next message, or the sender gone.
    ///
    /// # Errors
    /// As [`Connection::next_message`].
    pub fn turn(&mut self) -> Result<Turn<Arrived>> {
        Ok(self.next_message()?.map_or(Turn::Closed, Turn::Taken))
    }
}

impl Open for Connection {
    fn socket(&self) -> &TcpStream {
        self.reader.get_ref().socket()
    }

    /// A message the last read took beside its own waits in the reader.
    fn waiting(&self) -> bool {
        !self.reader.buffer().is_empty()
    }
}
