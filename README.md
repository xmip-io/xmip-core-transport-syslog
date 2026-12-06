# xmip-core-transport-syslog

Syslog transport: one RFC 5424 message is one Stream, its MSG the body and
its header in the origin URI (Uniform Resource Identifier),
`syslog://peer?facility=16&severity=6&host=edge-01&app=xmip&msgid=-`. A
Receive Location listens for what servers, switches and appliances report,
over UDP (User Datagram Protocol) on port 514 or TCP (Transmission Control
Protocol) framed as RFC 6587 says; a Send Location writes to a collector, a
payload that is already a syslog message as it is and any other wrapped in a
header naming this node. A technology of
[xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## The carrier

A Location's address and a send's target are read by one rule (`addressed`,
`src/lib.rs`): the scheme names the carrier, `syslog+tcp://` TCP and
`syslog://` UDP; the `carrier` setting chooses where the scheme does not,
UDP where neither says; and a setting the scheme disagrees with refuses the
Location in words rather than one of the two being passed over. The address
is kept whole (`Configured::own_terms`), so a Send Location's sends read its
scheme too. It is read by `net::Target` in
[xmip-core-library-net](https://github.com/xmip-io/xmip-core-library-net).

A Receive Location binds its datagram socket or its listener as its
transport is opened (`Configured::listening`), so what arrives between two
receives waits for the next, and says what it listens over
(`Transport::listens_over`), so `xmip-service --listening` says its port
`/udp` or `/tcp` (ADR-0015, amendments 2026-12-05). Over TCP it keeps its
senders' connections beside the listener (`transport::serving::Serving`,
`src/connection.rs`), and each message, octet-counted or ending at a line
feed, is one turn, from whichever sender sends first.

A Send Location sends datagrams from one socket per address family, kept by
the transport and its clones (`transport::sender::Sender`), so an IPv6
target is reached too; a message over 65,535 bytes (`MAX_DATAGRAM`) is
refused in words. Over TCP it keeps one connection per collector
(`transport::Pool`) and octet-counts each message on it.

## Acknowledgement

Acceptance is at-most-once here (`AT_MOST_ONCE`). Neither carrier answers a
message: a datagram has nobody to answer, and RFC 6587 over TCP has no
acknowledgement either, so the sender is never told how the receive cycle
ended and a crash before the Stream is durable loses it. Each message
arrives whole, one a receive; what a sender sent meanwhile waits in this
side's socket for the next receive.

## Security

- **The wire.** In the clear both ways: a Receive Location binds a plain
  socket or listener, without the node's guard, and a Send Location sends
  plain UDP or TCP. An arrival carries its sender's socket address
  (`ArrivalIdentity::PEER`); in the service, a network receive that mutual
  TLS (Transport Layer Security) did not prove is refused (open problem
  196).
- **What it presents.** Nothing: a wrapped header's HOSTNAME and APP-NAME
  are settings, not an identity. A Location naming a secret is refused as
  its node starts.
- **Not spoken yet.** TLS, RFC 5425 (open problem 278).

## The declaration

`src/declaration.rs` declares the settings below and the schemes `syslog`
and `syslog+tcp`, which `Configured` reads, with the facility and severity a
wrapped payload takes unless told, `FACILITY` and `SEVERITY`; the crate
builds with its `declaration` feature alone, as the capability's guide says:
[The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `carrier` | both | optional | `udp` or `tcp` where the scheme does not say |
| `hostname` | send | required | the HOSTNAME a wrapped header names this node by |
| `app_name` | send | `xmip` | the APP-NAME a wrapped header names |
| `facility` | send | 16 | the facility a wrapped payload goes under |
| `severity` | send | 6 | the severity a wrapped payload goes under |
| `timeout` | both | unbounded | how long a message or a connection is waited for |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
