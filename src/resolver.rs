//! Where TXT answers come from. The checks only need something that implements [`Txt`]: the
//! program uses [`Wire`], which asks a DNS resolver over UDP (and TCP when the answer is
//! truncated), and tests use [`crate::fixture::Zone`], which answers from memory.

use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, SystemTime};

use crate::dns;

/// A lookup that could not be answered: a timeout, a socket error, SERVFAIL, REFUSED or a
/// malformed response. A name with no records is not a failure; it is an empty [`TxtAnswer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupError {
    pub name: String,
    pub reason: String,
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name, self.reason)
    }
}

impl std::error::Error for LookupError {}

/// The TXT records at one name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TxtAnswer {
    pub records: Vec<String>,
    /// The name does not exist at all (NXDOMAIN), as opposed to existing without TXT records.
    pub nxdomain: bool,
}

/// Looks up the TXT records at a DNS name.
pub trait Txt {
    fn lookup(&self, name: &str) -> Result<TxtAnswer, LookupError>;
}

/// Asks the DNS resolver at `server`, waiting up to `timeout` for each of two UDP tries, then
/// retrying over TCP when the UDP answer comes back truncated.
#[derive(Debug, Clone, Copy)]
pub struct Wire {
    pub server: SocketAddr,
    pub timeout: Duration,
}

impl Txt for Wire {
    fn lookup(&self, name: &str) -> Result<TxtAnswer, LookupError> {
        wire_lookup(self.server, self.timeout, name)
    }
}

/// One TXT lookup against `server`: UDP first, TCP if the UDP answer is truncated.
pub fn wire_lookup(server: SocketAddr, timeout: Duration, name: &str) -> Result<TxtAnswer, LookupError> {
    let fail = |reason: String| LookupError { name: name.to_string(), reason };
    let id = query_id(name);
    let query = dns::encode_query(id, name);
    let udp = udp_exchange(server, timeout, id, &query).map_err(fail)?;
    let answer = if udp.truncated { tcp_exchange(server, timeout, id, &query).map_err(fail)? } else { udp };
    match answer.rcode {
        0 | 3 => Ok(TxtAnswer { records: answer.records, nxdomain: answer.nxdomain }),
        2 => Err(fail("the resolver answered SERVFAIL".into())),
        5 => Err(fail("the resolver refused the query".into())),
        n => Err(fail(format!("the resolver answered with response code {n}"))),
    }
}

/// A random 16-bit message ID, so a spoofed answer has to guess it. `RandomState` is seeded
/// from the operating system's random source.
fn query_id(name: &str) -> u16 {
    let mut h = RandomState::new().build_hasher();
    h.write(name.as_bytes());
    if let Ok(t) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        h.write_u128(t.as_nanos());
    }
    h.finish() as u16
}

/// `timeout` as a socket timeout, which std refuses to be zero.
fn socket_timeout(timeout: Duration) -> Duration {
    timeout.max(Duration::from_millis(1))
}

fn io_reason(e: &io::Error) -> String {
    format!("a network error talking to the resolver ({e})")
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

/// Sends `query` over UDP up to twice and returns the first answer to it. Datagrams that don't
/// parse as an answer to `id` are ignored, as a resolver might send a late or stray reply.
pub fn udp_exchange(server: SocketAddr, timeout: Duration, id: u16, query: &[u8]) -> Result<dns::Answer, String> {
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let sock = UdpSocket::bind(local).map_err(|e| io_reason(&e))?;
    sock.set_read_timeout(Some(socket_timeout(timeout))).map_err(|e| io_reason(&e))?;
    let mut buf = vec![0u8; 65535];
    for _ in 0..2 {
        sock.send_to(query, server).map_err(|e| io_reason(&e))?;
        loop {
            match sock.recv_from(&mut buf) {
                Ok((n, _)) => {
                    if let Ok(answer) = dns::decode_answer(id, &buf[..n]) {
                        return Ok(answer);
                    }
                }
                Err(e) if is_timeout(&e) => break,
                Err(e) => return Err(io_reason(&e)),
            }
        }
    }
    Err(format!("no answer from the resolver within {} ms (tried twice)", timeout.as_millis()))
}

/// Sends `query` over TCP with its two-byte length prefix and reads one length-prefixed answer.
pub fn tcp_exchange(server: SocketAddr, timeout: Duration, id: u16, query: &[u8]) -> Result<dns::Answer, String> {
    let limit = socket_timeout(timeout);
    let mut conn = TcpStream::connect_timeout(&server, limit).map_err(|e| io_reason(&e))?;
    conn.set_read_timeout(Some(limit)).map_err(|e| io_reason(&e))?;
    conn.set_write_timeout(Some(limit)).map_err(|e| io_reason(&e))?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    conn.write_all(&framed).map_err(|e| io_reason(&e))?;
    let mut rx: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if rx.len() >= 2 {
            let want = usize::from(dns::u16_at(&rx, 0).map_err(|e| e.reason)?) + 2;
            if rx.len() >= want {
                return dns::decode_answer(id, &rx[2..want]).map_err(|e| e.reason);
            }
        }
        match conn.read(&mut buf) {
            Ok(0) => return Err("the resolver closed the TCP connection before answering".into()),
            Ok(n) => rx.extend_from_slice(&buf[..n]),
            Err(e) if is_timeout(&e) => {
                return Err(format!("no TCP answer from the resolver within {} ms", timeout.as_millis()));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_reason(&e)),
        }
    }
}

/// The resolver address for `--resolver`: `IP`, `IP:PORT` or `[IPv6]:PORT`, port 53 by default.
pub fn parse_server(text: &str) -> Option<SocketAddr> {
    let t = text.trim();
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    t.parse().ok()
}

/// The first `nameserver` address in resolv.conf text, as the system resolver would use it.
pub fn first_nameserver(conf: &str) -> Option<SocketAddr> {
    conf.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            return None;
        }
        // Drop an IPv6 zone such as `%eth0`, which IpAddr can't read.
        let addr = words.next()?.split('%').next()?;
        addr.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_takes_an_ip_ip_port_or_bracketed_ipv6_port() {
        assert_eq!(parse_server("192.0.2.53").unwrap().to_string(), "192.0.2.53:53");
        assert_eq!(parse_server(" 127.0.0.1:5353 ").unwrap().to_string(), "127.0.0.1:5353");
        assert_eq!(parse_server("[::1]:5300").unwrap().port(), 5300);
        assert_eq!(parse_server("::1").unwrap().to_string(), "[::1]:53");
        assert!(parse_server("dns.example").is_none());
        assert!(parse_server("127.0.0.1:99999").is_none());
    }

    #[test]
    fn the_first_usable_nameserver_in_resolv_conf_is_used() {
        let conf = "# generated\nsearch ex.com\nnameserver not-an-ip\nnameserver   10.0.0.2\nnameserver 10.0.0.3\n";
        assert_eq!(first_nameserver(conf).unwrap().to_string(), "10.0.0.2:53");
        assert_eq!(first_nameserver("nameserver fe80::1%eth0\n").unwrap().to_string(), "[fe80::1]:53");
        assert!(first_nameserver("search ex.com\n").is_none());
        assert!(first_nameserver("").is_none());
    }
}
