//! A stub DNS server for the end-to-end tests. It listens on 127.0.0.1 with an ephemeral port,
//! answers TXT questions from a fixture [`Zone`] over UDP and TCP, and can misbehave on purpose.
//! Nothing here leaves the machine.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use email_auth::dns;
use email_auth::fixture::Zone;

/// How long the stub waits for a query before it gives up.
const QUIET: Duration = Duration::from_secs(3);

/// How the stub answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Answer from the zone (NXDOMAIN for names it doesn't have).
    Normal,
    /// Answer UDP with the TC bit and no records; answer properly over TCP.
    TruncateUdp,
    /// Answer SERVFAIL.
    ServFail,
    /// Answer REFUSED.
    Refused,
    /// Send a spoofed reply with the wrong message ID first, then the right one.
    StrayFirst,
}

/// The name asked about in `query`, which the client sends uncompressed.
pub fn question_name(query: &[u8]) -> String {
    let mut labels = Vec::new();
    let mut at = 12;
    while at < query.len() && query[at] != 0 {
        let n = usize::from(query[at]);
        labels.push(String::from_utf8_lossy(&query[at + 1..at + 1 + n]).into_owned());
        at += 1 + n;
    }
    labels.join(".")
}

/// The stub's response to `query`: the question echoed, then one TXT record per zone entry, each
/// split into character-strings of at most 255 bytes.
pub fn response(query: &[u8], zone: &Zone, rcode: u16, truncate: bool) -> Vec<u8> {
    let name = question_name(query);
    let qend = dns::skip_name(query, 12).unwrap_or(12);
    let records: Vec<String> =
        if rcode == 0 && !truncate { zone.records.get(&name).cloned().unwrap_or_default() } else { Vec::new() };
    let code = if rcode == 0 && !zone.records.contains_key(&name) { 3 } else { rcode };
    let mut out = query[0..2].to_vec();
    let flags = 0x8180 | code | if truncate { 0x0200 } else { 0 };
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(records.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&query[12..qend + 4]);
    for r in records {
        let bytes = r.as_bytes();
        let chunks: Vec<&[u8]> = if bytes.is_empty() { vec![&[][..]] } else { bytes.chunks(255).collect() };
        out.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 60]);
        out.extend_from_slice(&((bytes.len() + chunks.len()) as u16).to_be_bytes());
        for c in chunks {
            out.push(c.len() as u8);
            out.extend_from_slice(c);
        }
    }
    out
}

/// A UDP socket bound to 127.0.0.1 on an ephemeral port.
pub fn bind_udp() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

/// Answers up to `count` UDP queries on `sock` in a thread, giving up after 3 quiet seconds.
/// The thread returns the names it was asked about.
pub fn serve_udp(sock: UdpSocket, zone: Zone, mode: Mode, count: usize) -> JoinHandle<Vec<String>> {
    thread::spawn(move || {
        sock.set_read_timeout(Some(QUIET)).unwrap();
        let mut asked = Vec::new();
        let mut buf = [0u8; 4096];
        for _ in 0..count {
            let Ok((n, from)) = sock.recv_from(&mut buf) else { break };
            let q = &buf[..n];
            asked.push(question_name(q));
            let rcode = match mode {
                Mode::ServFail => 2,
                Mode::Refused => 5,
                _ => 0,
            };
            if mode == Mode::StrayFirst {
                let spoof = Zone::new().with(&question_name(q), "spoofed");
                let mut stray = response(q, &spoof, 0, false);
                stray[1] ^= 1;
                sock.send_to(&stray, from).unwrap();
            }
            sock.send_to(&response(q, &zone, rcode, mode == Mode::TruncateUdp), from).unwrap();
        }
        asked
    })
}

/// Answers one length-prefixed TCP query on `listener` in a thread. With `close_early`, it
/// closes the connection after reading the query instead of answering.
pub fn serve_tcp(listener: TcpListener, zone: Zone, close_early: bool) -> JoinHandle<()> {
    thread::spawn(move || {
        let Ok((mut conn, _)) = listener.accept() else { return };
        conn.set_read_timeout(Some(QUIET)).unwrap();
        let mut rx = Vec::new();
        let mut buf = [0u8; 4096];
        while rx.len() < 2 || rx.len() < usize::from(u16::from_be_bytes([rx[0], rx[1]])) + 2 {
            match conn.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => rx.extend_from_slice(&buf[..n]),
            }
        }
        if close_early {
            return;
        }
        let reply = response(&rx[2..], &zone, 0, false);
        let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&reply);
        conn.write_all(&framed).unwrap();
    })
}

/// A UDP socket and a TCP listener on the same 127.0.0.1 port, as a real resolver has.
pub fn bind_udp_and_tcp() -> (UdpSocket, TcpListener, SocketAddr) {
    for _ in 0..20 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        if let Ok(udp) = UdpSocket::bind(addr) {
            return (udp, listener, addr);
        }
    }
    panic!("no free port for both UDP and TCP");
}

/// A DKIM record long enough (about 600 bytes) that it doesn't fit a 512-byte DNS message.
pub fn long_key() -> String {
    format!("v=DKIM1; k=rsa; p={}", "QUJD".repeat(148))
}

pub fn stub_zone() -> Zone {
    Zone::new()
        .with("ex.com", "v=spf1 mx +all")
        .with("ex.com", "google-site-verification=abc")
        .with("_dmarc.ex.com", "v=DMARC1; p=none; rua=mailto:d@ex.com")
        .with("s1._domainkey.ex.com", &long_key())
}
