//! End-to-end tests of the real DNS client ([`Wire`]) against the local stub DNS server.

mod common;

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use common::{Mode, bind_udp, bind_udp_and_tcp, long_key, serve_tcp, serve_udp, stub_zone};
use email_auth::checks::{Severity, Status, check_domain, exit_code};
use email_auth::resolver::{Wire, wire_lookup};

const WAIT: Duration = Duration::from_secs(2);

#[test]
fn a_full_check_through_the_real_udp_client_and_a_local_stub_server() {
    let sock = bind_udp();
    let addr = sock.local_addr().unwrap();
    // SPF, DMARC, and the two selectors.
    let server = serve_udp(sock, stub_zone(), Mode::Normal, 4);
    let wire = Wire { server: addr, timeout: WAIT };
    let r = check_domain(&wire, "ex.com", &["s1".into(), "s2".into()], false);
    let asked = server.join().unwrap();
    assert_eq!(asked, ["ex.com", "_dmarc.ex.com", "s1._domainkey.ex.com", "s2._domainkey.ex.com"]);
    assert_eq!(r.errors, 0);
    assert_eq!(r.spf.records, ["v=spf1 mx +all"]);
    assert_eq!(r.spf.codes(Severity::Problem), ["spf_pass_all"]);
    assert_eq!(r.dmarc.policy, "none");
    assert_eq!(r.dmarc.codes(Severity::Problem), ["dmarc_policy_none"]);
    assert_eq!(r.dkim[0].status, Status::Found);
    assert_eq!(r.dkim[0].records, [long_key()]);
    assert_eq!(r.dkim[1].codes(Severity::Problem), ["dkim_missing"]);
    assert_eq!(r.problems, 3);
    assert_eq!(exit_code(&r, false), 1);
}

#[test]
fn a_truncated_udp_answer_is_asked_again_over_tcp() {
    let (udp, listener, addr) = bind_udp_and_tcp();
    let u = serve_udp(udp, stub_zone(), Mode::TruncateUdp, 1);
    let t = serve_tcp(listener, stub_zone(), false);
    let got = wire_lookup(addr, WAIT, "s1._domainkey.ex.com");
    u.join().unwrap();
    t.join().unwrap();
    assert_eq!(got.unwrap().records, [long_key()]);
}

#[test]
fn a_tcp_connection_closed_before_answering_is_a_lookup_error() {
    let (udp, listener, addr) = bind_udp_and_tcp();
    let u = serve_udp(udp, stub_zone(), Mode::TruncateUdp, 1);
    let t = serve_tcp(listener, stub_zone(), true);
    let got = wire_lookup(addr, WAIT, "s1._domainkey.ex.com");
    u.join().unwrap();
    t.join().unwrap();
    let e = got.unwrap_err();
    assert_eq!(e.name, "s1._domainkey.ex.com");
    assert_eq!(e.reason, "the resolver closed the TCP connection before answering");
}

#[test]
fn servfail_and_refused_are_lookup_errors_nxdomain_is_an_empty_answer() {
    for (mode, want) in [
        (Mode::ServFail, "the resolver answered SERVFAIL"),
        (Mode::Refused, "the resolver refused the query"),
    ] {
        let sock = bind_udp();
        let addr = sock.local_addr().unwrap();
        let server = serve_udp(sock, stub_zone(), mode, 1);
        let got = wire_lookup(addr, WAIT, "ex.com");
        server.join().unwrap();
        assert_eq!(got.unwrap_err().reason, want);
    }
    let sock = bind_udp();
    let addr = sock.local_addr().unwrap();
    let server = serve_udp(sock, stub_zone(), Mode::Normal, 1);
    let got = wire_lookup(addr, WAIT, "nothing.ex.com");
    server.join().unwrap();
    let answer = got.unwrap();
    assert!(answer.records.is_empty() && answer.nxdomain);
}

#[test]
fn a_stray_reply_with_the_wrong_message_id_is_ignored() {
    let sock = bind_udp();
    let addr = sock.local_addr().unwrap();
    let server = serve_udp(sock, stub_zone(), Mode::StrayFirst, 1);
    let got = wire_lookup(addr, WAIT, "_dmarc.ex.com");
    server.join().unwrap();
    assert_eq!(got.unwrap().records, ["v=DMARC1; p=none; rua=mailto:d@ex.com"]);
}

#[test]
fn a_resolver_that_never_answers_times_out_with_a_lookup_error() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = silent.local_addr().unwrap();
    let start = Instant::now();
    let e = wire_lookup(addr, Duration::from_millis(100), "ex.com").unwrap_err();
    assert_eq!(e.reason, "no answer from the resolver within 100 ms (tried twice)");
    // Two tries of 100 ms each, not one and not forever.
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(200) && took < Duration::from_secs(2), "{took:?}");
}
