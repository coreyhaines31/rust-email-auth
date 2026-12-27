//! End-to-end tests of the built binary, pointed at the local stub DNS server.

mod common;

use std::process::{Command, Output};

use common::{Mode, bind_udp, serve_udp, stub_zone};
use email_auth::fixture::Zone;

fn bin(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust-email-auth")).args(args).output().unwrap()
}

/// Runs the binary against a stub that answers `queries` lookups from `zone`.
fn against(zone: Zone, queries: usize, args: &[&str]) -> (Output, String) {
    let sock = bind_udp();
    let addr = sock.local_addr().unwrap().to_string();
    let server = serve_udp(sock, zone, Mode::Normal, queries);
    let mut all = vec!["--resolver", &addr];
    all.extend_from_slice(args);
    let out = bin(&all);
    server.join().unwrap();
    (out, addr)
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn good_zone() -> Zone {
    Zone::new().with("ex.com", "v=spf1 -all").with("_dmarc.ex.com", "v=DMARC1; p=reject; rua=mailto:d@ex.com")
}

#[test]
fn problems_print_a_text_report_and_exit_1() {
    let (out, addr) = against(stub_zone(), 3, &["Someone@EX.com", "-s", "s1"]);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    assert!(text.starts_with(&format!("Email authentication for ex.com\nResolver: {addr}\n")));
    assert!(text.contains("  PROBLEM  spf_pass_all: "));
    assert!(text.contains("\nDKIM    s1._domainkey.ex.com (selector s1)\n  status   found\n"));
    assert!(text.ends_with("Result: FAIL (2 problems, 0 warnings)\n"));
    assert!(out.stderr.is_empty());
}

#[test]
fn json_output_parses_and_matches_the_exit_status() {
    let (out, addr) = against(stub_zone(), 4, &["ex.com", "--json", "--selector=s1,s2"]);
    assert_eq!(out.status.code(), Some(1));
    let root: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(root["resolver"], addr.as_str());
    assert_eq!(root["ok"], false);
    assert_eq!(root["problems"], 3);
    assert_eq!(root["dkim"][1]["findings"][0]["code"], "dkim_missing");
}

#[test]
fn a_clean_domain_exits_0_and_strict_fails_on_warnings() {
    let (out, _) = against(good_zone(), 2, &["ex.com"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).ends_with("Result: PASS (0 problems, 0 warnings)\n"));

    let warn =
        Zone::new().with("ex.com", "v=spf1 ?all").with("_dmarc.ex.com", "v=DMARC1; p=reject; rua=mailto:d@ex.com");
    let (lax, _) = against(warn.clone(), 2, &["ex.com"]);
    assert_eq!(lax.status.code(), Some(0));
    let (strict, _) = against(warn, 2, &["ex.com", "--strict", "--json"]);
    assert_eq!(strict.status.code(), Some(1));
    let root: serde_json::Value = serde_json::from_str(&stdout(&strict)).unwrap();
    assert_eq!(root["ok"], false);
    assert_eq!(root["warnings"], 1);
}

#[test]
fn a_resolver_that_does_not_answer_exits_2() {
    // Nothing listens on 127.0.0.1:9, so every lookup fails, as in the CI smoke test.
    let out = bin(&["example.com", "--resolver", "127.0.0.1:9", "--timeout-ms", "200", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let root: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(root["errors"], 2);
    assert_eq!(root["spf"]["status"], "error");
    assert_eq!(root["spf"]["findings"][0]["code"], "lookup_failed");
}

#[test]
fn help_version_and_usage_errors() {
    let help = bin(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(stdout(&help).contains("Exit status: 0 no problems"));
    let version = bin(&["--version"]);
    assert_eq!(version.status.code(), Some(0));
    assert!(stdout(&version).starts_with("rust-email-auth "));
    for args in [&[][..], &["ex.com", "--nope"], &["localhost"], &["ex.com", "-r", "dns.example"]] {
        let out = bin(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).starts_with("rust-email-auth: "));
    }
}
