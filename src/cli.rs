//! `rust-email-auth DOMAIN [--selector NAME]... [--json]`: looks up a domain's SPF, DMARC and
//! DKIM records and reports what is missing or wrong. It only reads DNS; it never sends email.

use std::io::Write;
use std::net::SocketAddr;
use std::time::Duration;

use crate::checks::{check_domain, exit_code};
use crate::dns::normalize_name;
use crate::render::{render_json, render_text};
use crate::resolver::{Txt, Wire, first_nameserver, parse_server};

/// The program name used in messages.
pub const NAME: &str = "rust-email-auth";
/// The version `--version` prints.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// `--help` text.
pub const HELP: &str = "\
Check a domain's SPF, DMARC and DKIM DNS records

Usage: rust-email-auth [OPTIONS] DOMAIN

Arguments:
  DOMAIN                   Domain to check, such as example.com (or an email address)

Options:
  -s, --selector SELECTOR  DKIM selector to check; repeat it or separate selectors with commas
      --json               Print the report as JSON
  -r, --resolver IP[:PORT] DNS resolver to ask [default: the first nameserver in /etc/resolv.conf]
      --timeout-ms MS      How long to wait for each DNS answer, in milliseconds [default: 2000]
      --strict             Fail on warnings too
  -h, --help               Print help
  -V, --version            Print version

Exit status: 0 no problems, 1 problems found, 2 a lookup failed or the command line is wrong.
";

/// The command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub domain: String,
    /// Each `--selector` value as given, before splitting on commas.
    pub selector: Vec<String>,
    pub json: bool,
    /// The last `--resolver` given.
    pub resolver: Option<String>,
    pub timeout_ms: u64,
    pub strict: bool,
}

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Run(Args),
    Help,
    Version,
}

/// A command line that can't be run; the program prints it with a usage hint and exits 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage(pub String);

/// Parses `argv` (without the program name). Options may come before or after the domain, take
/// their value as the next argument or after `=`, and `--` ends the options.
pub fn parse_args<S: AsRef<str>>(argv: &[S]) -> Result<Command, Usage> {
    let mut domain: Option<String> = None;
    let mut args = Args {
        domain: String::new(),
        selector: Vec::new(),
        json: false,
        resolver: None,
        timeout_ms: 2000,
        strict: false,
    };
    let mut rest = argv.iter().map(|a| a.as_ref());
    let mut only_positional = false;
    while let Some(arg) = rest.next() {
        if only_positional || arg == "-" || !arg.starts_with('-') {
            if domain.is_some() {
                return Err(Usage(format!("unexpected argument '{arg}'")));
            }
            domain = Some(arg.to_string());
            continue;
        }
        if arg == "--" {
            only_positional = true;
            continue;
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v)),
            _ => (arg, None),
        };
        let mut value = |what: &str| -> Result<String, Usage> {
            match inline {
                Some(v) => Ok(v.to_string()),
                None => rest
                    .next()
                    .map(str::to_string)
                    .ok_or_else(|| Usage(format!("{flag} needs a value ({what})"))),
            }
        };
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "-s" | "--selector" => args.selector.push(value("SELECTOR")?),
            "-r" | "--resolver" => args.resolver = Some(value("IP[:PORT]")?),
            "--timeout-ms" => {
                let v = value("MS")?;
                args.timeout_ms =
                    v.parse().map_err(|_| Usage(format!("--timeout-ms '{v}' is not a whole number of milliseconds")))?;
            }
            "--json" | "--strict" if inline.is_some() => {
                return Err(Usage(format!("{flag} takes no value")));
            }
            "--json" => args.json = true,
            "--strict" => args.strict = true,
            _ => return Err(Usage(format!("unknown option '{flag}'"))),
        }
    }
    match domain {
        Some(d) => {
            args.domain = d;
            Ok(Command::Run(args))
        }
        None => Err(Usage("the DOMAIN argument is required".into())),
    }
}

/// The normalized domain and DKIM selectors to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub domain: String,
    pub selectors: Vec<String>,
}

/// The domain and selectors in `args`, normalized and validated. A domain given as an email
/// address (`someone@example.com`) means its domain part.
pub fn plan(args: &Args) -> Result<Plan, String> {
    let raw = args.domain.trim();
    let raw = raw.split_once('@').map_or(raw, |(_, after)| after);
    let domain = normalize_name(raw).map_err(|e| format!("'{}' is not a domain name: {e}", args.domain))?;
    if !domain.contains('.') {
        return Err(format!("'{}' is not a domain name: it has no dot", args.domain));
    }
    let mut selectors: Vec<String> = Vec::new();
    for part in args.selector.iter().flat_map(|s| s.split(',')) {
        if part.trim().is_empty() {
            continue;
        }
        let s = normalize_name(part).map_err(|e| format!("'{part}' is not a DKIM selector: {e}"))?;
        if !selectors.contains(&s) {
            selectors.push(s);
        }
    }
    // `<selector>._domainkey.<domain>` adds 12 bytes for "._domainkey.".
    if let Some(s) = selectors.iter().find(|s| s.len() + domain.len() + 12 > 253) {
        return Err(format!("selector '{s}' makes the DKIM name longer than 253 bytes"));
    }
    Ok(Plan { domain, selectors })
}

/// Where the program reads `/etc/resolv.conf`; a function so tests can supply their own.
pub type ResolvConf<'a> = &'a dyn Fn() -> String;

/// Runs the program with `argv` (without the program name), writing the report to `out` and
/// messages to `err`, and returns the exit status.
pub fn run(argv: &[String], resolv_conf: ResolvConf<'_>, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let args = match parse_args(argv) {
        Ok(Command::Run(args)) => args,
        Ok(Command::Help) => return write_or_fail(out, err, HELP),
        Ok(Command::Version) => return write_or_fail(out, err, &format!("{NAME} {VERSION}\n")),
        Err(Usage(msg)) => {
            let _ = write!(err, "{NAME}: {msg}\n\nUsage: {NAME} [OPTIONS] DOMAIN\nFor more information, try '--help'.\n");
            return 2;
        }
    };
    let plan = match plan(&args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "{NAME}: {msg}");
            return 2;
        }
    };
    let server: SocketAddr = match &args.resolver {
        Some(text) => match parse_server(text) {
            Some(a) => a,
            None => {
                let _ = writeln!(err, "{NAME}: --resolver '{text}' is not an IP address or IP:PORT");
                return 2;
            }
        },
        None => match first_nameserver(&resolv_conf()) {
            Some(a) => a,
            None => {
                let _ = writeln!(err, "{NAME}: no nameserver in /etc/resolv.conf; pass --resolver IP");
                return 2;
            }
        },
    };
    let wire = Wire { server, timeout: Duration::from_millis(args.timeout_ms) };
    let dns: &dyn Txt = &wire;
    let mut report = check_domain(dns, &plan.domain, &plan.selectors, args.strict);
    report.resolver = server.to_string();
    let text = if args.json { render_json(&report) } else { render_text(&report) };
    match write_or_fail(out, err, &text) {
        0 => exit_code(&report, args.strict),
        code => code,
    }
}

/// Writes `text` to `out`, returning 0, or reports the failure on `err` and returns 2.
fn write_or_fail(out: &mut dyn Write, err: &mut dyn Write, text: &str) -> u8 {
    match out.write_all(text.as_bytes()).and_then(|_| out.flush()) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(err, "{NAME}: could not write the report: {e}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    //! Command-line tests: argument parsing and domain and selector cleanup.
    use super::*;

    fn args_of(argv: &[&str]) -> Args {
        match parse_args(argv) {
            Ok(Command::Run(a)) => a,
            other => panic!("{argv:?} parsed as {other:?}"),
        }
    }

    fn plan_of(argv: &[&str]) -> Result<Plan, String> {
        let a = match parse_args(argv) {
            Ok(Command::Run(a)) => a,
            other => return Err(format!("{other:?}")),
        };
        plan(&a)
    }

    #[test]
    fn flags_parse_with_selector_repeatable_and_comma_separated() {
        let a = args_of(&[
            "Ex.com",
            "--selector",
            "s1",
            "-s",
            "S2,s3",
            "--json",
            "--resolver",
            "127.0.0.1:5353",
            "--timeout-ms",
            "500",
            "--strict",
        ]);
        assert_eq!(a.domain, "Ex.com");
        assert!(a.json && a.strict);
        assert_eq!(a.timeout_ms, 500);
        assert_eq!(a.resolver.as_deref(), Some("127.0.0.1:5353"));
        let p = plan(&a).unwrap();
        assert_eq!(p.domain, "ex.com");
        assert_eq!(p.selectors, ["s1", "s2", "s3"]);
    }

    #[test]
    fn options_may_come_first_take_equals_and_the_last_resolver_wins() {
        let a = args_of(&["--selector=s1", "-r", "10.0.0.1", "--resolver=10.0.0.2", "--timeout-ms=50", "ex.com"]);
        assert_eq!(a.domain, "ex.com");
        assert_eq!(a.selector, ["s1"]);
        assert_eq!(a.resolver.as_deref(), Some("10.0.0.2"));
        assert_eq!(a.timeout_ms, 50);
        assert_eq!(args_of(&["--", "-ex.com"]).domain, "-ex.com");
    }

    #[test]
    fn defaults_text_output_a_2_second_timeout_no_selectors() {
        let a = args_of(&["ex.com"]);
        assert!(!a.json && !a.strict);
        assert_eq!(a.timeout_ms, 2000);
        assert!(a.resolver.is_none() && a.selector.is_empty());
    }

    #[test]
    fn help_and_version() {
        assert_eq!(parse_args(&["-h"]), Ok(Command::Help));
        assert_eq!(parse_args(&["ex.com", "--help"]), Ok(Command::Help));
        assert_eq!(parse_args(&["--version"]), Ok(Command::Version));
        assert_eq!(parse_args(&["-V"]), Ok(Command::Version));
    }

    #[test]
    fn an_email_address_means_its_domain_and_repeated_selectors_are_checked_once() {
        let p = plan_of(&["Someone@Mail.Ex.com.", "-s", "s1,,s1", "-s", "s1"]).unwrap();
        assert_eq!(p.domain, "mail.ex.com");
        assert_eq!(p.selectors, ["s1"]);
    }

    #[test]
    fn bad_domains_and_selectors_are_refused_before_any_lookup() {
        let long_selector = "a.".repeat(120) + "a";
        let cases: &[&[&str]] = &[
            &["localhost"],
            &["ex..com"],
            &["exa mple.com"],
            &["someone@"],
            &["ex.com", "-s", "bad/selector"],
            &["ex.com", "-s", &long_selector],
        ];
        for argv in cases {
            assert!(plan_of(argv).is_err(), "{argv:?}");
        }
    }

    #[test]
    fn a_wrong_command_line_is_a_usage_error() {
        let empty: [&str; 0] = [];
        for argv in [
            &empty[..],
            &["ex.com", "other.com"],
            &["ex.com", "--bogus"],
            &["ex.com", "--selector"],
            &["ex.com", "--timeout-ms", "soon"],
            &["ex.com", "--timeout-ms", "-1"],
            &["ex.com", "--json=yes"],
        ] {
            assert!(parse_args(argv).is_err(), "{argv:?}");
        }
    }

    #[test]
    fn run_exits_2_with_a_message_for_usage_and_resolver_errors() {
        let no_conf = || String::new();
        let cases: [(&[&str], &str); 4] = [
            (&[], "the DOMAIN argument is required"),
            (&["localhost"], "it has no dot"),
            (&["ex.com", "--resolver", "dns.example"], "--resolver 'dns.example' is not an IP address or IP:PORT"),
            (&["ex.com"], "no nameserver in /etc/resolv.conf; pass --resolver IP"),
        ];
        for (argv, want) in cases {
            let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(run(&argv, &no_conf, &mut out, &mut err), 2, "{argv:?}");
            assert!(out.is_empty());
            let err = String::from_utf8(err).unwrap();
            assert!(err.starts_with("rust-email-auth: ") && err.contains(want), "{err}");
        }
    }

    #[test]
    fn run_prints_help_and_version_and_exits_0() {
        let no_conf = || String::new();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&["--help".to_string()], &no_conf, &mut out, &mut err), 0);
        assert!(String::from_utf8(out).unwrap().contains("Usage: rust-email-auth [OPTIONS] DOMAIN"));
        let mut out = Vec::new();
        assert_eq!(run(&["--version".to_string()], &no_conf, &mut out, &mut err), 0);
        assert_eq!(String::from_utf8(out).unwrap(), format!("rust-email-auth {VERSION}\n"));
        assert!(err.is_empty());
    }
}
