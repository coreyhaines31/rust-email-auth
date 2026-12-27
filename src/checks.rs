//! The SPF, DMARC and DKIM checks. Each one looks up TXT records through [`Txt`], keeps the
//! records that belong to it, and lists what is wrong with them as [`Finding`]s.

use std::collections::HashMap;

use crate::resolver::{LookupError, Txt};

/// How much a finding matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Fails the check (the program exits 1).
    Problem,
    /// Worth fixing, but fails the check only with `--strict`.
    Warning,
    /// A note that explains the result.
    Info,
    /// A lookup that could not be answered (the program exits 2).
    Error,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Problem => "problem",
            Severity::Warning => "warning",
            Severity::Info => "info",
            Severity::Error => "error",
        }
    }
}

/// Whether a record was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Found,
    Missing,
    Error,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Found => "found",
            Status::Missing => "missing",
            Status::Error => "error",
        }
    }
}

/// One thing the checker noticed about a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    /// A stable identifier, such as `spf_missing`, for scripts to match on.
    pub code: &'static str,
    pub message: String,
}

/// The result for one record kind at one DNS name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// The DNS name that holds (or should hold) the record.
    pub name: String,
    /// The DKIM selector; empty for SPF and DMARC.
    pub selector: String,
    pub status: Status,
    /// The matching records, as published.
    pub records: Vec<String>,
    /// For DMARC, the policy that applies to the domain: `none`, `quarantine` or `reject`.
    pub policy: String,
    pub findings: Vec<Finding>,
}

impl Check {
    fn missing(name: &str) -> Self {
        Check {
            name: name.to_string(),
            selector: String::new(),
            status: Status::Missing,
            records: Vec::new(),
            policy: String::new(),
            findings: Vec::new(),
        }
    }

    /// A check for a lookup that failed.
    fn failed(name: &str, e: &LookupError) -> Self {
        let mut c = Check::missing(name);
        c.status = Status::Error;
        c.add(Severity::Error, "lookup_failed", format!("Could not look up TXT records at {}: {}.", e.name, e.reason));
        c
    }

    fn add(&mut self, severity: Severity, code: &'static str, message: String) {
        self.findings.push(Finding { severity, code, message });
    }

    /// The codes of the findings with `severity`, in order.
    pub fn codes(&self, severity: Severity) -> Vec<&'static str> {
        self.findings.iter().filter(|f| f.severity == severity).map(|f| f.code).collect()
    }
}

/// Everything the checker found for one domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub domain: String,
    /// The resolver that answered; empty when the caller doesn't set it.
    pub resolver: String,
    /// No problems and no lookup errors (and, with `strict`, no warnings).
    pub ok: bool,
    pub problems: u64,
    pub warnings: u64,
    pub errors: u64,
    pub spf: Check,
    pub dmarc: Check,
    /// One entry per selector, in the order given.
    pub dkim: Vec<Check>,
}

/// The exit status for `r`: 2 when a lookup failed (the result is incomplete), 1 when a problem
/// was found (or, with `strict`, a warning), else 0.
pub fn exit_code(r: &Report, strict: bool) -> u8 {
    if r.errors > 0 {
        2
    } else if r.problems > 0 || (strict && r.warnings > 0) {
        1
    } else {
        0
    }
}

/// Checks `domain` (already normalized) and each DKIM selector in `selectors`.
pub fn check_domain(dns: &dyn Txt, domain: &str, selectors: &[String], strict: bool) -> Report {
    let spf = check_spf(dns, domain);
    let dmarc = check_dmarc(dns, domain);
    let dkim: Vec<Check> = selectors.iter().map(|s| check_dkim(dns, domain, s)).collect();
    let mut r = Report {
        domain: domain.to_string(),
        resolver: String::new(),
        ok: true,
        problems: 0,
        warnings: 0,
        errors: 0,
        spf,
        dmarc,
        dkim,
    };
    let all = r.spf.findings.iter().chain(&r.dmarc.findings).chain(r.dkim.iter().flat_map(|c| &c.findings));
    for f in all {
        match f.severity {
            Severity::Problem => r.problems += 1,
            Severity::Warning => r.warnings += 1,
            Severity::Error => r.errors += 1,
            Severity::Info => {}
        }
    }
    r.ok = exit_code(&r, strict) == 0;
    r
}

/// Whether `record` starts with `prefix` followed by a space or nothing, ignoring ASCII case.
fn starts_with_tag(record: &str, prefix: &str) -> bool {
    let t = record.trim().to_ascii_lowercase();
    t == prefix || t.strip_prefix(prefix).is_some_and(|rest| rest.starts_with(' '))
}

/// Whether `record` starts with `prefix` followed by `;`, a space or nothing, ignoring ASCII case.
fn starts_with_tag_semicolon(record: &str, prefix: &str) -> bool {
    let t = record.trim().to_ascii_lowercase();
    t == prefix || t.strip_prefix(prefix).is_some_and(|rest| rest.starts_with([';', ' ']))
}

// ---------------------------------------------------------------------------------------------
// SPF (RFC 7208)

/// Mechanisms and modifiers that cost a DNS lookup toward SPF's limit of 10.
fn is_lookup_term(name: &str) -> bool {
    matches!(name, "include" | "a" | "mx" | "ptr" | "exists" | "redirect")
}

/// Checks the SPF record published at `domain`.
pub fn check_spf(dns: &dyn Txt, domain: &str) -> Check {
    let answer = match dns.lookup(domain) {
        Ok(a) => a,
        Err(e) => return Check::failed(domain, &e),
    };
    let mut c = Check::missing(domain);
    c.records = answer.records.into_iter().filter(|r| starts_with_tag(r, "v=spf1")).collect();
    if c.records.is_empty() {
        let why = if answer.nxdomain { " The domain does not exist in DNS." } else { "" };
        c.add(
            Severity::Problem,
            "spf_missing",
            format!(
                "No SPF record (a TXT record starting with v=spf1) at {domain}.{why} Receivers can't tell which servers may send mail for it."
            ),
        );
        return c;
    }
    c.status = Status::Found;
    if c.records.len() > 1 {
        c.add(
            Severity::Problem,
            "spf_multiple",
            format!(
                "{} SPF records at {domain}. SPF allows one, so receivers return a permanent error (RFC 7208 §4.5). Merge them into one record.",
                c.records.len()
            ),
        );
        return c;
    }
    let record = c.records[0].clone();
    spf_terms(&mut c, &record);
    c
}

/// Adds the findings for the terms of the single SPF `record` to `c`.
fn spf_terms(c: &mut Check, record: &str) {
    let mut all: Option<char> = None;
    let mut redirect = false;
    let mut lookups = 0u32;
    for term in record.split_whitespace().skip(1) {
        let term = term.to_ascii_lowercase();
        let (q, body) = match term.chars().next() {
            Some(q @ ('+' | '-' | '~' | '?')) => (q, &term[1..]),
            _ => ('+', term.as_str()),
        };
        // The term's name ends at the first ':', '/' or '='.
        let name = body.split([':', '/', '=']).next().unwrap_or("");
        if name == "all" && all.is_none() {
            all = Some(q);
        }
        if name == "redirect" && body.contains('=') {
            redirect = true;
        }
        if is_lookup_term(name) {
            lookups += 1;
        }
        if name == "ptr" {
            c.add(
                Severity::Warning,
                "spf_ptr",
                "The SPF record uses the ptr mechanism, which RFC 7208 §5.5 says not to use: it is slow and many receivers skip it.".into(),
            );
        }
    }
    match all {
        Some('+') => c.add(
            Severity::Problem,
            "spf_pass_all",
            "The SPF record ends in +all, which lets any server on the internet send mail as this domain. Use ~all or -all.".into(),
        ),
        Some('?') => c.add(
            Severity::Warning,
            "spf_neutral_all",
            "The SPF record ends in ?all, which says nothing about servers it doesn't list. Use ~all or -all.".into(),
        ),
        None if !redirect => c.add(
            Severity::Warning,
            "spf_no_all",
            "The SPF record has no all mechanism or redirect, so servers it doesn't list get a neutral result. End it with ~all or -all.".into(),
        ),
        _ => {}
    }
    if lookups > 10 {
        c.add(
            Severity::Warning,
            "spf_too_many_lookups",
            format!(
                "The SPF record has {lookups} terms that need a DNS lookup, more than SPF's limit of 10 (RFC 7208 §4.6.4), before counting nested includes. Receivers return a permanent error."
            ),
        );
    }
}

// ---------------------------------------------------------------------------------------------
// DMARC (RFC 7489)

/// The most parent domains the DMARC check climbs when the domain itself has no record.
const DMARC_MAX_CLIMB: usize = 4;

/// Checks the DMARC record for `domain`. When `_dmarc.<domain>` has none, it tries each parent
/// domain in turn (stopping above the top-level domain), since a subdomain inherits the policy of
/// the organizational domain, and reports the policy that applies to `domain`.
pub fn check_dmarc(dns: &dyn Txt, domain: &str) -> Check {
    let labels: Vec<&str> = domain.split('.').collect();
    let mut climb = 0;
    loop {
        let name = format!("_dmarc.{}", labels[climb..].join("."));
        let answer = match dns.lookup(&name) {
            Ok(a) => a,
            Err(e) => return Check::failed(&name, &e),
        };
        let records: Vec<String> =
            answer.records.into_iter().filter(|r| starts_with_tag_semicolon(r, "v=dmarc1")).collect();
        if !records.is_empty() {
            return dmarc_records(domain, &name, records, climb > 0);
        }
        if climb + 2 >= labels.len() || climb >= DMARC_MAX_CLIMB {
            let mut c = Check::missing(&format!("_dmarc.{domain}"));
            c.add(
                Severity::Problem,
                "dmarc_missing",
                format!(
                    "No DMARC record (a TXT record starting with v=DMARC1) at _dmarc.{domain}{}. Receivers apply no policy to mail that fails SPF and DKIM, and you get no reports.",
                    parents_note(climb)
                ),
            );
            return c;
        }
        climb += 1;
    }
}

fn parents_note(climb: usize) -> String {
    match climb {
        0 => String::new(),
        1 => " or its parent domain".into(),
        n => format!(" or its {n} parent domains"),
    }
}

/// The tags of a `tag=value; tag=value` record (DMARC and DKIM), names lowercased, values
/// trimmed. When a tag repeats, the first value wins.
pub fn parse_tags(record: &str) -> HashMap<String, String> {
    let mut tags = HashMap::new();
    for part in record.split(';') {
        if let Some((key, value)) = part.trim().split_once('=') {
            tags.entry(key.trim().to_ascii_lowercase()).or_insert_with(|| value.trim().to_string());
        }
    }
    tags
}

fn dmarc_records(domain: &str, name: &str, records: Vec<String>, inherited: bool) -> Check {
    let mut c = Check::missing(name);
    c.status = Status::Found;
    c.records = records;
    if c.records.len() > 1 {
        c.add(
            Severity::Problem,
            "dmarc_multiple",
            format!(
                "{} DMARC records at {name}. Receivers ignore DMARC when there is more than one (RFC 7489 §6.6.3). Keep one.",
                c.records.len()
            ),
        );
        return c;
    }
    let tags = parse_tags(&c.records[0]);
    let tag = |k: &str| tags.get(k).map(|v| v.to_ascii_lowercase()).unwrap_or_default();
    let p = tag("p");
    if !matches!(p.as_str(), "none" | "quarantine" | "reject") {
        let got = if p.is_empty() { "no p= tag".to_string() } else { format!("p={p}") };
        c.add(
            Severity::Problem,
            "dmarc_invalid",
            format!("The DMARC record at {name} has {got}; it needs p=none, p=quarantine or p=reject."),
        );
        return c;
    }
    let sp = tag("sp");
    let applied = if inherited && !sp.is_empty() { sp.clone() } else { p.clone() };
    c.policy = applied.clone();
    if inherited {
        let which = if sp.is_empty() { format!("p={p}") } else { format!("sp={sp}") };
        c.add(
            Severity::Info,
            "dmarc_inherited",
            format!("{domain} has no DMARC record of its own, so the record at {name} applies, with {which}."),
        );
    }
    if applied == "none" {
        c.add(
            Severity::Problem,
            "dmarc_policy_none",
            format!(
                "The DMARC policy for {domain} is none, so receivers deliver mail that fails authentication as usual. Move to p=quarantine, then p=reject, once reports show your mail passes."
            ),
        );
    } else if !inherited && sp == "none" {
        c.add(
            Severity::Warning,
            "dmarc_subdomain_none",
            format!(
                "The DMARC record sets sp=none, so mail from subdomains of {domain} that fails authentication is delivered as usual."
            ),
        );
    }
    if let Some(pct) = tags.get("pct") {
        if pct.parse::<u64>().unwrap_or(100) < 100 {
            c.add(
                Severity::Warning,
                "dmarc_partial_pct",
                format!("The DMARC record sets pct={pct}, so the policy applies to only part of the mail that fails."),
            );
        }
    }
    if !tags.contains_key("rua") {
        c.add(
            Severity::Warning,
            "dmarc_no_rua",
            "The DMARC record has no rua= address, so no one receives aggregate reports about mail sent as this domain.".into(),
        );
    }
    c
}

// ---------------------------------------------------------------------------------------------
// DKIM (RFC 6376)

/// Base64 characters below which an RSA public key is about 1024 bits or smaller: a 1024-bit key
/// is 216 characters and a 2048-bit key 392.
const DKIM_WEAK_RSA_CHARS: usize = 300;

/// Checks the DKIM key published for `selector` at `<selector>._domainkey.<domain>`.
pub fn check_dkim(dns: &dyn Txt, domain: &str, selector: &str) -> Check {
    let name = format!("{selector}._domainkey.{domain}");
    let answer = match dns.lookup(&name) {
        Ok(a) => a,
        Err(e) => {
            let mut c = Check::failed(&name, &e);
            c.selector = selector.to_string();
            return c;
        }
    };
    let mut c = Check::missing(&name);
    c.selector = selector.to_string();
    let total = answer.records.len();
    c.records = answer
        .records
        .into_iter()
        .filter(|r| parse_tags(r).contains_key("p") || starts_with_tag_semicolon(r, "v=dkim1"))
        .collect();
    if c.records.is_empty() {
        let other = if total == 0 {
            String::new()
        } else {
            format!(" (it has {total} TXT record(s), none of them a DKIM key)")
        };
        c.add(
            Severity::Problem,
            "dkim_missing",
            format!(
                "No DKIM key for selector '{selector}' at {name}{other}. Mail signed with this selector fails DKIM."
            ),
        );
        return c;
    }
    c.status = Status::Found;
    if c.records.len() > 1 {
        c.add(
            Severity::Problem,
            "dkim_multiple",
            format!(
                "{} DKIM records at {name}. Receivers may use either one, so signatures can fail at random. Keep one.",
                c.records.len()
            ),
        );
        return c;
    }
    let tags = parse_tags(&c.records[0]);
    if let Some(v) = tags.get("v") {
        if v != "DKIM1" {
            c.add(
                Severity::Problem,
                "dkim_invalid",
                format!("The DKIM record at {name} has v={v}; it must be v=DKIM1 or leave v= out."),
            );
            return c;
        }
    }
    let Some(p) = tags.get("p") else {
        c.add(
            Severity::Problem,
            "dkim_invalid",
            format!("The DKIM record at {name} has no p= tag, so it holds no public key."),
        );
        return c;
    };
    let key = p.replace(' ', "");
    if key.is_empty() {
        c.add(
            Severity::Problem,
            "dkim_revoked",
            format!("The DKIM key for selector '{selector}' is revoked (p= is empty). Mail signed with it fails DKIM."),
        );
        return c;
    }
    let k = tags.get("k").map(|k| k.to_ascii_lowercase()).unwrap_or_else(|| "rsa".into());
    if k == "rsa" && key.len() < DKIM_WEAK_RSA_CHARS {
        c.add(
            Severity::Warning,
            "dkim_weak_key",
            format!("The RSA key for selector '{selector}' looks 1024 bits or smaller. Use a 2048-bit key."),
        );
    }
    if let Some(t) = tags.get("t") {
        if t.to_ascii_lowercase().split(':').any(|flag| flag == "y") {
            c.add(
                Severity::Warning,
                "dkim_testing",
                format!(
                    "The DKIM record for selector '{selector}' sets t=y (testing), so receivers may treat failures as if the mail were unsigned."
                ),
            );
        }
    }
    c
}

#[cfg(test)]
mod tests {
    //! Rule tests: the checker runs against in-memory zones, so no test here touches the network.
    use super::Severity::{Error, Info, Problem, Warning};
    use super::*;
    use crate::fixture::Zone;

    const GOOD_SPF: &str = "v=spf1 include:_spf.mail.example -all";
    const GOOD_DMARC: &str = "v=DMARC1; p=reject; rua=mailto:dmarc@ex.com";
    const GOOD_KEY: &str = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx7ZBp9Kq1sKfR3vJm6k0yTgQbW5uHn0J4oE2XcLr8aF1dVwP3tZs6Y9iHqUeMlN7bK0gRjS2cOvXa5yTfWpQ1nLhE8rDzG4mB6sVkJ3uCwN9oPiYtA7lHx2eQ0fRgSbKzUjM5aV1Lq8nWcTdF3yXo6Ip4hE7vB9rGs2NkZuP0mJtQaLwY1eC5DxO8iHfS3bRlVg6nKo4zTpW7jMcA2qUyE9dXv0sNhB5rIuG1tFeK8wLmQ3aZoP6cJyR4gD7nVxH2bSiO9kT0lUe5MfA1pWjN3qYtC8hBsLrE6vKdG4xZoIwAQIDAQAB";

    /// A zone where every check passes, for tests to break one thing at a time.
    fn good_zone() -> Zone {
        Zone::new()
            .with("ex.com", GOOD_SPF)
            .with("ex.com", "google-site-verification=abc")
            .with("_dmarc.ex.com", GOOD_DMARC)
            .with("s1._domainkey.ex.com", GOOD_KEY)
    }

    fn run(zone: Zone, domain: &str, selectors: &[&str]) -> Report {
        let selectors: Vec<String> = selectors.iter().map(|s| s.to_string()).collect();
        check_domain(&zone, domain, &selectors, false)
    }

    /// The zone with only `spf` at ex.com.
    fn with_spf(spf: &str) -> Zone {
        good_zone().with_empty("ex.com").with("ex.com", spf)
    }

    fn with_dmarc(dmarc: &str) -> Zone {
        good_zone().with_empty("_dmarc.ex.com").with("_dmarc.ex.com", dmarc)
    }

    #[test]
    fn a_domain_with_good_spf_dmarc_and_dkim_passes() {
        let r = run(good_zone(), "ex.com", &["s1"]);
        assert!(r.ok && r.problems == 0 && r.warnings == 0 && r.errors == 0);
        assert_eq!(exit_code(&r, true), 0);
        assert_eq!(r.spf.status, Status::Found);
        assert_eq!(r.spf.records, [GOOD_SPF]);
        assert_eq!(r.dmarc.status, Status::Found);
        assert_eq!(r.dmarc.policy, "reject");
        assert_eq!(r.dkim.len(), 1);
        assert_eq!(r.dkim[0].status, Status::Found);
        assert_eq!(r.dkim[0].selector, "s1");
    }

    #[test]
    fn missing_spf_is_a_problem_and_other_txt_records_dont_count_as_spf() {
        let zone = Zone::new()
            .with("ex.com", "google-site-verification=abc")
            .with("ex.com", "v=spf10 not really")
            .with("_dmarc.ex.com", GOOD_DMARC);
        let r = run(zone, "ex.com", &[]);
        assert_eq!(r.spf.status, Status::Missing);
        assert!(r.spf.records.is_empty());
        assert_eq!(r.spf.codes(Problem), ["spf_missing"]);
        assert!(!r.spf.findings[0].message.contains("does not exist"));
        assert!(!r.ok);
        assert_eq!(exit_code(&r, false), 1);
    }

    #[test]
    fn a_domain_that_does_not_exist_says_so() {
        let r = run(Zone::new(), "nowhere.example", &[]);
        assert!(r.spf.findings[0].message.contains("does not exist"));
        assert_eq!(r.dmarc.codes(Problem), ["dmarc_missing"]);
    }

    #[test]
    fn two_spf_records_are_a_problem() {
        let r = run(good_zone().with("ex.com", "v=spf1 include:other.example ~all"), "ex.com", &[]);
        assert_eq!(r.spf.records.len(), 2);
        assert_eq!(r.spf.codes(Problem), ["spf_multiple"]);
        assert_eq!(r.problems, 1);
    }

    #[test]
    fn spf_ending_in_plus_all_or_a_bare_all_is_a_problem() {
        for rec in ["v=spf1 mx +all", "v=spf1 mx all", "V=SPF1 MX +ALL"] {
            let r = run(with_spf(rec), "ex.com", &[]);
            assert_eq!(r.spf.codes(Problem), ["spf_pass_all"], "{rec}");
        }
    }

    #[test]
    fn spf_ending_in_minus_all_or_tilde_all_or_redirecting_passes() {
        for rec in ["v=spf1 mx -all", "v=spf1 ip4:192.0.2.0/24 ~all", "v=spf1 redirect=_spf.ex.com"] {
            let r = run(with_spf(rec), "ex.com", &[]);
            assert!(r.spf.findings.is_empty(), "{rec}: {:?}", r.spf.findings);
        }
    }

    #[test]
    fn neutral_all_no_all_and_ptr_are_warnings_and_warnings_fail_only_with_strict() {
        let neutral = run(with_spf("v=spf1 mx ?all"), "ex.com", &[]);
        assert_eq!(neutral.spf.codes(Warning), ["spf_neutral_all"]);
        assert!(neutral.ok);
        let open = run(with_spf("v=spf1 ptr mx"), "ex.com", &[]);
        assert_eq!(open.spf.codes(Warning), ["spf_ptr", "spf_no_all"]);
        assert_eq!(exit_code(&open, false), 0);
        assert_eq!(exit_code(&open, true), 1);
        let strict = check_domain(&with_spf("v=spf1 mx ?all"), "ex.com", &[], true);
        assert!(!strict.ok);
    }

    #[test]
    fn the_first_all_decides_even_when_a_later_term_says_otherwise() {
        let r = run(with_spf("v=spf1 -all +all"), "ex.com", &[]);
        assert!(r.spf.findings.is_empty());
    }

    #[test]
    fn more_than_10_lookup_terms_in_spf_is_a_warning() {
        let mut rec = String::from("v=spf1");
        for i in 0..11 {
            rec.push_str(&format!(" include:s{i}.example"));
        }
        rec.push_str(" -all");
        let r = run(with_spf(&rec), "ex.com", &[]);
        assert_eq!(r.spf.codes(Warning), ["spf_too_many_lookups"]);
        assert!(r.spf.findings[0].message.contains("has 11 terms"));
        let mut ten = String::from("v=spf1 a mx");
        for i in 0..8 {
            ten.push_str(&format!(" include:s{i}.example"));
        }
        ten.push_str(" ip4:192.0.2.1 -all");
        let ok = run(with_spf(&ten), "ex.com", &[]);
        assert!(ok.spf.findings.is_empty());
    }

    #[test]
    fn missing_dmarc_is_a_problem() {
        let zone = Zone::new().with("ex.com", GOOD_SPF).with("_dmarc.ex.com", "some other text");
        let r = run(zone, "ex.com", &[]);
        assert_eq!(r.dmarc.status, Status::Missing);
        assert_eq!(r.dmarc.name, "_dmarc.ex.com");
        assert_eq!(r.dmarc.codes(Problem), ["dmarc_missing"]);
    }

    #[test]
    fn dmarc_p_none_is_a_problem() {
        let r = run(with_dmarc("v=DMARC1; p=none; rua=mailto:d@ex.com"), "ex.com", &[]);
        assert_eq!(r.dmarc.policy, "none");
        assert_eq!(r.dmarc.codes(Problem), ["dmarc_policy_none"]);
        assert_eq!(exit_code(&r, false), 1);
    }

    #[test]
    fn two_dmarc_records_a_missing_p_and_an_unknown_policy_are_problems() {
        let two = run(good_zone().with("_dmarc.ex.com", "v=DMARC1; p=none"), "ex.com", &[]);
        assert_eq!(two.dmarc.codes(Problem), ["dmarc_multiple"]);
        for rec in ["v=DMARC1; rua=mailto:d@ex.com", "v=DMARC1; p=block"] {
            let r = run(with_dmarc(rec), "ex.com", &[]);
            assert_eq!(r.dmarc.codes(Problem), ["dmarc_invalid"], "{rec}");
            assert!(r.dmarc.policy.is_empty());
        }
    }

    #[test]
    fn dmarc_pct_below_100_no_rua_and_sp_none_are_warnings() {
        let r = run(with_dmarc("v=DMARC1;p=quarantine;sp=none;pct=25"), "ex.com", &[]);
        assert_eq!(r.dmarc.policy, "quarantine");
        assert!(r.dmarc.codes(Problem).is_empty());
        assert_eq!(r.dmarc.codes(Warning), ["dmarc_subdomain_none", "dmarc_partial_pct", "dmarc_no_rua"]);
        // pct=100 and a pct that isn't a number aren't partial.
        for rec in
            ["v=DMARC1; p=reject; pct=100; rua=mailto:d@ex.com", "v=DMARC1; p=reject; pct=x; rua=mailto:d@ex.com"]
        {
            assert!(run(with_dmarc(rec), "ex.com", &[]).dmarc.findings.is_empty(), "{rec}");
        }
    }

    #[test]
    fn a_subdomain_without_dmarc_inherits_its_parents_using_sp_when_set() {
        let zone = good_zone()
            .with("mail.ex.com", GOOD_SPF)
            .with_empty("_dmarc.ex.com")
            .with("_dmarc.ex.com", "v=DMARC1; p=reject; sp=none; rua=mailto:d@ex.com");
        let r = run(zone, "mail.ex.com", &[]);
        assert_eq!(r.dmarc.name, "_dmarc.ex.com");
        assert_eq!(r.dmarc.policy, "none");
        assert_eq!(r.dmarc.codes(Info), ["dmarc_inherited"]);
        assert_eq!(r.dmarc.codes(Problem), ["dmarc_policy_none"]);
        let deep = run(good_zone().with("a.b.ex.com", GOOD_SPF), "a.b.ex.com", &[]);
        assert_eq!(deep.dmarc.name, "_dmarc.ex.com");
        assert_eq!(deep.dmarc.policy, "reject");
        assert!(deep.ok);
    }

    #[test]
    fn the_dmarc_climb_stops_above_the_top_level_domain() {
        // A record at _dmarc.com must never be used for ex.com.
        let zone = Zone::new().with("ex.com", GOOD_SPF).with("_dmarc.com", GOOD_DMARC);
        let r = run(zone, "ex.com", &[]);
        assert_eq!(r.dmarc.codes(Problem), ["dmarc_missing"]);
        let sub = run(Zone::new().with("_dmarc.com", GOOD_DMARC), "a.ex.com", &[]);
        assert_eq!(sub.dmarc.name, "_dmarc.a.ex.com");
        assert!(sub.dmarc.findings[0].message.contains("at _dmarc.a.ex.com or its parent domain."));
    }

    #[test]
    fn the_dmarc_climb_stops_after_4_parents() {
        // ex.com is the 5th parent of a.b.c.d.e.ex.com, so its record is never asked for.
        let zone = Zone::new().with("_dmarc.ex.com", GOOD_DMARC);
        let r = run(zone, "a.b.c.d.e.ex.com", &[]);
        assert_eq!(r.dmarc.codes(Problem), ["dmarc_missing"]);
        assert!(r.dmarc.findings[0].message.contains("or its 4 parent domains"));
        // It is the 4th parent of b.c.d.e.ex.com, which inherits it.
        let near = run(Zone::new().with("_dmarc.ex.com", GOOD_DMARC), "b.c.d.e.ex.com", &[]);
        assert_eq!(near.dmarc.name, "_dmarc.ex.com");
        assert_eq!(near.dmarc.codes(Info), ["dmarc_inherited"]);
    }

    #[test]
    fn missing_dkim_for_a_selector_is_a_problem_checked_per_selector() {
        let r = run(good_zone(), "ex.com", &["s1", "s2"]);
        assert_eq!(r.dkim.len(), 2);
        assert!(r.dkim[0].findings.is_empty());
        assert_eq!(r.dkim[1].name, "s2._domainkey.ex.com");
        assert_eq!(r.dkim[1].status, Status::Missing);
        assert_eq!(r.dkim[1].codes(Problem), ["dkim_missing"]);
        assert_eq!(r.problems, 1);
    }

    #[test]
    fn a_txt_record_without_a_key_at_the_selector_is_not_dkim() {
        let r = run(good_zone().with("s3._domainkey.ex.com", "hello"), "ex.com", &["s3"]);
        assert_eq!(r.dkim[0].codes(Problem), ["dkim_missing"]);
        assert!(r.dkim[0].findings[0].message.contains("none of them a DKIM key"));
    }

    #[test]
    fn no_selectors_means_dkim_isnt_checked_and_doesnt_fail() {
        let r = run(good_zone(), "ex.com", &[]);
        assert!(r.dkim.is_empty() && r.ok);
    }

    #[test]
    fn revoked_invalid_weak_and_testing_dkim_keys() {
        let zone = good_zone()
            .with("gone._domainkey.ex.com", "v=DKIM1; k=rsa; p=")
            .with("v2._domainkey.ex.com", "v=DKIM2; p=AAAA")
            .with("weak._domainkey.ex.com", "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC")
            .with("ed._domainkey.ex.com", "v=DKIM1; k=ed25519; t=y; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=")
            .with("nokey._domainkey.ex.com", "v=DKIM1; k=rsa")
            .with("two._domainkey.ex.com", GOOD_KEY)
            .with("two._domainkey.ex.com", GOOD_KEY);
        let r = run(zone, "ex.com", &["gone", "v2", "weak", "ed", "nokey", "two"]);
        assert_eq!(r.dkim[0].codes(Problem), ["dkim_revoked"]);
        assert_eq!(r.dkim[1].codes(Problem), ["dkim_invalid"]);
        assert_eq!(r.dkim[2].codes(Warning), ["dkim_weak_key"]);
        assert!(r.dkim[2].codes(Problem).is_empty());
        // A short Ed25519 key is normal, so only t=y is flagged.
        assert_eq!(r.dkim[3].codes(Warning), ["dkim_testing"]);
        assert_eq!(r.dkim[4].codes(Problem), ["dkim_invalid"]);
        assert!(r.dkim[4].findings[0].message.contains("no p= tag"));
        assert_eq!(r.dkim[5].codes(Problem), ["dkim_multiple"]);
        assert_eq!(r.problems, 4);
        assert_eq!(r.warnings, 2);
    }

    #[test]
    fn a_failed_lookup_is_an_error_not_a_missing_record_and_exits_2() {
        let zone = good_zone().with_failure("_dmarc.ex.com", "the resolver answered SERVFAIL");
        let r = run(zone, "ex.com", &["s1"]);
        assert_eq!(r.dmarc.status, Status::Error);
        assert_eq!(r.dmarc.codes(Error), ["lookup_failed"]);
        assert!(r.dmarc.codes(Problem).is_empty());
        assert_eq!(r.errors, 1);
        assert!(!r.ok);
        assert_eq!(exit_code(&r, false), 2);
        let dkim = run(good_zone().with_failure("s1._domainkey.ex.com", "timed out"), "ex.com", &["s1"]);
        assert_eq!(dkim.dkim[0].status, Status::Error);
        assert_eq!(dkim.dkim[0].selector, "s1");
    }

    #[test]
    fn tags_parse_with_spaces_any_case_and_the_first_value_winning() {
        let tags = parse_tags(" V = DMARC1 ;P=reject; p=none; ; rua=mailto:a@b.c;");
        assert_eq!(tags.get("v").map(String::as_str), Some("DMARC1"));
        assert_eq!(tags.get("p").map(String::as_str), Some("reject"));
        assert_eq!(tags.get("rua").map(String::as_str), Some("mailto:a@b.c"));
        assert_eq!(tags.len(), 3);
    }
}
