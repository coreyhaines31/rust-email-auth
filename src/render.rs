//! Turns a [`Report`] into the human-readable report or JSON.

use std::fmt::Write;

use crate::checks::{Check, Finding, Report, Status};

/// `r` as a plain-text report for a terminal.
pub fn render_text(r: &Report) -> String {
    let mut out = format!("Email authentication for {}\n", r.domain);
    if !r.resolver.is_empty() {
        let _ = writeln!(out, "Resolver: {}", r.resolver);
    }
    push_check(&mut out, "SPF", &r.spf);
    push_check(&mut out, "DMARC", &r.dmarc);
    if r.dkim.is_empty() {
        out.push_str("\nDKIM    not checked: pass --selector NAME (the s= value in a DKIM-Signature header)\n");
    }
    for c in &r.dkim {
        push_check(&mut out, "DKIM", c);
    }
    let _ = writeln!(out, "\n{}", summary(r));
    out
}

fn push_check(out: &mut String, kind: &str, c: &Check) {
    let sel = if c.selector.is_empty() { String::new() } else { format!(" (selector {})", c.selector) };
    let _ = writeln!(out, "\n{kind:<8}{}{sel}", c.name);
    let status = match c.status {
        Status::Found if c.records.len() == 1 => "found".to_string(),
        Status::Found => format!("found {} records", c.records.len()),
        Status::Error => "lookup failed".to_string(),
        Status::Missing => "missing".to_string(),
    };
    let policy = if c.policy.is_empty() { String::new() } else { format!(", policy {}", c.policy) };
    let _ = writeln!(out, "  status   {status}{policy}");
    for rec in &c.records {
        let _ = writeln!(out, "  record   {rec}");
    }
    if c.findings.is_empty() {
        out.push_str("  ok       no problems found\n");
    }
    for f in &c.findings {
        let tag = f.severity.as_str().to_ascii_uppercase();
        let _ = writeln!(out, "  {tag:<8} {}: {}", f.code, f.message);
    }
}

fn summary(r: &Report) -> String {
    let mut parts = vec![plural(r.problems, "problem"), plural(r.warnings, "warning")];
    if r.errors > 0 {
        parts.push(plural(r.errors, "failed lookup"));
    }
    let verdict = if r.errors > 0 {
        "INCOMPLETE"
    } else if r.ok {
        "PASS"
    } else {
        "FAIL"
    };
    format!("Result: {verdict} ({})", parts.join(", "))
}

fn plural(n: u64, word: &str) -> String {
    if n == 1 { format!("1 {word}") } else { format!("{n} {word}s") }
}

/// `r` as indented JSON, ending in a newline. Empty `selector` and `policy` fields are left out.
pub fn render_json(r: &Report) -> String {
    let mut out = String::new();
    let mut o = Obj::open(&mut out, 0);
    o.field("domain", &json_str(&r.domain));
    o.field("resolver", &json_str(&r.resolver));
    o.field("ok", &r.ok.to_string());
    o.field("problems", &r.problems.to_string());
    o.field("warnings", &r.warnings.to_string());
    o.field("errors", &r.errors.to_string());
    o.field("spf", &check_json(&r.spf, 1));
    o.field("dmarc", &check_json(&r.dmarc, 1));
    let dkim: Vec<String> = r.dkim.iter().map(|c| check_json(c, 2)).collect();
    o.field("dkim", &array(&dkim, 1));
    o.close();
    out.push('\n');
    out
}

fn check_json(c: &Check, depth: usize) -> String {
    let mut out = String::new();
    let mut o = Obj::open(&mut out, depth);
    o.field("name", &json_str(&c.name));
    if !c.selector.is_empty() {
        o.field("selector", &json_str(&c.selector));
    }
    o.field("status", &json_str(c.status.as_str()));
    let records: Vec<String> = c.records.iter().map(|r| json_str(r)).collect();
    o.field("records", &array(&records, depth + 1));
    if !c.policy.is_empty() {
        o.field("policy", &json_str(&c.policy));
    }
    let findings: Vec<String> = c.findings.iter().map(|f| finding_json(f, depth + 2)).collect();
    o.field("findings", &array(&findings, depth + 1));
    o.close();
    out
}

fn finding_json(f: &Finding, depth: usize) -> String {
    let mut out = String::new();
    let mut o = Obj::open(&mut out, depth);
    o.field("severity", &json_str(f.severity.as_str()));
    o.field("code", &json_str(f.code));
    o.field("message", &json_str(&f.message));
    o.close();
    out
}

/// A JSON object being written at nesting `depth`, two spaces per level.
struct Obj<'a> {
    out: &'a mut String,
    depth: usize,
    first: bool,
}

impl<'a> Obj<'a> {
    fn open(out: &'a mut String, depth: usize) -> Self {
        out.push('{');
        Obj { out, depth, first: true }
    }

    /// Adds `"key": value`, where `value` is already JSON.
    fn field(&mut self, key: &str, value: &str) {
        if !self.first {
            self.out.push(',');
        }
        self.first = false;
        let _ = write!(self.out, "\n{}{}: {value}", indent(self.depth + 1), json_str(key));
    }

    fn close(self) {
        if !self.first {
            let _ = write!(self.out, "\n{}", indent(self.depth));
        }
        self.out.push('}');
    }
}

/// A JSON array of `items` (already JSON) whose closing bracket sits at `depth`.
fn array(items: &[String], depth: usize) -> String {
    if items.is_empty() {
        return "[]".into();
    }
    let inner = indent(depth + 1);
    let body: Vec<String> = items.iter().map(|i| format!("{inner}{i}")).collect();
    format!("[\n{}\n{}]", body.join(",\n"), indent(depth))
}

fn indent(depth: usize) -> String {
    "  ".repeat(depth)
}

/// `s` as a JSON string literal.
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::check_domain;
    use crate::fixture::Zone;

    fn sample_report() -> Report {
        let zone =
            Zone::new().with("ex.com", "v=spf1 mx +all").with("_dmarc.ex.com", "v=DMARC1; p=none; rua=mailto:d@ex.com");
        let mut r = check_domain(&zone, "ex.com", &["s1".to_string()], false);
        r.resolver = "127.0.0.1:53".into();
        r
    }

    #[test]
    fn the_text_report_shows_each_record_each_finding_and_the_verdict() {
        let text = render_text(&sample_report());
        assert!(text.starts_with("Email authentication for ex.com\nResolver: 127.0.0.1:53\n"));
        assert!(
            text.contains("\nSPF     ex.com\n  status   found\n  record   v=spf1 mx +all\n  PROBLEM  spf_pass_all: ")
        );
        assert!(text.contains("\nDMARC   _dmarc.ex.com\n  status   found, policy none\n"));
        assert!(text.contains("  PROBLEM  dmarc_policy_none: "));
        assert!(
            text.contains(
                "\nDKIM    s1._domainkey.ex.com (selector s1)\n  status   missing\n  PROBLEM  dkim_missing: "
            )
        );
        assert!(text.ends_with("\nResult: FAIL (3 problems, 0 warnings)\n"));
    }

    #[test]
    fn a_passing_text_report_says_so_and_explains_how_to_check_dkim() {
        let zone =
            Zone::new().with("ex.com", "v=spf1 -all").with("_dmarc.ex.com", "v=DMARC1; p=reject; rua=mailto:d@ex.com");
        let text = render_text(&check_domain(&zone, "ex.com", &[], false));
        assert!(!text.contains("Resolver:"));
        assert!(text.contains("  ok       no problems found\n"));
        assert!(text.contains("DKIM    not checked: pass --selector NAME"));
        assert!(text.ends_with("Result: PASS (0 problems, 0 warnings)\n"));
    }

    #[test]
    fn warnings_and_several_records_read_naturally() {
        let zone = Zone::new()
            .with("ex.com", "v=spf1 ?all")
            .with("ex.com", "v=spf1 -all")
            .with("_dmarc.ex.com", "v=DMARC1; p=reject");
        let text = render_text(&check_domain(&zone, "ex.com", &[], false));
        assert!(text.contains("  status   found 2 records\n"));
        assert!(text.contains("  WARNING  dmarc_no_rua: "));
        assert!(text.ends_with("Result: FAIL (1 problem, 1 warning)\n"));
    }

    #[test]
    fn a_failed_lookup_makes_the_result_incomplete() {
        let zone = Zone::new().with("ex.com", "v=spf1 -all").with_failure("_dmarc.ex.com", "timed out");
        let text = render_text(&check_domain(&zone, "ex.com", &[], false));
        assert!(text.contains(
            "  status   lookup failed\n  ERROR    lookup_failed: Could not look up TXT records at _dmarc.ex.com: timed out.\n"
        ));
        assert!(text.ends_with("Result: INCOMPLETE (0 problems, 0 warnings, 1 failed lookup)\n"));
    }

    #[test]
    fn the_json_report_has_the_documented_shape() {
        let json = render_json(&sample_report());
        assert!(json.ends_with("}\n"));
        let root: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(root["domain"], "ex.com");
        assert_eq!(root["resolver"], "127.0.0.1:53");
        assert_eq!(root["ok"], false);
        assert_eq!(root["problems"], 3);
        assert_eq!(root["warnings"], 0);
        assert_eq!(root["errors"], 0);
        assert_eq!(root["spf"]["status"], "found");
        assert_eq!(root["spf"]["records"][0], "v=spf1 mx +all");
        assert_eq!(root["spf"]["findings"][0]["code"], "spf_pass_all");
        assert_eq!(root["spf"]["findings"][0]["severity"], "problem");
        assert_eq!(root["dmarc"]["policy"], "none");
        assert_eq!(root["dkim"][0]["selector"], "s1");
        assert_eq!(root["dkim"][0]["status"], "missing");
        assert_eq!(root["dkim"][0]["records"], serde_json::json!([]));
        // Empty selector and policy fields are left out rather than printed as "".
        assert!(root["spf"].get("selector").is_none() && root["spf"].get("policy").is_none());
        // Fields keep the documented order, indented two spaces per level.
        assert!(
            json.starts_with("{\n  \"domain\": \"ex.com\",\n  \"resolver\": \"127.0.0.1:53\",\n  \"ok\": false,\n")
        );
        assert!(json.contains("\n  \"spf\": {\n    \"name\": \"ex.com\",\n    \"status\": \"found\",\n    \"records\": [\n      \"v=spf1 mx +all\"\n    ],\n    \"findings\": [\n      {\n        \"severity\": \"problem\",\n"));
    }

    #[test]
    fn json_strings_are_escaped() {
        let zone = Zone::new().with("ex.com", "v=spf1 \"quoted\" \\ \u{1} -all");
        let json = render_json(&check_domain(&zone, "ex.com", &[], false));
        let root: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(root["spf"]["records"][0], "v=spf1 \"quoted\" \\ \u{1} -all");
        assert_eq!(root["dkim"], serde_json::json!([]));
    }
}
