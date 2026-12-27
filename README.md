# rust-email-auth

`rust-email-auth` checks whether a domain publishes the DNS records that let receivers trust its email: SPF, DMARC and DKIM. It looks up the TXT records, flags the common mistakes, prints a readable report or JSON, and exits non-zero when it finds a problem, so you can run it by hand or in CI.

This is the Rust version of [blood-email-auth](https://github.com/coreyhaines31/blood-email-auth), with the same checks, flags, output and exit codes. There is also a Go version, [`go-email-auth`](https://github.com/coreyhaines31/go-email-auth).

It only reads DNS. It never sends email, has no accounts or hosted service, and sends nothing anywhere except DNS queries to the resolver you choose.

## What it checks

| Record | Looked up at | Problems (exit 1) | Warnings |
|---|---|---|---|
| SPF | `example.com` | no SPF record, more than one SPF record, ends in `+all` (or a bare `all`) | `?all`, no `all` or `redirect=`, `ptr`, more than 10 lookup terms |
| DMARC | `_dmarc.example.com`, then parent domains | no DMARC record, more than one, no valid `p=`, policy `none` | `pct` below 100, no `rua=`, `sp=none` |
| DKIM | `SELECTOR._domainkey.example.com`, per `--selector` | no key for the selector, more than one record, revoked key (empty `p=`), `v=` other than `DKIM1`, no `p=` | RSA key about 1024 bits or smaller, `t=y` testing mode |

A lookup that fails (timeout, SERVFAIL, REFUSED, a malformed answer) is reported as an error rather than a missing record, and the exit status is 2, because the result is incomplete.

When a subdomain such as `mail.example.com` has no DMARC record of its own, the check walks up to its parent domains (stopping above the top-level domain) and reports the policy that applies, using `sp=` when the parent sets it.

## Build

You need Rust 1.85 or newer ([rustup](https://rustup.rs/) installs it). Then, in this repository:

```sh
cargo test                # unit and end-to-end tests, no internet needed
cargo build --release     # one native binary at target/release/rust-email-auth
```

Or install it into `~/.cargo/bin`:

```sh
cargo install --path .
```

## Run

```sh
./target/release/rust-email-auth example.com --selector default
```

```text
Email authentication for example.com
Resolver: 8.8.8.8:53

SPF     example.com
  status   found
  record   v=spf1 -all
  ok       no problems found

DMARC   _dmarc.example.com
  status   found, policy reject
  record   v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
  WARNING  dmarc_no_rua: The DMARC record has no rua= address, so no one receives aggregate reports about mail sent as this domain.

DKIM    default._domainkey.example.com (selector default)
  status   found
  record   v=DKIM1; p=
  PROBLEM  dkim_revoked: The DKIM key for selector 'default' is revoked (p= is empty). Mail signed with it fails DKIM.

Result: FAIL (1 problem, 1 warning)
```

More examples:

```sh
# Two selectors, asking Cloudflare's resolver, as JSON
rust-email-auth example.com -s google -s s1 --resolver 1.1.1.1 --json

# Check the domain of an email address, and fail on warnings too
rust-email-auth someone@example.com --strict

# In CI: fail the job unless the domain is clean
rust-email-auth example.com -s s1,s2 --timeout-ms 5000 || exit 1
```

Options:

| Option | Meaning |
|---|---|
| `-s`, `--selector NAME` | DKIM selector to check. Repeat it (`-s s1 -s s2`) or separate with commas (`-s s1,s2`). Find it in the `s=` tag of a `DKIM-Signature` header on mail you sent. Without one, DKIM is not checked. |
| `--json` | Print the report as JSON. |
| `-r`, `--resolver IP[:PORT]` | DNS resolver to ask. Default: the first `nameserver` in `/etc/resolv.conf`. IPv6 works as `[::1]:53`. |
| `--timeout-ms MS` | How long to wait for each answer (default 2000). Each UDP query is tried twice. |
| `--strict` | Exit 1 on warnings too. |
| `-h`, `--help` / `-V`, `--version` | Print help or the version. |

Options can come before or after the domain, and take their value as the next argument or after `=` (`--selector=s1`). When `--resolver` or `--timeout-ms` is given twice, the last one wins.

You can pass an email address instead of a domain; `someone@example.com` checks `example.com`.

Exit status: `0` no problems, `1` at least one problem (or, with `--strict`, a warning), `2` a lookup failed or the command line is wrong.

### JSON

`--json` prints the same report. Each finding has a stable `code` (such as `spf_pass_all` or `dmarc_policy_none`) for scripts to match on, and a `severity` of `problem`, `warning`, `info` or `error`.

```json
{
  "domain": "example.com",
  "resolver": "8.8.8.8:53",
  "ok": false,
  "problems": 1,
  "warnings": 1,
  "errors": 0,
  "spf": { "name": "example.com", "status": "found", "records": ["v=spf1 -all"], "findings": [] },
  "dmarc": { "name": "_dmarc.example.com", "status": "found", "records": ["..."], "policy": "reject", "findings": [ { "severity": "warning", "code": "dmarc_no_rua", "message": "..." } ] },
  "dkim": [ { "name": "default._domainkey.example.com", "selector": "default", "status": "found", "records": ["v=DKIM1; p="], "findings": [ { "severity": "problem", "code": "dkim_revoked", "message": "..." } ] } ]
}
```

The real output is indented two spaces per level. `status` is `found`, `missing` or `error`. `policy` appears on DMARC when a valid policy was found, and `selector` only on DKIM entries.

## How it works

The standard library resolves host addresses but has no TXT lookup, so this project includes a small DNS client:

- `src/dns.rs` builds a recursive TXT query with an EDNS(0) OPT record (1232-byte UDP payload) and parses the answer: compression pointers, CNAME chains, multi-string TXT records, NXDOMAIN, SERVFAIL and truncation.
- `src/resolver.rs` sends it over UDP with a random query ID, ignores replies to other IDs, tries twice, and asks again over TCP when the answer is truncated.
- `src/checks.rs` holds the SPF, DMARC and DKIM rules. They depend only on the `Txt` trait, which the program implements with the real resolver and tests replace.
- `src/render.rs` writes the text report and the JSON; `src/cli.rs` parses the command line and picks the exit status.

The crate is also a library (`email_auth`), so you can call `check_domain` from your own Rust code with any `Txt` implementation.

### Dependencies

None at runtime: the DNS client, the command-line parser and the JSON writer use only the Rust standard library. The tests use [`serde_json`](https://crates.io/crates/serde_json) (a dev-dependency) to parse the JSON output. `Cargo.lock` is committed.

## How the tests stub DNS

No test touches the public internet. There are two kinds of stub:

- **Fixture zones.** `src/fixture.rs` defines `Zone`, a `Txt` implementation that answers from memory (records by name, names that should fail, everything else NXDOMAIN). The rule, report and command-line unit tests run `check_domain` against it.
- **A local DNS server.** `tests/common/mod.rs` starts a stub DNS server on `127.0.0.1` with an ephemeral port, in a thread. `tests/wire.rs` points the real UDP/TCP client at it and covers a full check, TCP fallback after a truncated UDP answer, a TCP connection closed early, SERVFAIL, REFUSED, NXDOMAIN, a spoofed reply with the wrong ID, and a resolver that never answers. `tests/cli.rs` runs the built binary against it and checks the text and JSON output and every exit status.

The wire-format tests in `src/dns.rs` use packets written out byte by byte.

## Limits of v1

- **SPF is checked one level deep.** It doesn't follow `include:` or `redirect=`, so the lookup count covers the top-level record only and nested problems aren't seen. Macros aren't evaluated.
- **DKIM needs the selector.** DNS can't list a domain's selectors, so it checks only the ones you pass. RSA key size is estimated from the key's length, not decoded.
- **The DMARC parent walk doesn't use the Public Suffix List.** It climbs at most 4 parents and never asks a top-level domain, which matches the organizational domain for common names but can differ for registries like `co.uk`. External report addresses (`rua=` at another domain) aren't verified.
- **The resolver is trusted.** There's no DNSSEC validation. Only the first `nameserver` in `/etc/resolv.conf` is used, with no fallback to the others.
- **Only TXT records.** MTA-STS, TLS-RPT, BIMI, MX and reverse DNS aren't checked, and no mail is sent or analyzed.
- **Domain names are ASCII.** Internationalized names must be given in their `xn--` form.
- Built and tested on Linux x86-64. macOS should work; on Windows there's no `/etc/resolv.conf`, so pass `--resolver`.

## Related

To check whether individual email addresses can receive mail, rather than a domain's DNS setup, see [Truelist](https://truelist.io/), a hosted email verification service.

## Other Rust primitives

Other small open-source tools in the same set of Rust primitives:

- [rust-analytics](https://github.com/coreyhaines31/rust-analytics): a small self-hosted collector for pageviews and custom events
- [rust-seo-crawler](https://github.com/coreyhaines31/rust-seo-crawler): crawls a site and reports SEO problems
- [rust-forms](https://github.com/coreyhaines31/rust-forms): a single-binary endpoint that stores HTML form submissions
- [rust-links](https://github.com/coreyhaines31/rust-links): a short-link and UTM redirector with click reports
- [rust-email-verifier](https://github.com/coreyhaines31/rust-email-verifier): checks whether an email address can receive mail
- [rust-sitemap](https://github.com/coreyhaines31/rust-sitemap): checks sitemaps and robots.txt, and generates sitemaps
- [rust-structured-data](https://github.com/coreyhaines31/rust-structured-data): checks a page's JSON-LD structured data
- [rust-og-image](https://github.com/coreyhaines31/rust-og-image): writes 1200x630 Open Graph PNG images
- [rust-link-preview](https://github.com/coreyhaines31/rust-link-preview): reads a page's title, description, and Open Graph and Twitter tags
- [rust-uptime](https://github.com/coreyhaines31/rust-uptime): checks a site's status, response time, and TLS certificate expiry
- [rust-webhooks](https://github.com/coreyhaines31/rust-webhooks): stores incoming webhooks and forwards them with retries
- [rust-invoice](https://github.com/coreyhaines31/rust-invoice): renders an invoice PDF from JSON
- [rust-llms-txt](https://github.com/coreyhaines31/rust-llms-txt): checks that a site's llms.txt exists and has the usual shape

## License

[MIT](LICENSE)
