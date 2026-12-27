//! DNS wire format (RFC 1035) for TXT lookups: builds one query and reads the TXT answers out of
//! a response. Pure functions over bytes, so tests feed them hand-built packets.

use std::fmt;

/// The TXT record type.
pub const TYPE_TXT: u16 = 16;
/// The CNAME record type, which resolvers put ahead of the TXT answers they followed it to.
pub const TYPE_CNAME: u16 = 5;
/// The EDNS(0) OPT pseudo-record type.
pub const TYPE_OPT: u16 = 41;
/// The UDP payload size this client advertises through EDNS(0): the size DNS Flag Day 2020
/// recommends, small enough to avoid IP fragmentation.
pub const EDNS_UDP_SIZE: u16 = 1232;

/// Why a name or a response was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadMessage {
    pub reason: String,
}

impl BadMessage {
    fn new(reason: impl Into<String>) -> Self {
        BadMessage { reason: reason.into() }
    }
}

impl fmt::Display for BadMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for BadMessage {}

/// What a response said about one TXT question.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Answer {
    /// The TXT records, one string per record, with each record's character-strings joined.
    pub records: Vec<String>,
    /// The name does not exist (NXDOMAIN).
    pub nxdomain: bool,
    /// The server cut the answer short (TC bit); ask again over TCP.
    pub truncated: bool,
    /// The response code: 0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED, and so on.
    pub rcode: u16,
}

/// `name` lowercased, without surrounding space or a trailing dot, after checking that it is a
/// DNS name this client can send: 1 to 253 bytes, labels of 1 to 63 letters, digits, `-` or `_`.
pub fn normalize_name(name: &str) -> Result<String, BadMessage> {
    let mut n = name.trim().to_ascii_lowercase();
    if n.ends_with('.') {
        n.pop();
    }
    if n.is_empty() {
        return Err(BadMessage::new("the name is empty"));
    }
    if n.len() > 253 {
        return Err(BadMessage::new(format!("'{n}' is longer than 253 bytes")));
    }
    for label in n.split('.') {
        if label.is_empty() {
            return Err(BadMessage::new(format!("'{n}' has an empty label")));
        }
        if label.len() > 63 {
            return Err(BadMessage::new(format!("'{n}' has a label longer than 63 bytes")));
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(BadMessage::new(format!("'{n}' has a character DNS names can't hold")));
        }
    }
    Ok(n)
}

/// A recursive TXT query for `name` (already normalized) with message ID `id`, advertising
/// EDNS(0) so answers up to [`EDNS_UDP_SIZE`] bytes fit in one UDP datagram.
pub fn encode_query(id: u16, name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 29);
    out.extend_from_slice(&id.to_be_bytes());
    // Flags: a standard query with Recursion Desired.
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    // QDCOUNT 1, ANCOUNT 0, NSCOUNT 0, ARCOUNT 1 (the OPT record).
    for count in [1u16, 0, 0, 1] {
        out.extend_from_slice(&count.to_be_bytes());
    }
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&TYPE_TXT.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    // OPT: root owner, the UDP size in CLASS, extended RCODE and flags zero, no options.
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

/// Reads the response to query `id`. Fails when `msg` is not a well-formed response to it.
pub fn decode_answer(id: u16, msg: &[u8]) -> Result<Answer, BadMessage> {
    if msg.len() < 12 {
        return Err(BadMessage::new("the response is shorter than a DNS header"));
    }
    if u16_at(msg, 0)? != id {
        return Err(BadMessage::new("the response answers a different query ID"));
    }
    let flags = u16_at(msg, 2)?;
    if flags & 0x8000 == 0 {
        return Err(BadMessage::new("the message is a query, not a response"));
    }
    let truncated = flags & 0x0200 != 0;
    let rcode = flags & 0x000F;
    let qdcount = u16_at(msg, 4)?;
    let ancount = u16_at(msg, 6)?;
    let mut answer = Answer { records: Vec::new(), nxdomain: rcode == 3, truncated, rcode };
    if truncated {
        return Ok(answer);
    }
    let mut at = 12;
    for _ in 0..qdcount {
        at = skip_name(msg, at)? + 4;
    }
    for _ in 0..ancount {
        at = skip_name(msg, at)?;
        let rtype = u16_at(msg, at)?;
        let class = u16_at(msg, at + 2)?;
        let rdlen = usize::from(u16_at(msg, at + 8)?);
        let start = at + 10;
        let end = start + rdlen;
        if end > msg.len() {
            return Err(BadMessage::new("a record runs past the end of the response"));
        }
        if rtype == TYPE_TXT && class == 1 {
            answer.records.push(txt_text(msg, start, end)?);
        }
        at = end;
    }
    Ok(answer)
}

/// The text of one TXT RDATA in `msg[start..end]`: its character-strings joined with nothing
/// between them (RFC 7208 §3.3). Bytes outside printable ASCII appear as `\DDD`, as `dig` shows.
pub fn txt_text(msg: &[u8], start: usize, end: usize) -> Result<String, BadMessage> {
    let mut out = String::new();
    let mut at = start;
    while at < end {
        let n = usize::from(msg[at]);
        if at + 1 + n > end {
            return Err(BadMessage::new("a TXT string runs past its record"));
        }
        for &b in &msg[at + 1..at + 1 + n] {
            if (0x20..0x7f).contains(&b) && b != b'\\' {
                out.push(char::from(b));
            } else {
                out.push_str(&format!("\\{b:03}"));
            }
        }
        at += 1 + n;
    }
    Ok(out)
}

/// The offset just past the (possibly compressed) name that starts at `at`.
pub fn skip_name(msg: &[u8], at: usize) -> Result<usize, BadMessage> {
    let mut pos = at;
    loop {
        let Some(&n) = msg.get(pos) else {
            return Err(BadMessage::new("a name runs past the end of the response"));
        };
        if n == 0 {
            return Ok(pos + 1);
        }
        if n & 0xC0 == 0xC0 {
            if pos + 2 > msg.len() {
                return Err(BadMessage::new("a name pointer runs past the end of the response"));
            }
            return Ok(pos + 2);
        }
        if n & 0xC0 != 0 {
            return Err(BadMessage::new("a name uses an unknown label type"));
        }
        pos += 1 + usize::from(n);
    }
}

/// The big-endian 16-bit number at `msg[at..at + 2]`.
pub fn u16_at(msg: &[u8], at: usize) -> Result<u16, BadMessage> {
    match msg.get(at..at + 2) {
        Some(b) => Ok(u16::from_be_bytes([b[0], b[1]])),
        None => Err(BadMessage::new("the response ends in the middle of a field")),
    }
}

#[cfg(test)]
mod tests {
    //! Wire-format tests over hand-built packets, written out byte by byte from RFC 1035.
    use super::*;

    /// `parts` as bytes, ignoring spaces, so packets can be written in readable groups.
    fn hex(parts: &[&str]) -> Vec<u8> {
        let s: String = parts.concat().chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A response to query 0xBEEF for `s1._domainkey.ex.com` TXT, as a recursive resolver sends
    /// it: a CNAME to `key.ex.com` (compressed against the question), then the TXT record at that
    /// target (compressed against the CNAME's data), split into two character-strings.
    fn cname_then_txt() -> Vec<u8> {
        hex(&[
            "BEEF 8180 0001 0002 0000 0000",
            // Question at offset 12: 2"s1" 10"_domainkey" 2"ex" 3"com" 0, TXT, IN.
            "02 7331 0A 5F646F6D61696E6B6579 02 6578 03 636F6D 00 0010 0001",
            // CNAME at offset 38: owner -> 12; data at offset 50 is 3"key" then -> 26 ("ex.com").
            "C00C 0005 0001 0000012C 0006 03 6B6579 C01A",
            // TXT: owner -> 50 ("key.ex.com"), TTL 60, 16 bytes: 11"v=DKIM1; p=" 3"ABC".
            "C032 0010 0001 0000003C 0010 0B 763D444B494D313B20703D 03 414243",
        ])
    }

    #[test]
    fn a_query_is_a_recursive_txt_question_with_an_edns_opt_record() {
        let q = encode_query(0x1234, "_dmarc.ex.com");
        let want = hex(&[
            "1234 0100 0001 0000 0000 0001",
            " 06 5F646D617263 02 6578 03 636F6D 00 0010 0001",
            " 00 0029 04D0 00000000 0000",
        ]);
        assert_eq!(q, want);
    }

    #[test]
    fn txt_answers_behind_a_compressed_cname_are_found_and_their_strings_joined() {
        let a = decode_answer(0xBEEF, &cname_then_txt()).unwrap();
        assert!(a.rcode == 0 && !a.nxdomain && !a.truncated);
        assert_eq!(a.records, ["v=DKIM1; p=ABC"]);
    }

    #[test]
    fn each_txt_record_stays_separate() {
        let a = decode_answer(
            7,
            &hex(&[
                "0007 8180 0001 0002 0000 0000",
                " 02 6578 03 636F6D 00 0010 0001",
                " C00C 0010 0001 00000E10 0004 03 613D31",
                " C00C 0010 0001 00000E10 0007 06 763D73706631",
            ]),
        )
        .unwrap();
        assert_eq!(a.records, ["a=1", "v=spf1"]);
    }

    #[test]
    fn nxdomain_and_nodata_both_mean_no_records_and_only_nxdomain_says_the_name_is_absent() {
        let nx = decode_answer(9, &hex(&["0009 8183 0001 0000 0000 0000 02 6578 03 636F6D 00 0010 0001"])).unwrap();
        assert!(nx.records.is_empty() && nx.nxdomain && nx.rcode == 3);
        let nodata =
            decode_answer(9, &hex(&["0009 8180 0001 0000 0000 0000 02 6578 03 636F6D 00 0010 0001"])).unwrap();
        assert!(nodata.records.is_empty() && !nodata.nxdomain && nodata.rcode == 0);
    }

    #[test]
    fn servfail_is_reported_through_rcode() {
        let a = decode_answer(9, &hex(&["0009 8182 0001 0000 0000 0000 02 6578 03 636F6D 00 0010 0001"])).unwrap();
        assert_eq!(a.rcode, 2);
    }

    #[test]
    fn a_truncated_answer_is_flagged_without_reading_its_records() {
        // TC set and an answer count the body doesn't hold: a TC answer must not be parsed.
        let a = decode_answer(9, &hex(&["0009 8380 0001 0005 0000 0000 02 6578 03 636F6D 00 0010 0001"])).unwrap();
        assert!(a.truncated && a.records.is_empty());
    }

    #[test]
    fn records_of_other_types_and_classes_are_skipped() {
        // An A record (type 1), then a TXT in class CH (3), then the IN TXT.
        let a = decode_answer(
            1,
            &hex(&[
                "0001 8180 0001 0003 0000 0000 02 6578 00 0010 0001",
                " C00C 0001 0001 0000003C 0004 7F000001",
                " C00C 0010 0003 0000003C 0002 01 78",
                " C00C 0010 0001 0000003C 0002 01 79",
            ]),
        )
        .unwrap();
        assert_eq!(a.records, ["y"]);
    }

    #[test]
    fn bytes_outside_printable_ascii_are_shown_as_ddd() {
        let a = decode_answer(
            1,
            &hex(&["0001 8180 0001 0001 0000 0000 02 6578 00 0010 0001", " C00C 0010 0001 0000003C 0005 04 41 00 5C FF"]),
        )
        .unwrap();
        assert_eq!(a.records, ["A\\000\\092\\255"]);
    }

    #[test]
    fn a_response_to_another_query_or_a_query_itself_is_refused() {
        assert!(decode_answer(0xBEEE, &cname_then_txt()).is_err());
        assert!(decode_answer(0x1234, &encode_query(0x1234, "ex.com")).is_err());
    }

    #[test]
    fn malformed_packets_fail_instead_of_panicking() {
        let cases = [
            "BEEF 81",
            // The question name runs off the end.
            "BEEF 8180 0001 0000 0000 0000 05 6578",
            // RDLENGTH claims 32 bytes but 2 follow.
            "BEEF 8180 0000 0001 0000 0000 00 0010 0001 0000003C 0020 01 78",
            // A character-string longer than its RDATA.
            "BEEF 8180 0000 0001 0000 0000 00 0010 0001 0000003C 0002 05 78",
            // A label type (0x40) that RFC 1035 doesn't define.
            "BEEF 8180 0001 0000 0000 0000 41 00 0010 0001",
            // An answer count with no answers.
            "BEEF 8180 0000 0001 0000 0000",
            // A record header cut off after its owner name.
            "BEEF 8180 0000 0001 0000 0000 00 0010",
        ];
        for c in cases {
            assert!(decode_answer(0xBEEF, &hex(&[c])).is_err(), "{c}");
        }
    }

    #[test]
    fn names_are_lowercased_lose_a_trailing_dot_and_must_be_valid_dns_names() {
        assert_eq!(normalize_name("  Example.COM. ").unwrap(), "example.com");
        assert_eq!(normalize_name("_dmarc.mail-1.ex.com").unwrap(), "_dmarc.mail-1.ex.com");
        let long_label = format!("{}.com", "a".repeat(64));
        let too_long = format!("{}.com", ["a"; 126].join("."));
        for bad in ["", ".", "a..b", "ex ample.com", "ex/ample.com", "exé.com", &long_label, &too_long] {
            assert!(normalize_name(bad).is_err(), "{bad}");
        }
    }
}
