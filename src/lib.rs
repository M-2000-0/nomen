//! Public surface: wire format plus TTL cache.

pub mod cache;
pub mod wire;

pub use cache::{Cache, Cached};
pub use wire::{
    build_query, decode_name, encode_name, encode_query, parse, DnsError, Header, Message, QType,
    Question, RData, Record, Result, CLASS_IN, MAX_JUMPS, MAX_NAME_LEN, RCODE_NXDOMAIN,
    TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_NS, TYPE_OPT, TYPE_TXT,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Header with qdcount 1; question for www.example.com starts at offset 12,
    /// so "example.com" begins at offset 16 and `answer` points its rdata there.
    fn response(flags: u16, ancount: u16) -> Vec<u8> {
        let mut p = 0x1234u16.to_be_bytes().to_vec();
        for v in [flags, 1, ancount, 0, 0] {
            p.extend_from_slice(&v.to_be_bytes());
        }
        p.extend_from_slice(&[3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
        p.extend_from_slice(&[3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        p
    }

    fn answer(p: &mut Vec<u8>, rtype: u16, ttl: u32, rdata: &[u8]) {
        p.extend_from_slice(&[0xc0, 0x0c]);
        p.extend_from_slice(&rtype.to_be_bytes());
        p.extend_from_slice(&CLASS_IN.to_be_bytes());
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        p.extend_from_slice(rdata);
    }

    #[test]
    fn query_round_trip_is_byte_identical() {
        let q = build_query(0xbeef, "www.example.com", QType::Aaaa).unwrap();
        let msg = parse(&q).unwrap();
        assert_eq!(msg.header.id, 0xbeef);
        assert_eq!(msg.questions[0].name, "www.example.com");
        assert_eq!(msg.questions[0].qtype, TYPE_AAAA);
        assert_eq!(encode_query(msg.header.id, &msg.questions).unwrap(), q);
    }

    #[test]
    fn parses_compression_and_known_types() {
        let mut p = response(0x8180, 2);
        answer(&mut p, TYPE_CNAME, 300, &[0xc0, 0x10]); // "example.com"
        answer(&mut p, TYPE_A, 60, &[93, 184, 216, 34]);
        let msg = parse(&p).unwrap();
        assert_eq!(msg.header.rcode(), 0);
        assert_eq!(msg.answers.len(), 2);
        assert_eq!(msg.answers[0].name, "www.example.com");
        assert_eq!(msg.answers[0].rdata, RData::Cname("example.com".into()));
        assert_eq!(msg.answers[1].rdata, RData::A(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(msg.answers[1].to_string(), "www.example.com\t60\tIN\tA\t93.184.216.34");
    }

    #[test]
    fn parses_aaaa_ns_txt_and_skips_opt() {
        let mut p = response(0x8180, 3);
        let v6: Ipv6Addr = "2606:2800:220:1::1".parse().unwrap();
        answer(&mut p, TYPE_AAAA, 30, &v6.octets());
        let mut ns = Vec::new();
        encode_name("ns1.example.com", &mut ns).unwrap();
        answer(&mut p, TYPE_NS, 40, &ns);
        answer(&mut p, TYPE_TXT, 50, &[5, b'h', b'e', b'l', b'l', b'o', 2, b'h', b'i']);
        p.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3]); // OPT
        p[10..12].copy_from_slice(&1u16.to_be_bytes()); // arcount = 1
        let msg = parse(&p).unwrap();
        assert_eq!(msg.answers.len(), 3);
        assert_eq!(msg.answers[0].rdata, RData::Aaaa(v6));
        assert_eq!(msg.answers[1].rdata, RData::Ns("ns1.example.com".into()));
        assert_eq!(msg.answers[2].rdata, RData::Txt(vec!["hello".into(), "hi".into()]));
        assert!(msg.additional.is_empty(), "OPT must be skipped");
    }

    #[test]
    fn rejects_pointer_loops_and_bad_pointers() {
        let mut looped = response(0x8180, 0);
        looped.truncate(12); // drop the question so the next bytes are the name
        looped.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]); // points at itself
        assert_eq!(parse(&looped), Err(DnsError::PointerLoop));

        // Backwards-pointing cycle: "a" label followed by a pointer back to it.
        let mut cycle = response(0x8180, 0);
        cycle.truncate(12);
        cycle.extend_from_slice(&[1, b'a', 0xc0, 0x0c, 0, 1, 0, 1]);
        assert!(matches!(parse(&cycle), Err(DnsError::PointerLoop) | Err(DnsError::NameTooLong)));

        let mut oob = response(0x8180, 0);
        oob.truncate(12);
        oob.extend_from_slice(&[0xc0, 0xff, 0, 1, 0, 1]);
        assert_eq!(parse(&oob), Err(DnsError::BadPointer(255)));
    }

    #[test]
    fn rejects_truncated_packets() {
        assert_eq!(parse(&[0u8; 11]), Err(DnsError::Truncated("header")));
        let mut header_only = response(0x8180, 0);
        header_only.truncate(12);
        header_only[4..6].copy_from_slice(&0u16.to_be_bytes()); // qdcount = 0
        assert!(parse(&header_only).is_ok());

        let mut no_body = response(0x8180, 0);
        no_body.truncate(12);
        assert_eq!(parse(&no_body), Err(DnsError::Truncated("name")));
        no_body.extend_from_slice(&[3, b'w']);
        assert_eq!(parse(&no_body), Err(DnsError::Truncated("label")));

        let mut missing_qtype = response(0x8180, 0);
        missing_qtype.truncate(12);
        missing_qtype.extend_from_slice(&[3, b'w', b'w', b'w', 0, 0, 1]);
        assert_eq!(parse(&missing_qtype), Err(DnsError::Truncated("question")));

        let mut short_record = response(0x8180, 1);
        short_record.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert_eq!(parse(&short_record), Err(DnsError::Truncated("record header")));
    }

    #[test]
    fn rejects_oversized_labels_and_names() {
        let long = "a".repeat(64);
        assert_eq!(encode_name(&long, &mut Vec::new()), Err(DnsError::LabelTooLong(64)));
        let huge = vec!["abcdefghij"; 30].join("."); // ~330 wire bytes
        assert_eq!(encode_name(&huge, &mut Vec::new()), Err(DnsError::NameTooLong));
    }

    #[test]
    fn cache_expires_after_ttl() {
        let rec = Record {
            name: "www.example.com".into(),
            rtype: TYPE_A,
            class: CLASS_IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        };
        let mut cache = Cache::new();
        cache.insert(&rec, 1_000);
        assert!(matches!(cache.get("WWW.Example.com.", TYPE_A, 1_060), Some(Cached::Answer(_))));
        assert_eq!(cache.get("www.example.com", TYPE_A, 1_061), None);
        assert!(cache.is_empty());
    }

    #[test]
    fn nxdomain_is_distinct_from_empty_answer() {
        let mut nx = response(0x8183, 0); // QR, RD, rcode 3
        let nx_msg = parse(&nx).unwrap();
        assert_eq!(nx_msg.header.rcode(), RCODE_NXDOMAIN);
        assert!(nx_msg.is_nxdomain());
        assert!(nx_msg.answers.is_empty());

        nx[3] = 0x80; // same packet, NOERROR
        let empty_msg = parse(&nx).unwrap();
        assert_eq!(empty_msg.header.rcode(), 0);
        assert!(!empty_msg.is_nxdomain());
        assert!(empty_msg.answers.is_empty());

        let mut cache = Cache::new();
        cache.store_response(&nx_msg, "www.example.com", TYPE_A, 10);
        assert_eq!(cache.get("www.example.com", TYPE_A, 20), Some(Cached::Negative { rcode: 3 }));
        assert_eq!(cache.get("www.example.com", TYPE_A, 71), None);
    }
}
