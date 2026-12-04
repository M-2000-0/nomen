//! DNS wire format: header, questions, resource records, name compression.
//! Every parser entry point returns `Result`; hostile input yields a typed
//! `DnsError`, never a panic. Compression pointers must point strictly
//! backwards (which alone prevents cycles) and the jump chain is capped.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const HEADER_LEN: usize = 12;
pub const MAX_NAME_LEN: usize = 255;
pub const MAX_LABEL_LEN: usize = 63;
pub const MAX_JUMPS: usize = 128;
pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const CLASS_IN: u16 = 1;
pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_NXDOMAIN: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    Truncated(&'static str),
    LabelTooLong(usize),
    NameTooLong,
    EmptyLabel,
    PointerLoop,
    BadPointer(usize),
    BadLabelType(u8),
    BadRdata(u16),
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsError::Truncated(what) => write!(f, "truncated packet ({what})"),
            DnsError::LabelTooLong(n) => write!(f, "label of {n} bytes exceeds 63"),
            DnsError::NameTooLong => write!(f, "name exceeds 255 wire bytes"),
            DnsError::EmptyLabel => write!(f, "empty label in name"),
            DnsError::PointerLoop => write!(f, "compression pointer loop"),
            DnsError::BadPointer(o) => write!(f, "compression pointer out of bounds: {o}"),
            DnsError::BadLabelType(b) => write!(f, "reserved label type 0x{b:02x}"),
            DnsError::BadRdata(t) => write!(f, "malformed rdata for type {t}"),
        }
    }
}

impl std::error::Error for DnsError {}

pub type Result<T> = std::result::Result<T, DnsError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QType {
    A,
    Ns,
    Cname,
    Txt,
    Aaaa,
}

impl QType {
    pub fn code(self) -> u16 {
        match self {
            QType::A => TYPE_A,
            QType::Ns => TYPE_NS,
            QType::Cname => TYPE_CNAME,
            QType::Txt => TYPE_TXT,
            QType::Aaaa => TYPE_AAAA,
        }
    }

    pub fn parse(s: &str) -> Option<QType> {
        Some(match s.to_ascii_uppercase().as_str() {
            "A" => QType::A,
            "NS" => QType::Ns,
            "CNAME" => QType::Cname,
            "TXT" => QType::Txt,
            "AAAA" => QType::Aaaa,
            _ => return None,
        })
    }
}

pub fn type_name(t: u16) -> String {
    match t {
        TYPE_A => "A".into(),
        TYPE_NS => "NS".into(),
        TYPE_CNAME => "CNAME".into(),
        TYPE_SOA => "SOA".into(),
        TYPE_TXT => "TXT".into(),
        TYPE_AAAA => "AAAA".into(),
        TYPE_OPT => "OPT".into(),
        other => format!("TYPE{other}"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

const RCODE_NAMES: [&str; 6] = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"];

impl Header {
    pub fn parse(p: &[u8]) -> Result<Header> {
        if p.len() < HEADER_LEN {
            return Err(DnsError::Truncated("header"));
        }
        Ok(Header {
            id: be16(p, 0),
            flags: be16(p, 2),
            qdcount: be16(p, 4),
            ancount: be16(p, 6),
            nscount: be16(p, 8),
            arcount: be16(p, 10),
        })
    }

    pub fn rcode(&self) -> u8 {
        (self.flags & 0x000f) as u8
    }

    pub fn is_truncated(&self) -> bool {
        self.flags & 0x0200 != 0
    }

    pub fn rcode_text(&self) -> &'static str {
        RCODE_NAMES.get(self.rcode() as usize).copied().unwrap_or("OTHER")
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        let fields = [self.id, self.flags, self.qdcount, self.ancount, self.nscount, self.arcount];
        for v in fields {
            out.extend_from_slice(&v.to_be_bytes());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Ns(String),
    Txt(Vec<String>),
    Unknown(Vec<u8>),
}

impl fmt::Display for RData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RData::A(ip) => write!(f, "{ip}"),
            RData::Aaaa(ip) => write!(f, "{ip}"),
            RData::Cname(n) | RData::Ns(n) => write!(f, "{n}"),
            RData::Txt(parts) => {
                let quoted: Vec<String> = parts
                    .iter()
                    .map(|p| format!("\"{}\"", p.replace('\\', "\\\\").replace('"', "\\\"")))
                    .collect();
                write!(f, "{}", quoted.join(" "))
            }
            RData::Unknown(bytes) => {
                write!(f, "\\# {}", bytes.len())?;
                bytes.iter().try_for_each(|b| write!(f, " {b:02x}"))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: RData,
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = if self.name.is_empty() { "." } else { &self.name };
        let class = if self.class == CLASS_IN { "IN".to_string() } else { format!("CLASS{}", self.class) };
        write!(f, "{name}\t{}\t{class}\t{}\t{}", self.ttl, type_name(self.rtype), self.rdata)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Message {
    pub fn is_nxdomain(&self) -> bool {
        self.header.rcode() == RCODE_NXDOMAIN
    }
}

fn be16(p: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([p[at], p[at + 1]])
}

fn be32(p: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

/// Encode an uncompressed domain name (trailing dot optional).
pub fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<()> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    let mut total = 1usize; // final root byte
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() {
            return Err(DnsError::EmptyLabel);
        }
        if bytes.len() > MAX_LABEL_LEN {
            return Err(DnsError::LabelTooLong(bytes.len()));
        }
        total += bytes.len() + 1;
        if total > MAX_NAME_LEN {
            return Err(DnsError::NameTooLong);
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    Ok(())
}

/// Decode a possibly-compressed name starting at `start`.
/// Returns the dotted name and the offset just past its in-place bytes.
pub fn decode_name(packet: &[u8], start: usize) -> Result<(String, usize)> {
    let (mut name, mut pos, mut next, mut jumped) = (String::new(), start, start, false);
    let mut jumps = 0usize;
    let mut total = 1usize; // wire bytes, including the final root
    loop {
        let b = *packet.get(pos).ok_or(DnsError::Truncated("name"))?;
        match b & 0xc0 {
            0x00 => {
                let len = (b & 0x3f) as usize;
                if len == 0 {
                    if !jumped {
                        next = pos + 1;
                    }
                    break;
                }
                let label = packet.get(pos + 1..pos + 1 + len).ok_or(DnsError::Truncated("label"))?;
                if !name.is_empty() {
                    name.push('.');
                }
                for &c in label {
                    name.push(c as char);
                }
                total += len + 1;
                if total > MAX_NAME_LEN {
                    return Err(DnsError::NameTooLong);
                }
                pos += len + 1;
            }
            0xc0 => {
                let lo = *packet.get(pos + 1).ok_or(DnsError::Truncated("pointer"))?;
                let target = (((b & 0x3f) as usize) << 8) | lo as usize;
                if !jumped {
                    next = pos + 2;
                    jumped = true;
                }
                jumps += 1;
                if jumps > MAX_JUMPS {
                    return Err(DnsError::PointerLoop);
                }
                if target >= packet.len() {
                    return Err(DnsError::BadPointer(target));
                }
                // Pointers always reference earlier bytes; requiring strictly
                // backwards targets makes cycles impossible.
                if target >= pos {
                    return Err(DnsError::PointerLoop);
                }
                pos = target;
            }
            _ => return Err(DnsError::BadLabelType(b)),
        }
    }
    Ok((name, next))
}

/// Build a recursive query for the given questions with a caller-chosen id.
pub fn encode_query(id: u16, questions: &[Question]) -> Result<Vec<u8>> {
    if questions.is_empty() {
        return Err(DnsError::EmptyLabel);
    }
    let header = Header { id, flags: 0x0100, qdcount: questions.len() as u16, ..Header::default() };
    let mut out = Vec::with_capacity(64);
    header.encode_into(&mut out);
    for q in questions {
        encode_name(&q.name, &mut out)?;
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&q.qclass.to_be_bytes());
    }
    Ok(out)
}

pub fn build_query(id: u16, name: &str, qtype: QType) -> Result<Vec<u8>> {
    let question = Question { name: name.to_string(), qtype: qtype.code(), qclass: CLASS_IN };
    encode_query(id, &[question])
}

fn parse_rdata(packet: &[u8], start: usize, end: usize, rtype: u16) -> Result<RData> {
    match rtype {
        TYPE_A => {
            let octets = <[u8; 4]>::try_from(&packet[start..end]).map_err(|_| DnsError::BadRdata(rtype))?;
            Ok(RData::A(Ipv4Addr::from(octets)))
        }
        TYPE_AAAA => {
            let octets = <[u8; 16]>::try_from(&packet[start..end]).map_err(|_| DnsError::BadRdata(rtype))?;
            Ok(RData::Aaaa(Ipv6Addr::from(octets)))
        }
        TYPE_CNAME | TYPE_NS => {
            let (name, consumed) = decode_name(packet, start)?;
            if consumed > end {
                return Err(DnsError::BadRdata(rtype));
            }
            Ok(if rtype == TYPE_CNAME { RData::Cname(name) } else { RData::Ns(name) })
        }
        TYPE_TXT => {
            let mut parts = Vec::new();
            let mut pos = start;
            while pos < end {
                let n = packet[pos] as usize;
                pos += 1;
                let chunk = packet
                    .get(pos..pos + n)
                    .filter(|_| pos + n <= end)
                    .ok_or(DnsError::BadRdata(TYPE_TXT))?;
                parts.push(String::from_utf8_lossy(chunk).into_owned());
                pos += n;
            }
            Ok(RData::Txt(parts))
        }
        _ => Ok(RData::Unknown(packet[start..end].to_vec())),
    }
}

/// Parse one resource record. OPT (41) is accepted leniently and ignored.
fn parse_record(packet: &[u8], pos: &mut usize) -> Result<Option<Record>> {
    let (name, next) = decode_name(packet, *pos)?;
    if next + 10 > packet.len() {
        return Err(DnsError::Truncated("record header"));
    }
    let rtype = be16(packet, next);
    let rd_start = next + 10;
    let rd_end = rd_start + be16(packet, next + 8) as usize;
    if rd_end > packet.len() {
        return Err(DnsError::Truncated("rdata"));
    }
    *pos = rd_end;
    if rtype == TYPE_OPT {
        return Ok(None); // EDNS is not interpreted; skip its rdata wholesale
    }
    let record = Record {
        name,
        rtype,
        class: be16(packet, next + 2),
        ttl: be32(packet, next + 4),
        rdata: parse_rdata(packet, rd_start, rd_end, rtype)?,
    };
    Ok(Some(record))
}

fn parse_records(packet: &[u8], pos: &mut usize, count: u16) -> Result<Vec<Record>> {
    let mut out = Vec::with_capacity(count.min(8) as usize);
    for _ in 0..count {
        if let Some(rec) = parse_record(packet, pos)? {
            out.push(rec);
        }
    }
    Ok(out)
}

/// Parse a full DNS message. OPT records are skipped, not decoded.
pub fn parse(packet: &[u8]) -> Result<Message> {
    let header = Header::parse(packet)?;
    let mut pos = HEADER_LEN;
    let mut questions = Vec::with_capacity(header.qdcount.min(8) as usize);
    for _ in 0..header.qdcount {
        let (name, next) = decode_name(packet, pos)?;
        if next + 4 > packet.len() {
            return Err(DnsError::Truncated("question"));
        }
        let question = Question { name, qtype: be16(packet, next), qclass: be16(packet, next + 2) };
        questions.push(question);
        pos = next + 4;
    }
    let answers = parse_records(packet, &mut pos, header.ancount)?;
    let authority = parse_records(packet, &mut pos, header.nscount)?;
    let additional = parse_records(packet, &mut pos, header.arcount)?;
    Ok(Message { header, questions, answers, authority, additional })
}
