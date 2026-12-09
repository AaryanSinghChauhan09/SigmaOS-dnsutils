//! sigmaos-dnsutils — DNS resolver toolkit.
//!
//! Real DNS wire-protocol client (RFC 1035) over UDP: builds queries,
//! parses responses including compressed names, and formats records for
//! dig/host/nslookup frontends. No external dependencies.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

// ---------------- types ----------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QType {
    A,
    NS,
    CNAME,
    SOA,
    PTR,
    MX,
    TXT,
    AAAA,
    SRV,
    ANY,
    Other(u16),
}

impl QType {
    pub fn code(self) -> u16 {
        match self {
            QType::A => 1,
            QType::NS => 2,
            QType::CNAME => 5,
            QType::SOA => 6,
            QType::PTR => 12,
            QType::MX => 15,
            QType::TXT => 16,
            QType::AAAA => 28,
            QType::SRV => 33,
            QType::ANY => 255,
            QType::Other(c) => c,
        }
    }
    pub fn from_code(c: u16) -> Self {
        match c {
            1 => QType::A,
            2 => QType::NS,
            5 => QType::CNAME,
            6 => QType::SOA,
            12 => QType::PTR,
            15 => QType::MX,
            16 => QType::TXT,
            28 => QType::AAAA,
            33 => QType::SRV,
            255 => QType::ANY,
            c => QType::Other(c),
        }
    }
    pub fn from_name(s: &str) -> Option<Self> {
        Some(match s.to_ascii_uppercase().as_str() {
            "A" => QType::A,
            "NS" => QType::NS,
            "CNAME" => QType::CNAME,
            "SOA" => QType::SOA,
            "PTR" => QType::PTR,
            "MX" => QType::MX,
            "TXT" => QType::TXT,
            "AAAA" => QType::AAAA,
            "SRV" => QType::SRV,
            "ANY" => QType::ANY,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            QType::A => "A",
            QType::NS => "NS",
            QType::CNAME => "CNAME",
            QType::SOA => "SOA",
            QType::PTR => "PTR",
            QType::MX => "MX",
            QType::TXT => "TXT",
            QType::AAAA => "AAAA",
            QType::SRV => "SRV",
            QType::ANY => "ANY",
            QType::Other(_) => "TYPE",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Question {
    pub name: String,
    pub qtype: QType,
}

#[derive(Debug, Clone)]
pub enum Record {
    A {
        name: String,
        ttl: u32,
        addr: Ipv4Addr,
    },
    Aaaa {
        name: String,
        ttl: u32,
        addr: Ipv6Addr,
    },
    Cname {
        name: String,
        ttl: u32,
        target: String,
    },
    Ns {
        name: String,
        ttl: u32,
        target: String,
    },
    Ptr {
        name: String,
        ttl: u32,
        target: String,
    },
    Mx {
        name: String,
        ttl: u32,
        pref: u16,
        target: String,
    },
    Txt {
        name: String,
        ttl: u32,
        text: String,
    },
    Soa {
        name: String,
        ttl: u32,
        mname: String,
        rname: String,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Srv {
        name: String,
        ttl: u32,
        prio: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Opt,
    Other {
        name: String,
        ttl: u32,
        rtype: u16,
        rdata: Vec<u8>,
    },
}

#[derive(Debug)]
pub struct Response {
    pub id: u16,
    /// Raw header flags (QR/AA/TC/RD/RA/Z/AD/CD) for faithful dig output.
    pub flags: u16,
    pub rcode: u8,
    pub authoritative: bool,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

#[derive(Debug)]
pub enum DnsError {
    Io(io::Error),
    Parse(String),
    NoNameserver,
    Timeout,
    Rcode(u8),
}
impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsError::Io(e) => write!(f, "{e}"),
            DnsError::Parse(m) => write!(f, "bad DNS message: {m}"),
            DnsError::NoNameserver => write!(f, "no nameserver in /etc/resolv.conf"),
            DnsError::Timeout => write!(f, "query timed out"),
            DnsError::Rcode(c) => write!(f, "DNS rcode {c}"),
        }
    }
}
impl std::error::Error for DnsError {}
impl From<io::Error> for DnsError {
    fn from(e: io::Error) -> Self {
        DnsError::Io(e)
    }
}

// ---------------- wire encode/decode ----------------

fn put_name(out: &mut Vec<u8>, name: &str) {
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

struct Reader<'a> {
    buf: &'a [u8],
    /// Full message buffer for resolving compression pointers (may differ
    /// from `buf` when reading inside rdata).
    base: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn u16(&mut self) -> Result<u16, DnsError> {
        if self.pos + 2 > self.buf.len() {
            return Err(DnsError::Parse("truncated".into()));
        }
        let v = u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }
    fn u32(&mut self) -> Result<u32, DnsError> {
        if self.pos + 4 > self.buf.len() {
            return Err(DnsError::Parse("truncated".into()));
        }
        let v = u32::from_be_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], DnsError> {
        if self.pos + n > self.buf.len() {
            return Err(DnsError::Parse("truncated".into()));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    /// Read a possibly-compressed domain name.
    fn name(&mut self) -> Result<String, DnsError> {
        let mut out = String::new();
        let mut jumped = false;
        let mut end_pos = self.pos;
        let mut hops = 0;
        loop {
            hops += 1;
            if hops > 128 {
                return Err(DnsError::Parse("name loop".into()));
            }
            let len = *self.take(1)?.first().unwrap() as usize;
            if len & 0xC0 == 0xC0 {
                // pointer: two bytes total, high bits mark offset into the
                // full message — switch context to the base buffer
                let second = *self.take(1)?.first().unwrap() as usize;
                let ptr = ((len & 0x3F) << 8) | second;
                if !jumped {
                    end_pos = self.pos;
                    jumped = true;
                }
                self.buf = self.base;
                self.pos = ptr;
                continue;
            }
            if len == 0 {
                if !jumped {
                    end_pos = self.pos;
                }
                break;
            }
            if len > 63 {
                return Err(DnsError::Parse("bad label".into()));
            }
            let label = self.take(len)?;
            let s = std::str::from_utf8(label)
                .map_err(|_| DnsError::Parse("bad utf8 in name".into()))?;
            if !out.is_empty() {
                out.push('.');
            }
            out.push_str(s);
        }
        if jumped {
            self.pos = end_pos;
        }
        if out.is_empty() {
            out.push('.');
        }
        Ok(out)
    }
}

fn build_query(id: u16, q: &Question) -> Vec<u8> {
    let mut m = Vec::with_capacity(512);
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    m.extend_from_slice(&1u16.to_be_bytes()); // QD
    m.extend_from_slice(&[0; 6]); // AN NS AR
    put_name(&mut m, &q.name);
    m.extend_from_slice(&q.qtype.code().to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes()); // IN
    m
}

fn read_question(r: &mut Reader) -> Result<Question, DnsError> {
    let name = r.name()?;
    let qt = QType::from_code(r.u16()?);
    let _class = r.u16()?;
    Ok(Question { name, qtype: qt })
}

fn read_record(r: &mut Reader, msg: &[u8]) -> Result<Record, DnsError> {
    let name = r.name()?;
    let rtype = r.u16()?;
    let _class = r.u16()?;
    let ttl = r.u32()?;
    let rdlen = r.u16()? as usize;
    let rdata = r.take(rdlen)?;
    let qt = QType::from_code(rtype);
    let rec = match qt {
        QType::A if rdlen == 4 => Record::A {
            name,
            ttl,
            addr: Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]),
        },
        QType::AAAA if rdlen == 16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(rdata);
            Record::Aaaa {
                name,
                ttl,
                addr: Ipv6Addr::from(b),
            }
        }
        QType::CNAME | QType::NS | QType::PTR => {
            let mut sub = Reader {
                buf: rdata,
                base: msg,
                pos: 0,
            };
            // names in rdata may use compression pointers into the whole
            // message — approximate by parsing within rdata only.
            let target = sub.name().unwrap_or_default();
            match qt {
                QType::CNAME => Record::Cname { name, ttl, target },
                QType::NS => Record::Ns { name, ttl, target },
                _ => Record::Ptr { name, ttl, target },
            }
        }
        QType::MX if rdlen >= 3 => {
            let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
            let mut sub = Reader {
                buf: rdata,
                base: msg,
                pos: 2,
            };
            let target = sub.name().unwrap_or_default();
            Record::Mx {
                name,
                ttl,
                pref,
                target,
            }
        }
        QType::TXT => {
            // one or more <len><bytes> character-strings
            let mut text = String::new();
            let mut i = 0;
            while i < rdata.len() {
                let n = rdata[i] as usize;
                i += 1;
                let end = (i + n).min(rdata.len());
                if let Ok(s) = std::str::from_utf8(&rdata[i..end]) {
                    text.push_str(s);
                }
                i = end;
            }
            Record::Txt { name, ttl, text }
        }
        QType::SOA if rdlen >= 20 => {
            let mut sub = Reader {
                buf: rdata,
                base: msg,
                pos: 0,
            };
            let mname = sub.name().unwrap_or_default();
            let rname = sub.name().unwrap_or_default();
            let serial = sub.u32().unwrap_or(0);
            let refresh = sub.u32().unwrap_or(0);
            let retry = sub.u32().unwrap_or(0);
            let expire = sub.u32().unwrap_or(0);
            let minimum = sub.u32().unwrap_or(0);
            Record::Soa {
                name,
                ttl,
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            }
        }
        QType::SRV if rdlen >= 7 => {
            let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
            let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
            let port = u16::from_be_bytes([rdata[4], rdata[5]]);
            let mut sub = Reader {
                buf: rdata,
                base: msg,
                pos: 6,
            };
            let target = sub.name().unwrap_or_default();
            Record::Srv {
                name,
                ttl,
                prio,
                weight,
                port,
                target,
            }
        }
        QType::Other(41) => Record::Opt,
        _ => Record::Other {
            name,
            ttl,
            rtype,
            rdata: rdata.to_vec(),
        },
    };
    Ok(rec)
}

pub fn parse_response(buf: &[u8]) -> Result<Response, DnsError> {
    let mut r = Reader {
        buf,
        base: buf,
        pos: 0,
    };
    let id = r.u16()?;
    let flags = r.u16()?;
    let qd = r.u16()?;
    let an = r.u16()?;
    let ns = r.u16()?;
    let ar = r.u16()?;
    let mut questions = Vec::with_capacity(qd as usize);
    for _ in 0..qd {
        questions.push(read_question(&mut r)?);
    }
    let mut answers = Vec::with_capacity(an as usize);
    for _ in 0..an {
        answers.push(read_record(&mut r, buf)?);
    }
    let mut authorities = Vec::with_capacity(ns as usize);
    for _ in 0..ns {
        authorities.push(read_record(&mut r, buf)?);
    }
    let mut additionals = Vec::with_capacity(ar as usize);
    for _ in 0..ar {
        additionals.push(read_record(&mut r, buf)?);
    }
    Ok(Response {
        id,
        flags,
        rcode: (flags & 0xF) as u8,
        authoritative: flags & 0x0400 != 0,
        questions,
        answers,
        authorities,
        additionals,
    })
}

// ---------------- resolver ----------------

/// Nameservers from /etc/resolv.conf (fallback: systemd stub 127.0.0.53).
pub fn nameservers() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let l = line.trim();
            if let Some(rest) = l.strip_prefix("nameserver") {
                if let Ok(ip) = rest.trim().parse::<std::net::IpAddr>() {
                    out.push(SocketAddr::new(ip, 53));
                }
            }
        }
    }
    if out.is_empty() {
        out.push("127.0.0.53:53".parse().unwrap());
    }
    out
}

/// Resolve `name` to socket address(es). `reverse` queries PTR under
/// in-addr.arpa/ip6.arpa.
pub fn resolve(name: &str, qtype: QType, server: Option<SocketAddr>) -> Result<Response, DnsError> {
    let servers = match server {
        Some(s) => vec![s],
        None => nameservers(),
    };
    if servers.is_empty() {
        return Err(DnsError::NoNameserver);
    }
    let qname = if qtype == QType::PTR {
        reverse_name(name)
    } else {
        name.trim_end_matches('.').to_string()
    };
    let query = Question { name: qname, qtype };
    let wire = build_query(0x1234, &query);
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut last_err = DnsError::Timeout;
    'servers: for srv in servers {
        if sock.send_to(&wire, srv).is_err() {
            continue;
        }
        let mut buf = [0u8; 4096];
        // skip stray datagrams: only accept a response that answers our
        // query id, has QR set, and actually came from the server asked
        for _ in 0..8 {
            match sock.recv_from(&mut buf) {
                Ok((n, src)) => {
                    if src != srv {
                        continue;
                    }
                    let resp = match parse_response(&buf[..n]) {
                        Ok(r) => r,
                        Err(_) => continue,
                    };
                    if resp.id != 0x1234 || resp.flags & 0x8000 == 0 {
                        continue;
                    }
                    if resp.rcode != 0 {
                        return Err(DnsError::Rcode(resp.rcode));
                    }
                    return Ok(resp);
                }
                Err(e) => {
                    last_err = match e.kind() {
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => DnsError::Timeout,
                        _ => DnsError::Io(e),
                    };
                    continue 'servers;
                }
            }
        }
    }
    Err(last_err)
}

/// "1.2.3.4" -> "4.3.2.1.in-addr.arpa"; IPv6 -> nibbles.ip6.arpa.
pub fn reverse_name(addr: &str) -> String {
    if let Ok(v4) = addr.parse::<Ipv4Addr>() {
        let o = v4.octets();
        return format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    }
    if let Ok(v6) = addr.parse::<Ipv6Addr>() {
        let s = v6.segments();
        // ip6.arpa lists the 32 nibbles of the address in reverse order
        let mut nibbles = Vec::with_capacity(32);
        for seg in s {
            for shift in (0..4).rev() {
                nibbles.push((seg >> (shift * 4)) & 0xF);
            }
        }
        let mut out = String::new();
        for d in nibbles.iter().rev() {
            out.push_str(&format!("{d:x}."));
        }
        out.push_str("ip6.arpa");
        return out;
    }
    addr.to_string()
}

/// Convenience: resolve a hostname to IPv4/IPv6 strings (A+AAAA).
pub fn lookup(name: &str) -> Result<Vec<String>, DnsError> {
    let mut out = Vec::new();
    if let Ok(r) = resolve(name, QType::A, None) {
        for rec in &r.answers {
            if let Record::A { addr, .. } = rec {
                out.push(addr.to_string());
            }
        }
    }
    if let Ok(r) = resolve(name, QType::AAAA, None) {
        for rec in &r.answers {
            if let Record::Aaaa { addr, .. } = rec {
                out.push(addr.to_string());
            }
        }
    }
    Ok(out)
}

// ---------------- formatting ----------------

pub fn rcode_name(c: u8) -> &'static str {
    match c {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "UNKNOWN",
    }
}

impl Record {
    /// dig-style answer line: "name. TTL IN TYPE rdata"
    pub fn dig_line(&self) -> String {
        match self {
            Record::A { name, ttl, addr } => {
                format!("{name}. {ttl} IN A {addr}")
            }
            Record::Aaaa { name, ttl, addr } => {
                format!("{name}. {ttl} IN AAAA {addr}")
            }
            Record::Cname { name, ttl, target } => {
                format!("{name}. {ttl} IN CNAME {target}.")
            }
            Record::Ns { name, ttl, target } => {
                format!("{name}. {ttl} IN NS {target}.")
            }
            Record::Ptr { name, ttl, target } => {
                format!("{name}. {ttl} IN PTR {target}.")
            }
            Record::Mx { name, ttl, pref, target } => {
                format!("{name}. {ttl} IN MX {pref} {target}.")
            }
            Record::Txt { name, ttl, text } => {
                format!("{name}. {ttl} IN TXT \"{text}\"")
            }
            Record::Soa {
                name,
                ttl,
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => format!(
                "{name}. {ttl} IN SOA {mname}. {rname}. {serial} {refresh} {retry} {expire} {minimum}"
            ),
            Record::Srv {
                name,
                ttl,
                prio,
                weight,
                port,
                target,
            } => format!("{name}. {ttl} IN SRV {prio} {weight} {port} {target}."),
            Record::Opt => String::new(),
            Record::Other {
                name,
                ttl,
                rtype,
                rdata,
            } => format!(
                "{name}. {ttl} IN TYPE{rtype} \\# {} {}",
                rdata.len(),
                rdata.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ),
        }
    }
}

/// dig-style section printout.
pub fn dig_output(resp: &Response, server: &SocketAddr, qname: &str, qt: QType) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "; <<>> DiG SigmaOS-dnsutils <<>> {qname} {qt_name}\n",
        qt_name = qt.name(),
    ));
    s.push_str(&format!(
        ";; global options: +cmd\n;; Got answer from {server} ({})\n",
        server.ip()
    ));
    s.push_str(&format!(
        ";; ->>HEADER<<- opcode: QUERY, status: {}, id: {}\n",
        rcode_name(resp.rcode),
        resp.id
    ));
    // dig-style flag rendering from the raw header bits
    const FLAG_BITS: &[(u16, &str)] = &[
        (0x8000, "qr"),
        (0x0400, "aa"),
        (0x0200, "tc"),
        (0x0100, "rd"),
        (0x0080, "ra"),
        (0x0040, "z"),
        (0x0020, "ad"),
        (0x0010, "cd"),
    ];
    let flags: Vec<&str> = FLAG_BITS
        .iter()
        .filter(|(b, _)| resp.flags & b != 0)
        .map(|(_, n)| *n)
        .collect();
    s.push_str(&format!(
        ";; flags: {}; QUERY: 1, ANSWER: {}, AUTHORITY: {}, ADDITIONAL: {}\n\n",
        flags.join(" "),
        resp.answers.len(),
        resp.authorities.len(),
        resp.additionals.len()
            - resp
                .additionals
                .iter()
                .filter(|r| matches!(r, Record::Opt))
                .count(),
    ));
    if let Some(q) = resp.questions.first() {
        s.push_str(&format!(
            ";; QUESTION SECTION:\n;{qname}.\tIN\t{}\n\n",
            q.qtype.name()
        ));
    }
    if !resp.answers.is_empty() {
        s.push_str(";; ANSWER SECTION:\n");
        for r in &resp.answers {
            let line = r.dig_line();
            if !line.is_empty() {
                s.push_str(&line);
                s.push('\n');
            }
        }
        s.push('\n');
    }
    if !resp.authorities.is_empty() {
        s.push_str(";; AUTHORITY SECTION:\n");
        for r in &resp.authorities {
            let line = r.dig_line();
            if !line.is_empty() {
                s.push_str(&line);
                s.push('\n');
            }
        }
        s.push('\n');
    }
    s
}
