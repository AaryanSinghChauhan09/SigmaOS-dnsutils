use sigmaos_dnsutils::*;

#[test]
fn qtype_codes() {
    assert_eq!(QType::A.code(), 1);
    assert_eq!(QType::AAAA.code(), 28);
    assert_eq!(QType::from_code(15), QType::MX);
    assert_eq!(QType::from_name("mx"), Some(QType::MX));
}

#[test]
fn reverse_names() {
    assert_eq!(reverse_name("8.8.8.8"), "8.8.8.8.in-addr.arpa");
    assert_eq!(reverse_name("1.0.0.127"), "127.0.0.1.in-addr.arpa");
    assert!(reverse_name("::1").ends_with("ip6.arpa"));
    // ip6.arpa requires the 32 nibbles in fully reversed order
    assert_eq!(
        reverse_name("2001:db8::1"),
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
    );
}

#[test]
fn parse_known_response() {
    let mut m = Vec::new();
    m.extend_from_slice(&0x1234u16.to_be_bytes());
    m.extend_from_slice(&0x8180u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    for l in ["example", "com"] {
        m.push(l.len() as u8);
        m.extend_from_slice(l.as_bytes());
    }
    m.push(0);
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&[0xC0, 0x0C]);
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&300u32.to_be_bytes());
    m.extend_from_slice(&4u16.to_be_bytes());
    m.extend_from_slice(&[93, 184, 216, 34]);
    let r = parse_response(&m).expect("parse");
    assert_eq!(r.flags, 0x8180);
    assert_eq!(r.answers.len(), 1);
    match &r.answers[0] {
        Record::A { addr, ttl, .. } => {
            assert_eq!(addr.to_string(), "93.184.216.34");
            assert_eq!(*ttl, 300);
        }
        other => panic!("expected A, got {other:?}"),
    }
}

#[test]
fn dig_line_format() {
    let r = Record::A {
        name: "example.com".into(),
        ttl: 300,
        addr: "1.2.3.4".parse().unwrap(),
    };
    assert_eq!(r.dig_line(), "example.com. 300 IN A 1.2.3.4");
}

#[test]
fn nameserver_list_nonempty() {
    assert!(!nameservers().is_empty());
}
