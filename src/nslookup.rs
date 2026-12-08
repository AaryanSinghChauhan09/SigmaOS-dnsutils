//! nslookup — interactive-style DNS query (batch mode).

use sigmaos_dnsutils::{lookup, resolve, DnsError, QType};
use std::env;
use std::io::{self, BufRead, Write};
use std::process::ExitCode;

fn server_line() -> String {
    let ns = sigmaos_dnsutils::nameservers();
    format!(
        "Server:\t{}",
        ns.first()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "?".into())
    )
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut qtype = QType::A;
    let mut name: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-type=" | "-t" => {
                i += 1;
                if let Some(t) = args.get(i) {
                    qtype = QType::from_name(t).unwrap_or(qtype);
                }
            }
            "-query=" => {
                i += 1;
                if let Some(t) = args.get(i) {
                    qtype = QType::from_name(t).unwrap_or(qtype);
                }
            }
            s if s.starts_with("-type=") => {
                qtype = QType::from_name(&s[6..]).unwrap_or(qtype);
            }
            s if s.starts_with('-') => {}
            s => {
                if name.is_none() {
                    name = Some(s.to_string());
                }
            }
        }
        i += 1;
    }
    println!("> {}", sigmaos_dnsutils::nameservers()[0]);
    if let Some(n) = name {
        return query(&n, qtype);
    }
    // interactive-ish REPL on stdin
    let stdin = io::stdin();
    let mut qt = qtype;
    for line in stdin.lock().lines() {
        let l = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let t = l.trim();
        if t.is_empty() || t == "exit" || t == "quit" {
            break;
        }
        if let Some(rest) = t.strip_prefix("set type=") {
            qt = QType::from_name(rest.trim()).unwrap_or(qt);
            println!(";; type set to {}", qt.name());
            continue;
        }
        if t.strip_prefix("server ").is_some() {
            println!("server change not supported in batch mode");
            continue;
        }
        let _ = query(t, qt);
        io::stdout().flush().ok();
    }
    ExitCode::SUCCESS
}

fn query(name: &str, qt: QType) -> ExitCode {
    println!("{}", server_line());
    println!("Address:\t{}", sigmaos_dnsutils::nameservers()[0]);
    if matches!(qt, QType::A | QType::AAAA | QType::ANY)
        && !name.parse::<std::net::IpAddr>().is_ok()
    {
        if let Ok(addrs) = lookup(name) {
            if !addrs.is_empty() {
                for a in &addrs {
                    println!("Name:\t{name}");
                    println!("Address: {a}");
                }
                return ExitCode::SUCCESS;
            }
        }
    }
    match resolve(name, qt, None) {
        Ok(resp) => {
            let mut found = false;
            for r in &resp.answers {
                let line = r.dig_line();
                if line.is_empty() {
                    continue;
                }
                found = true;
                // nslookup style: name line then indented rdata
                let parts: Vec<&str> = line.splitn(5, ' ').collect();
                if parts.len() == 5 {
                    println!("Name:\t{}", parts[0].trim_end_matches('.'));
                    println!("{} {}", parts[3], parts[4]);
                } else {
                    println!("{line}");
                }
            }
            if !found {
                println!("** server can't find {name}: NXDOMAIN");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(DnsError::Rcode(3)) => {
            println!("** server can't find {name}: NXDOMAIN");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("nslookup: {e}");
            ExitCode::FAILURE
        }
    }
}
