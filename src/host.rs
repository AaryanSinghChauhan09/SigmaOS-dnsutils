//! host — simplified DNS lookup (host(1)-style output).

use sigmaos_dnsutils::{lookup, resolve, QType};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        eprintln!("usage: host [-t TYPE] NAME\n       host -x ADDRESS");
        return ExitCode::from(2);
    }
    let mut qtype = QType::A;
    let mut reverse = false;
    let mut name = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-t" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("host: -t needs an argument");
                    return ExitCode::FAILURE;
                }
                qtype = QType::from_name(&args[i]).unwrap_or_else(|| {
                    eprintln!("host: unknown type '{}'", args[i]);
                    std::process::exit(2);
                });
            }
            "-x" => {
                reverse = true;
                i += 1;
                name = args.get(i).cloned();
            }
            s if s.starts_with('-') => {
                eprintln!("host: unknown option {s}");
                return ExitCode::from(2);
            }
            s => name = Some(s.to_string()),
        }
        i += 1;
    }
    let name = match name {
        Some(n) => n,
        None => {
            eprintln!("host: no name given");
            return ExitCode::from(2);
        }
    };
    let qt = if reverse { QType::PTR } else { qtype };
    if !reverse && matches!(qt, QType::A | QType::AAAA | QType::ANY) {
        match lookup(&name) {
            Ok(addrs) if !addrs.is_empty() => {
                for a in addrs {
                    println!("{name} has address {a}");
                }
                return ExitCode::SUCCESS;
            }
            _ => {}
        }
    }
    match resolve(&name, qt, None) {
        Ok(resp) => {
            let mut found = false;
            for r in &resp.answers {
                let line = r.dig_line();
                if !line.is_empty() {
                    found = true;
                    // host-style: strip the "name. TTL IN TYPE" prefix
                    if let Some(rest) = line.splitn(5, ' ').nth(4) {
                        println!("{} {}", name, rest);
                    } else {
                        println!("{line}");
                    }
                }
            }
            if !found {
                println!("Host {name} not found: 3(NXDOMAIN)");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("host: {e}");
            ExitCode::FAILURE
        }
    }
}
