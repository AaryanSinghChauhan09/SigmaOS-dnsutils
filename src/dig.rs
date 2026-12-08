//! dig — DNS lookup tool (dig-style output).

use sigmaos_dnsutils::{dig_output, nameservers, resolve, DnsError, QType};
use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;

fn usage() -> ! {
    eprintln!("usage: dig [@server] [-t TYPE] name\n       dig -x ADDRESS");
    std::process::exit(2);
}

fn main() -> ExitCode {
    let mut server: Option<SocketAddr> = None;
    let mut qtype = QType::A;
    let mut reverse = false;
    let mut name: Option<String> = None;
    let mut args = env::args().skip(1).peekable();
    while let Some(a) = args.next() {
        if let Some(s) = a.strip_prefix('@') {
            server = s.parse().ok().or_else(|| format!("{s}:53").parse().ok());
            if server.is_none() {
                eprintln!("dig: bad server '{s}'");
                return ExitCode::FAILURE;
            }
        } else if a == "-t" || a == "-q" {
            let t = args.next().unwrap_or_else(|| usage());
            qtype = QType::from_name(&t).unwrap_or_else(|| {
                eprintln!("dig: unknown type '{t}'");
                usage();
            });
        } else if let Some(t) = a.strip_prefix("-t") {
            qtype = QType::from_name(t).unwrap_or_else(|| usage());
        } else if a == "-x" {
            reverse = true;
            name = args.next();
        } else if a.starts_with('-') && a.len() > 1 {
            eprintln!("dig: unknown option {a}");
            usage();
        } else {
            name = Some(a);
        }
    }
    let name = match name {
        Some(n) => n,
        None => usage(),
    };
    let qt = if reverse { QType::PTR } else { qtype };
    let srv = server.unwrap_or_else(|| nameservers()[0]);
    match resolve(&name, qt, server) {
        Ok(resp) => {
            print!("{}", dig_output(&resp, &srv, &name, qt));
            if resp.rcode != 0 {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(DnsError::Rcode(c)) => {
            eprintln!("dig: DNS rcode {}", sigmaos_dnsutils::rcode_name(c));
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("dig: {e}");
            ExitCode::FAILURE
        }
    }
}
