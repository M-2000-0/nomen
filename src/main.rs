//! `nomen` — a minimal DNS stub resolver: one UDP query, zone-file-ish answer.
//! Network access happens only here, never in the test suite.

use nomen::wire::type_name;
use nomen::{build_query, parse, QType};
use std::error::Error;
use std::net::UdpSocket;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const USAGE: &str =
    "usage: nomen <name> [--type A|AAAA|CNAME|NS|TXT] [--server 8.8.8.8:53] [--timeout SECS]";

struct Args {
    name: String,
    qtype: QType,
    server: String,
    timeout: Duration,
}

fn parse_args<I: Iterator<Item = String>>(mut argv: I) -> Result<Args, String> {
    let mut name = None;
    let mut qtype = QType::A;
    let mut server = "8.8.8.8:53".to_string();
    let mut timeout = Duration::from_secs(3);
    while let Some(arg) = argv.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        match flag.as_str() {
            "--type" | "-t" => {
                let v = inline.or_else(|| argv.next()).ok_or("--type needs a value")?;
                qtype = QType::parse(&v).ok_or_else(|| format!("unknown type: {v}"))?;
            }
            "--server" | "-s" => {
                let mut v = inline.or_else(|| argv.next()).ok_or("--server needs a value")?;
                if !v.contains(':') {
                    v.push_str(":53");
                }
                server = v;
            }
            "--timeout" => {
                let v = inline.or_else(|| argv.next()).ok_or("--timeout needs a value")?;
                let secs = v.parse::<f64>().map_err(|_| format!("bad timeout: {v}"))?;
                timeout = Duration::from_secs_f64(secs.max(0.1));
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            f if f.starts_with('-') && f.len() > 1 => return Err(format!("unknown flag: {f}")),
            _ => {
                if name.is_some() {
                    return Err(format!("unexpected argument: {arg}"));
                }
                name = Some(arg);
            }
        }
    }
    Ok(Args { name: name.ok_or(USAGE)?, qtype, server, timeout })
}

fn random_id() -> u16 {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    (nanos as u16) ^ (std::process::id() as u16)
}

fn run() -> Result<(), Box<dyn Error>> {
    let args = parse_args(std::env::args().skip(1))?;
    let id = random_id();
    let query = build_query(id, &args.name, args.qtype)?;

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(args.timeout))?;
    socket.send_to(&query, &args.server)?;
    let mut buf = [0u8; 4096];
    let (n, peer) = socket.recv_from(&mut buf)?;

    let msg = parse(&buf[..n])?;
    if msg.header.id != id {
        return Err(format!("reply id {:#06x} != query id {:#06x}", msg.header.id, id).into());
    }
    println!(";; nomen {} {} via {} (reply from {peer})", args.name, type_name(args.qtype.code()), args.server);
    println!(";; rcode {} ({}), {} answer(s)", msg.header.rcode(), msg.header.rcode_text(), msg.answers.len());
    if msg.header.is_truncated() {
        println!(";; warning: TC bit set, answer is truncated (retry over TCP)");
    }
    for q in &msg.questions {
        let qname = if q.name.is_empty() { "." } else { &q.name };
        println!(";QUESTION\t{qname}\tIN\t{}", type_name(q.qtype));
    }
    for r in &msg.answers {
        println!("{r}");
    }
    if msg.answers.is_empty() {
        if msg.is_nxdomain() {
            println!(";; NXDOMAIN: the queried name does not exist");
        } else {
            println!(";; no answers");
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nomen: {e}");
            ExitCode::FAILURE
        }
    }
}
