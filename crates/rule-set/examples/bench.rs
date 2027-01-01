//! Times parse + entry lookup on a real v2ray file.
//!
//! Usage: `cargo run --release -p rule-set --example bench -- <geoip|geosite> <path> [code]`
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let kind = args.get(1).map(String::as_str).unwrap_or("geoip");
    let path = args.get(2).cloned().unwrap_or_else(|| {
        eprintln!("usage: bench <geoip|geosite> <path> [code]");
        std::process::exit(2);
    });
    let code = args.get(3).cloned().unwrap_or_else(|| "ir".to_string());
    let bytes = std::fs::read(&path).expect("read");
    let t0 = Instant::now();
    match kind {
        "geoip" => {
            let set = rule_set::parse_geoip(&bytes).expect("parse");
            let parse = t0.elapsed();
            let ranges = set.get(&code);
            println!(
                "geoip {path}: {} entries, parse+merge {:?}, code {code:?} -> {} ranges",
                set.len(),
                parse,
                ranges.map(|r| r.len()).unwrap_or(0)
            );
            if let Some(r) = ranges {
                let t1 = Instant::now();
                for i in 0..10_000u32 {
                    let ip = std::net::Ipv4Addr::from(0x0500_0000u32.wrapping_add(i * 7919));
                    std::hint::black_box(r.contains(ip.into()));
                }
                println!("  10k lookups: {:?}", t1.elapsed());
            }
        }
        "geosite" => {
            let set = rule_set::parse_geosite(&bytes).expect("parse");
            let parse = t0.elapsed();
            let domains = set.get(&code);
            println!(
                "geosite {path}: {} entries, parse {:?}, code {code:?} -> {} domain entries",
                set.len(),
                parse,
                domains.map(|d| d.len()).unwrap_or(0)
            );
            if let Some(d) = domains {
                let t1 = Instant::now();
                for i in 0..10_000u32 {
                    std::hint::black_box(d.contains(&format!("host{i}.example.org")));
                }
                println!("  10k lookups: {:?}", t1.elapsed());
            }
        }
        other => {
            eprintln!("unknown kind {other}");
            std::process::exit(2);
        }
    }
}
