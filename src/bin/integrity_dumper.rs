#![allow(dead_code)]

#[path = "../integrity.rs"]
mod integrity;

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

fn print_usage() {
    println!("Usage: drag the decrypted Roblox exe onto Integritydumper.exe");
    println!("       Integritydumper.exe <path-to-decrypted-exe-or-RobloxPlayerBeta.dll> [--no-stock] [--no-pause]");
    println!();
    println!("Options:");
    println!("  --no-stock   Do not recover NOP-resolved static checks from an installed matching stock DLL");
    println!("  --no-pause   Do not wait for Enter before exiting");
}

fn pause() {
    print!("\nPress Enter to exit...");
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut input: Option<String> = None;
    let mut no_stock = false;
    let mut no_pause = false;
    for arg in args.iter().skip(1) {
        if arg == "--no-stock" {
            no_stock = true;
        } else if arg == "--no-pause" {
            no_pause = true;
        } else if arg == "-h" || arg == "--help" || arg == "/?" {
            print_usage();
            return;
        } else if input.is_none() {
            input = Some(arg.clone());
        }
    }

    let Some(input) = input else {
        print_usage();
        if !no_pause && io::stdin().is_terminal() {
            pause();
        }
        std::process::exit(1);
    };

    let interactive = io::stdin().is_terminal() && io::stdout().is_terminal();
    let input_path = Path::new(&input);
    println!("Orion Integritydumper");
    println!("=======================");
    println!("Input: {}", input_path.display());
    println!();

    let payload = match integrity::extract_payload(input_path) {
        Ok(v) => v,
        Err(e) => {
            println!("[!] Failed to read payload: {}", e);
            if !no_pause && interactive {
                pause();
            }
            std::process::exit(1);
        }
    };

    println!(
        "[+] Payload: {} ({} bytes, base RVA 0x{:X})",
        payload.origin,
        payload.bytes.len(),
        payload.base_rva
    );
    let mut result = integrity::scan_payload(&payload.bytes, payload.base_rva);
    println!("[+] Embedded dump scan: {} patches", result.total());
    let (stock_path, recovered) =
        integrity::recover_stock(input_path, &mut result, no_stock, |line| {
            println!("{}", line)
        });

    println!();
    println!("Patch summary:");
    for (name, count) in result.category_rows() {
        println!("  {}: {}", name, count);
    }
    println!("  TOTAL: {}", result.total());
    println!();

    let out_dir: PathBuf = match input_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::env::current_dir().unwrap_or_default(),
    };
    let ok = match integrity::write_artifacts(
        &out_dir,
        input_path,
        "",
        0.0,
        "",
        false,
        &payload,
        &result,
        stock_path.as_deref(),
        recovered,
    ) {
        Ok((hpp, txt)) => {
            println!("[+] Wrote {}", hpp.display());
            println!("[+] Wrote {}", txt.display());
            true
        }
        Err(e) => {
            println!("[!] {}", e);
            false
        }
    };

    if !no_pause && interactive {
        pause();
    }
    if !ok {
        std::process::exit(1);
    }
}
