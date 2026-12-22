//! Build a signature database and sidecar manifest from a text file of
//! SHA-256 hashes.
//!
//! Usage: `aegis-sigbuild <hashes.txt> <database.db> <manifest>`
//!
//! Development tool only: it imports hashes with a fixed severity/confidence
//! and is not part of the product detection path.

use std::env;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: aegis-sigbuild <hashes.txt> <database.db> <manifest>");
        return ExitCode::from(2);
    }

    let file = match File::open(&args[1]) {
        Ok(file) => file,
        Err(error) => {
            eprintln!("cannot open {}: {error}", args[1]);
            return ExitCode::FAILURE;
        }
    };

    match aegis_signatures::devtool::build_database_from_hash_list(
        BufReader::new(file),
        Path::new(&args[2]),
        Path::new(&args[3]),
    ) {
        Ok(count) => {
            println!("wrote {count} signature(s) to {}", args[2]);
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
