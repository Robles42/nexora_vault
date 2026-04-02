mod crypto;
mod auth;

use clap::{Parser, Subcommand};
use std::fs;
use std::io::{self, Write};
use crate::crypto::SecureData;

#[derive(Parser)]
#[command(name = "NexoraVault")]
#[command(about = "Cifrado Zero-Trust de grado militar en Rust", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Cifra y guarda un nuevo secreto
    Store {
        #[arg(short, long)]
        name: String,
    },
    /// Recupera y descifra un secreto existente
    Retrieve {
        #[arg(short, long)]
        name: String,
    },
}

fn get_password() -> SecureData {
    print!("🔑 Ingrese Master Password: ");
    io::stdout().flush().unwrap();
    let mut pw = String::new();
    io::stdin().read_line(&mut pw).unwrap();
    SecureData::new(pw.trim().as_bytes().to_vec())
}

fn main() {
    let cli = Cli::parse();

    match &cli.command {
        Commands::Store { name } => {
            let master_key = get_password();
            print!("📝 Texto para proteger en '{}': ", name);
            io::stdout().flush().unwrap();
            let mut secret = String::new();
            io::stdin().read_line(&mut secret).unwrap();

            let encrypted = crypto::encrypt(secret.trim().as_bytes(), &master_key.data);
            fs::write(format!("{}.nvlt", name), &encrypted).unwrap();
            println!("\n✅ [ÉXITO] Secreto guardado en '{}.nvlt'", name);
        }
        Commands::Retrieve { name } => {
            let master_key = get_password();
            let file_path = format!("{}.nvlt", name);
            
            if let Ok(file_data) = fs::read(&file_path) {
                match crypto::decrypt(&file_data, &master_key.data) {
                    Ok(decrypted) => {
                        println!("\n🔓 [RECUPERADO]: {}", String::from_utf8_lossy(&decrypted));
                    }
                    Err(_) => println!("\n❌ [ERROR]: Password incorrecto o datos corruptos."),
                }
            } else {
                println!("\n❌ [ERROR]: No se encontró el archivo '{}'", file_path);
            }
        }
    }
}
