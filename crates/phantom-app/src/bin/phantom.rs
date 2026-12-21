//! `phantom` — PHANTOMROOM in the terminal.
//!
//! Launch it with no arguments: a full-screen page opens in the terminal and
//! everything (going online, connecting with a code, verification, chat and
//! files) happens from there. Tor only; nothing is written to disk.

use std::io::IsTerminal;

use phantom_app::hardening::{engage_kernel_cage, report_memory_tier};
use phantom_app::tui::{run, TuiApp};
use phantom_mem::apply_early_hardening;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print_usage();
        return;
    }
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("phantom {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let demo = args.iter().any(|arg| arg == "--demo");
    if let Some(unknown) = args
        .iter()
        .find(|arg| !matches!(arg.as_str(), "--demo" | "--require-locked-secrets"))
    {
        eprintln!("phantom: opzione sconosciuta: {unknown}  (phantom --help)");
        std::process::exit(2);
    }
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        eprintln!("phantom: va avviato in un terminale interattivo");
        std::process::exit(2);
    }
    if let Err(error) = apply_early_hardening() {
        eprintln!("phantom: early hardening failed: {error} — refusing to run");
        std::process::exit(1);
    }
    report_memory_tier();
    // Before any runtime thread exists, so every thread inherits the cage.
    let cage = engage_kernel_cage();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("phantom: cannot start the async runtime: {error}");
            std::process::exit(1);
        }
    };
    let result = runtime.block_on(async move {
        let app = match TuiApp::new(cage, demo) {
            Ok(app) => app,
            Err(error) => {
                eprintln!("phantom: cannot initialise RAM vault: {error} — refusing to run");
                std::process::exit(1);
            }
        };
        run(app).await
    });
    if let Err(error) = result {
        eprintln!("phantom: terminal error: {error}");
        std::process::exit(1);
    }
}

fn print_usage() {
    println!(
        "phantom {} — comunicazione effimera via Tor\n\
         \n\
         Uso:\n\
           phantom            apre l'app nel terminale\n\
         \n\
         Dentro l'app:\n\
           1  Vai online      ricevi un codice di parole da dare all'altra persona\n\
           2  Connettiti      scrivi il codice che ti hanno dato\n\
           F12                PANICO: cancella tutto e chiude\n\
         \n\
         Opzioni:\n\
           --demo                     stanza di prova con un interlocutore finto,\n\
                                      senza rete (per provare l'interfaccia)\n\
           --require-locked-secrets   rifiuta di partire se la RAM non è bloccabile\n\
           -h, --help                 questo aiuto",
        env!("CARGO_PKG_VERSION")
    );
}
