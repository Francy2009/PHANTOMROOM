//! `phantom` — PHANTOMROOM in the terminal.
//!
//! Launch it with no arguments: a full-screen page opens in the terminal and
//! everything (going online, connecting with a code, verification, chat and
//! files) happens from there. Tor only; nothing is written to disk.

use std::io::IsTerminal;
use std::path::PathBuf;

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
    let options = match Options::parse(&args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("phantom: {message}  (phantom --help)");
            std::process::exit(2);
        }
    };
    let demo = options.demo;
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        eprintln!("phantom: va avviato in un terminale interattivo");
        std::process::exit(2);
    }
    if let Err(error) = apply_early_hardening() {
        eprintln!("phantom: early hardening failed: {error} — refusing to run");
        std::process::exit(1);
    }
    report_memory_tier();
    // First look for terminal recorders, tracers and X11 (read-only /proc).
    let observers = phantom_app::observers::inspect();
    // Pluggable transports are separate programs: they must be started
    // before the cage forbids executing anything.
    let mut bridges = options.bridges.as_ref().map(|file| {
        start_bridges(file, options.transport.as_deref()).unwrap_or_else(|message| {
            eprintln!(
                "phantom: ponti: {message} — non parto senza (nessun ripiego su Tor diretto)"
            );
            std::process::exit(1);
        })
    });
    // Before any runtime thread exists, so every thread inherits the cage.
    let cage = engage_kernel_cage();
    if let Some(bridges) = bridges.as_mut() {
        bridges.start_draining();
    }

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
        let mut app = match TuiApp::new(cage, demo) {
            Ok(app) => app,
            Err(error) => {
                eprintln!("phantom: cannot initialise RAM vault: {error} — refusing to run");
                std::process::exit(1);
            }
        };
        app.watch_observers(observers);
        if options.multipath {
            app.enable_multipath();
        }
        if options.cover {
            app.enable_cover();
        }
        run(app).await
    });
    drop(bridges);
    if let Err(error) = result {
        eprintln!("phantom: terminal error: {error}");
        std::process::exit(1);
    }
}

/// Command-line options.
#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    demo: bool,
    cover: bool,
    multipath: bool,
    bridges: Option<PathBuf>,
    transport: Option<PathBuf>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut options = Self::default();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            let (name, inline) = match arg.split_once('=') {
                Some((name, value)) if name.starts_with("--") => (name, Some(value.to_owned())),
                _ => (arg.as_str(), None),
            };
            let mut value = |what: &str| {
                inline
                    .clone()
                    .or_else(|| iter.next().cloned())
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
                    .ok_or_else(|| format!("{name} richiede {what}"))
            };
            match name {
                "--demo" => options.demo = true,
                "--require-locked-secrets" => {}
                "--rumore" | "--cover" => options.cover = true,
                "--percorsi" | "--multipath" => options.multipath = true,
                "--ponti" | "--bridges" => options.bridges = Some(value("un file di ponti")?),
                "--trasporto" | "--transport" => {
                    options.transport = Some(value("il percorso del programma")?);
                }
                _ => return Err(format!("opzione sconosciuta: {arg}")),
            }
        }
        if options.transport.is_some() && options.bridges.is_none() {
            return Err("--trasporto serve solo insieme a --ponti".to_owned());
        }
        if options.demo && options.bridges.is_some() {
            return Err("--demo non usa la rete: niente ponti".to_owned());
        }
        if options.demo && options.cover {
            return Err("--demo non usa la rete: niente rumore".to_owned());
        }
        if options.demo && options.multipath {
            return Err("--demo non usa la rete: niente percorsi".to_owned());
        }
        Ok(options)
    }
}

/// Reads the bridge file and starts the transports it needs.
fn start_bridges(
    file: &std::path::Path,
    transport: Option<&std::path::Path>,
) -> Result<phantom_net::pluggable::BridgeRuntime, String> {
    use std::io::Read;

    const MAX_BRIDGE_FILE: u64 = 64 * 1024;
    let mut text = String::new();
    std::fs::File::open(file)
        .and_then(|handle| handle.take(MAX_BRIDGE_FILE).read_to_string(&mut text))
        .map_err(|error| format!("impossibile leggere {}: {error}", file.display()))?;
    let transport = transport
        .map(|path| {
            std::fs::canonicalize(path)
                .map_err(|error| format!("trasporto {}: {error}", path.display()))
        })
        .transpose()?;
    eprintln!("phantom: avvio dei ponti…");
    let runtime = phantom_net::pluggable::setup_bridges(
        &text,
        transport.as_deref(),
        &phantom_net::pluggable::default_search_dirs(),
    )
    .map_err(|error| error.to_string())?;
    if let Some(setup) = phantom_net::pluggable::installed_bridges() {
        if !setup.all_obfuscated() {
            eprintln!(
                "phantom: attenzione: alcuni ponti non hanno un trasporto offuscato: \
                 chi osserva la rete può ancora riconoscere Tor"
            );
        }
    }
    Ok(runtime)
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
           --ponti FILE               nasconde l'uso di Tor: usa i ponti (bridge) del\n\
                                      file, una riga per ponte (da bridges.torproject.org)\n\
           --rumore                   traffico Tor costante anche quando non parli\n\
                                      (circa 1,4 GB al giorno per direzione; 4,2 con\n\
                                      --percorsi)\n\
           --percorsi                 divide ogni messaggio su 3 percorsi Tor: ne bastano\n\
                                      2, uno solo non dice nulla (traffico triplo)\n\
           --trasporto PROGRAMMA      percorso di lyrebird / obfs4proxy / snowflake-client\n\
                                      (di solito trovato da solo)\n\
           -h, --help                 questo aiuto",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Options, String> {
        Options::parse(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn options_are_parsed() {
        assert_eq!(parse(&[]), Ok(Options::default()));
        assert_eq!(
            parse(&[
                "--ponti",
                "/a/b.txt",
                "--rumore",
                "--percorsi",
                "--trasporto=/usr/bin/lyrebird"
            ]),
            Ok(Options {
                demo: false,
                cover: true,
                multipath: true,
                bridges: Some("/a/b.txt".into()),
                transport: Some("/usr/bin/lyrebird".into()),
            })
        );
        assert!(parse(&["--ponti"]).is_err());
        assert!(parse(&["--ponti="]).is_err());
        assert!(parse(&["--trasporto", "/x"]).is_err());
        assert!(parse(&["--demo", "--ponti", "f"]).is_err());
        assert!(parse(&["--demo", "--rumore"]).is_err());
        assert!(parse(&["--demo", "--percorsi"]).is_err());
        assert!(parse(&["--boh"]).is_err());
        assert!(parse(&["--demo", "--require-locked-secrets"]).is_ok_and(|o| o.demo));
    }
}
