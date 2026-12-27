//! `phantomroom`: the program that people start.
//!
//! Launch it with no arguments: a full-screen page opens in the terminal and
//! everything (going online, connecting with a code, verification, chat and
//! files) happens from there. Tor only; nothing is written to disk.

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use phantom_app::hardening::{engage_kernel_cage, keep_in_ram, tell};
use phantom_app::tui::{end_quietly_on_internal_errors, run, TuiApp};
use phantom_app::DISCLAIMER;
use phantom_mem::apply_early_hardening;
use phantom_net::pluggable::{BridgeRuntime, BridgeSetup};

fn main() -> ExitCode {
    end_quietly_on_internal_errors();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Some(text) = args.iter().find_map(|arg| to_read(arg.to_str()?)) {
        // Whoever reads may stop halfway (`phantomroom --help | head`).
        let _ = writeln!(std::io::stdout(), "{text}");
        return ExitCode::SUCCESS;
    }
    let options = match Options::parse(&args) {
        Ok(options) => options,
        Err(message) => {
            tell(format_args!("{message}  (phantomroom --help)"));
            return ExitCode::from(2);
        }
    };
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        tell("va avviato in un terminale interattivo");
        return ExitCode::from(2);
    }
    let result = protect(&options).and_then(|bridges| start(&options, bridges.as_deref()));
    // Whatever happened, nothing stays in RAM: neither the files of Tor, nor
    // what the libraries keep to the end, such as the last keys typed.
    phantom_mem::wipe_scratch();
    let status = match result {
        Ok(()) => 0,
        Err(message) => {
            tell(message);
            1
        }
    };
    phantom_mem::vanish(status)
}

/// What the options that only print something print.
fn to_read(option: &str) -> Option<String> {
    match option {
        "--help" | "-h" => Some(usage()),
        "--version" | "-V" => Some(format!("phantomroom {}", env!("CARGO_PKG_VERSION"))),
        // Written by scripts/notices.py.
        "--licenze" | "--licenses" => Some(include_str!("../../NOTICES.txt").to_owned()),
        _ => None,
    }
}

/// Protects the process before it holds any secret. Returns the text of the
/// bridge file.
fn protect(options: &Options) -> Result<Option<String>, String> {
    // The shell may pass this file already open (`--ponti <(…)`): it must be
    // read before everything open is closed.
    let bridges = options.bridges.as_deref().map(read_bridges).transpose()?;
    apply_early_hardening()
        .map_err(|error| format!("non riesco a proteggere la memoria del programma: {error}"))?;
    keep_in_ram(options.require_locked_secrets)?;
    Ok(bridges)
}

/// Closes the program in its cage and runs the app until the person leaves.
fn start(options: &Options, bridges: Option<&str>) -> Result<(), String> {
    // First look for terminal recorders, tracers and X11 (read-only /proc).
    let observers = phantom_app::observers::inspect();
    // The transports and Tor keep their state in it.
    if cfg!(target_os = "linux") {
        phantom_mem::claim_scratch().map_err(|error| error.to_string())?;
    }
    // Pluggable transports are separate programs: they must be started
    // before the cage forbids executing anything.
    let mut bridges = bridges
        .map(|text| start_bridges(text, options.transport.as_deref()))
        .transpose()
        .map_err(|message| {
            format!("ponti: {message} — non parto senza (nessun ripiego su Tor diretto)")
        })?;
    let ports = if options.demo {
        Some(Vec::new())
    } else {
        phantom_net::pluggable::installed_bridges().map(BridgeSetup::ports)
    };
    let transports = bridges
        .as_ref()
        .map(BridgeRuntime::process_ids)
        .unwrap_or_default();
    // Before any runtime thread exists, so every thread inherits the cage.
    let cage = engage_kernel_cage(ports, transports).map_err(|error| {
        format!("il sistema non isola il programma: {error} — non parto senza isolamento")
    })?;
    if let Some(bridges) = bridges.as_mut() {
        bridges.start_draining();
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("avvio non riuscito: {error}"))?;
    let end = runtime.block_on(async {
        let mut app = TuiApp::new(cage, options.demo)
            .map_err(|error| format!("memoria protetta non disponibile: {error}"))?;
        app.watch_observers(observers);
        if options.multipath {
            app.enable_multipath();
        }
        if options.cover {
            app.enable_cover();
        }
        run(app)
            .await
            .map_err(|error| format!("errore del terminale: {error}"))
    });
    // Nobody waits for the results of what is still being calculated.
    runtime.shutdown_timeout(Duration::from_secs(1));
    end
}

/// Command-line options.
#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    demo: bool,
    require_locked_secrets: bool,
    cover: bool,
    multipath: bool,
    bridges: Option<PathBuf>,
    transport: Option<PathBuf>,
}

impl Options {
    /// The names of files may contain anything, those of the options are text.
    fn parse(args: &[OsString]) -> Result<Self, String> {
        let mut options = Self::default();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            let unknown = || format!("opzione sconosciuta: {}", arg.display());
            let text = arg.to_str().ok_or_else(unknown)?;
            let (name, inline) = match text.split_once('=') {
                Some((name, value)) if name.starts_with("--") => (name, Some(value.into())),
                _ => (text, None),
            };
            let mut value = |what: &str| {
                inline
                    .clone()
                    .or_else(|| iter.next().cloned())
                    .filter(|value: &OsString| !value.is_empty())
                    .map(PathBuf::from)
                    .ok_or_else(|| format!("{name} richiede {what}"))
            };
            match name {
                "--demo" => options.demo = true,
                "--require-locked-secrets" => options.require_locked_secrets = true,
                "--rumore" | "--cover" => options.cover = true,
                "--percorsi" | "--multipath" => options.multipath = true,
                "--ponti" | "--bridges" => options.bridges = Some(value("un file di ponti")?),
                "--trasporto" | "--transport" => {
                    options.transport = Some(value("il percorso del programma")?);
                }
                _ => return Err(unknown()),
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

/// The text of the bridge file.
fn read_bridges(file: &Path) -> Result<String, String> {
    use std::io::Read;

    const MAX_BRIDGE_FILE: u64 = 64 * 1024;
    let mut text = String::new();
    std::fs::File::open(file)
        .and_then(|handle| handle.take(MAX_BRIDGE_FILE).read_to_string(&mut text))
        .map_err(|error| format!("ponti: impossibile leggere {}: {error}", file.display()))?;
    Ok(text)
}

/// Starts the transports that the bridges need.
fn start_bridges(text: &str, transport: Option<&Path>) -> Result<BridgeRuntime, String> {
    let transport = transport
        .map(|path| {
            std::fs::canonicalize(path)
                .map_err(|error| format!("trasporto {}: {error}", path.display()))
        })
        .transpose()?;
    tell("avvio dei ponti…");
    let runtime = phantom_net::pluggable::setup_bridges(
        text,
        transport.as_deref(),
        &phantom_net::pluggable::default_search_dirs(),
    )
    .map_err(|error| error.to_string())?;
    if let Some(setup) = phantom_net::pluggable::installed_bridges() {
        if !setup.all_obfuscated() {
            tell(
                "attenzione: alcuni ponti non hanno un trasporto offuscato: chi osserva la rete \
                 può ancora riconoscere Tor",
            );
        }
    }
    Ok(runtime)
}

fn usage() -> String {
    format!(
        "\
phantomroom {} — comunicazione effimera via Tor

Uso:
  phantomroom               apre l'app nel terminale

Dentro l'app:
  1  Vai online             ricevi un codice di parole da dare all'altra persona
  2  Connettiti             scrivi il codice che ti hanno dato
  F12                       PANICO: cancella tutto e chiude

Opzioni:
  --demo                    stanza di prova con un interlocutore finto,
                            senza rete (per provare l'interfaccia)
  --require-locked-secrets  rifiuta di partire se il sistema può copiare la
                            RAM sul disco (swap, ibernazione)
  --ponti FILE              nasconde l'uso di Tor: usa i ponti (bridge) del
                            file, una riga per ponte (da bridges.torproject.org)
  --trasporto PROGRAMMA     percorso di lyrebird / obfs4proxy / snowflake-client
                            (di solito trovato da solo)
  --rumore                  traffico Tor costante anche quando non parli
                            (circa 1,4 GB al giorno per direzione; 4,2 con
                            --percorsi)
  --percorsi                divide ogni messaggio su 3 percorsi Tor: ne bastano
                            2, uno solo non dice nulla (traffico triplo)
  --licenze                 licenza del programma e delle librerie che contiene
  -V, --version             versione
  -h, --help                questo aiuto

{}
Software libero, licenza GNU AGPL versione 3 o successiva. Codice sorgente:
{}",
        env!("CARGO_PKG_VERSION"),
        DISCLAIMER.join("\n"),
        env!("CARGO_PKG_REPOSITORY"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Options, String> {
        Options::parse(&args.iter().map(OsString::from).collect::<Vec<_>>())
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
                require_locked_secrets: false,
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
        assert!(parse(&["--demo", "--require-locked-secrets"])
            .is_ok_and(|options| options.demo && options.require_locked_secrets));
    }

    /// Linux accepts names that are not text.
    #[cfg(unix)]
    #[test]
    fn any_file_name_is_accepted() {
        use std::os::unix::ffi::OsStringExt;

        let odd = OsString::from_vec(b"ponti-\xff.txt".to_vec());
        let options = Options::parse(&["--ponti".into(), odd.clone()]).expect("options");
        assert_eq!(options.bridges, Some(PathBuf::from(&odd)));
        let refused = Options::parse(&[odd]).expect_err("not an option");
        assert!(refused.contains("opzione sconosciuta"), "{refused}");
    }
}
