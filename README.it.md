# 🧅 PHANTOMROOM

**Una stanza privata per due persone, che esiste solo finché ci siete dentro.**

🇬🇧 [Read in English](README.md)

PHANTOMROOM è un programma da terminale che permette a due persone di parlare
e scambiarsi file attraverso un tunnel cifrato end-to-end e resistente ai
computer quantistici, sulla rete locale oppure attraverso Tor. Quando la
stanza si chiude non resta niente da trovare: nessuna cronologia, nessun log,
nessun file sul disco.

```text
  ROOM CODE — give it to your peer over an independent channel:

    5746-powwow-engaged-hypnotism-dinghy-expulsion-deodorize-majority-precinct-landowner-prologue

  SAFETY CODE (SAS): 🦊 🦉 🦎 🐸 🐢 🦋   (fox owl lizard frog turtle butterfly)   478005

[*] both sides confirmed the SAS: the room is open
peer │ ciao, mi senti?
```

> **Stato:** versione 3.2.0, solo terminale. Le sessioni TCP locali e Tor
> funzionano dall'inizio alla fine; test e Clippy sono verdi; l'handshake ha
> un [modello formale](formal/) verificato automaticamente e i parser vengono
> sottoposti a fuzzing in continuazione. È **software di ricerca sulla
> sicurezza**, non un sostituto di un sistema operativo blindato. L'ultimo
> audit è in [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md) (in inglese).
>
> Il programma parla inglese: i messaggi a schermo qui sotto sono riportati
> così come appaiono.

---

## Indice

1. [Cos'è, in parole semplici](#cosè-in-parole-semplici)
2. [Come funziona una conversazione](#come-funziona-una-conversazione)
3. [Partire subito](#partire-subito)
4. [Comandi e opzioni](#comandi-e-opzioni)
5. [Parlare attraverso Tor](#parlare-attraverso-tor)
6. [La tecnologia, spiegata da persona a persona](#la-tecnologia-spiegata-da-persona-a-persona)
7. [Architettura](#architettura)
8. [Da cosa protegge, e da cosa no](#da-cosa-protegge-e-da-cosa-no)
9. [Compilare e testare](#compilare-e-testare)
10. [Binari pronti e release](#binari-pronti-e-release)
11. [Note legali, sicurezza, licenza](#note-legali)

---

## Cos'è, in parole semplici

Immagina una stanza in un palazzo che non compare in nessuna planimetria.

- **Per entrare serve un codice** di dieci parole. Lo conosce solo chi ha
  creato la stanza, e te lo dice di persona, al telefono, su un foglio.
- **Una volta dentro, controllate insieme un breve "codice di sicurezza"**
  di sei animali e sei cifre, ad alta voce. Se coincidono, nessuno si è messo
  in mezzo ad ascoltare.
- **Tutto quello che dite è chiuso in una cassaforte** che nemmeno un futuro
  computer quantistico dovrebbe riuscire ad aprire, e la serratura cambia di
  continuo.
- **Da fuori la stanza fa sempre lo stesso rumore.** Manda dati a ritmo
  costante sia che tu scriva, mandi una foto o stia zitto, così chi osserva
  non capisce quando parli.
- **Quando esci, la stanza sparisce.** Non è mai stato scritto nulla sul
  disco. Se qualcosa va storto, un solo tasto distrugge tutto all'istante, da
  entrambe le parti.

Cosa **non** è: un messenger con contatti, account o cronologia. Non c'è un
server che conserva i tuoi messaggi, nessuna lista di chat, nessun backup.
Ogni stanza si usa una volta e poi si butta.

---

## Come funziona una conversazione

```mermaid
flowchart TD
    A["Alice lancia<br/><b>phantomroom host</b>"] --> B["Il programma stampa un<br/>CODICE STANZA di 10 parole"]
    B --> C["Alice dà il codice a Bob<br/>di persona, al telefono, su carta<br/>(mai attraverso lo stesso computer)"]
    C --> D["Bob lancia <b>phantomroom join</b><br/>e scrive il codice (nascosto)"]
    D --> E["I due programmi concordano chiavi segrete<br/>(SPAKE2 + X25519 + ML-KEM-768)"]
    E --> F["Entrambi gli schermi mostrano un CODICE DI SICUREZZA<br/>6 animali + 6 cifre"]
    F --> G{"Alice e Bob lo confrontano<br/>a voce. È uguale?"}
    G -- "sì: entrambi scrivono /confirm" --> H["🔓 La stanza è aperta<br/>chat e file"]
    G -- "no: /reject" --> X["C'è qualcuno in mezzo.<br/>Uscite subito."]
    H --> I["/quit: la stanza si chiude,<br/>non resta nulla"]
    H --> P["/panic o Ctrl+C:<br/>tutto cancellato da entrambe le parti"]
```

Due regole contano più di qualsiasi crittografia:

1. **Passa il codice stanza su un canale diverso** dal computer che stai
   usando (voce, carta, di persona).
2. **Confronta il codice di sicurezza a voce.** Non scrivere mai `/confirm`
   perché "tanto sarà a posto". Se animali o cifre sono diversi, qualcuno sta
   intercettando la connessione.

---

## Partire subito

### 1. Compilare

Serve Rust 1.92 o più recente su Linux. Nessuna libreria grafica.

```bash
rustup target add wasm32-unknown-unknown
cargo build --release -p phantom-app
# il programma si trova in target/release/phantomroom
```

Oppure scarica un binario firmato: vedi [Binari pronti](#binari-pronti-e-release).

### 2. Controllare il computer

```bash
phantomroom doctor
```

`doctor` prova davvero, in un processo figlio usa e getta, cosa questo
computer riesce a garantire: se la gabbia del kernel blocca scrittura di
file, avvio di programmi e syscall non previste, se le chiavi possono restare
bloccate in RAM, se swap o `/dev/shm` potrebbero far finire su disco lo stato
di Tor, se l'interruttore USB può funzionare e se il terminale potrebbe
tenersi una copia dello schermo. Ogni riga è `ok`, `warn` o `FAIL` con una
spiegazione semplice; il codice di uscita è 0 solo se la macchina è pronta.

### 3. Aprire una stanza (rete locale)

Sul primo computer:

```bash
phantomroom host --listen 0.0.0.0:9000
```

```text
  ROOM CODE — give it to your peer over an independent channel:

    5746-powwow-engaged-hypnotism-dinghy-expulsion-deodorize-majority-precinct-landowner-prologue

  Anyone who sees it can join or decrypt the rendezvous. Do not paste it
  into a chat, e-mail or terminal multiplexer log. /clear wipes the screen.

[*] type /help for commands; Ctrl+C is the panic wipe
[*] listening on 0.0.0.0:9000
```

### 4. Entrare

Sul secondo computer (sostituisci l'indirizzo con quello di chi ospita):

```bash
phantomroom join --connect 192.168.1.20:9000
```

```text
Room code (input hidden):
[*] connecting to 192.168.1.20:9000
[*] TCP connection with 192.168.1.20:9000
```

Il codice si scrive mentre lo schermo lo nasconde, così non finisce mai nella
cronologia della shell né nell'elenco dei processi.

### 5. Confrontare il codice di sicurezza

Ora entrambi gli schermi mostrano la stessa riga:

```text
  SAFETY CODE (SAS): 🦊 🦉 🦎 🐸 🐢 🦋   (fox owl lizard frog turtle butterfly)   478005

  Compare it with your peer by voice or in person — NOT through this chat.
  Type /confirm only if every emoji and digit matches, /reject otherwise.
```

Leggetevela a vicenda. Se coincide, entrambi scrivete `/confirm`:

```text
/confirm
[*] confirmed; waiting for the peer
[*] both sides confirmed the SAS: the room is open
```

### 6. Parlare e mandare file

```text
ciao, mi senti?
peer │ forte e chiaro
/send /home/alice/mappa.png
[*] sending mappa.png (PNG 800x600, 91234 bytes)
/quit
[*] leaving the room
```

Tutto quello che scrive l'altra persona inizia con `peer │`, così non può mai
fingere una riga che sembri arrivare dal programma.

> **La modalità TCP locale non è anonima:** l'altra parte vede il tuo
> indirizzo IP. Per l'anonimato usa la [modalità Tor](#parlare-attraverso-tor).

---

## Comandi e opzioni

### Avviare il programma

| Comando | Cosa fa |
| --- | --- |
| `phantomroom host [--listen ADDR]` | Crea una stanza sulla rete locale (predefinito `127.0.0.1:9000`) |
| `phantomroom join [--connect ADDR]` | Entra in una stanza locale; chiede il codice stanza |
| `phantomroom tor-host --mailbox H:P` ×3 | Crea una stanza raggiungibile solo attraverso Tor |
| `phantomroom tor-join` | Entra in una stanza Tor; chiede il pacchetto di accesso `PHANTOM1` |
| `phantomroom decoy` | Apre una stanza finta con un interlocutore finto locale: traffico realistico, nulla esce dal computer |
| `phantomroom doctor` | Controlla cosa può proteggere questa macchina (gabbia, memoria bloccata, swap, USB, terminale) |
| `phantomroom --help` / `--version` | Aiuto e versione |

| Opzione | Significato |
| --- | --- |
| `--gear stealth\|balanced\|burst` | Velocità del tunnel a ritmo costante (predefinito `balanced`, vedi sotto) |
| `--require-locked-secrets` | Rifiuta di partire se le chiavi non possono essere bloccate in RAM (mai su swap) |
| `--no-usb-guard` | Funziona senza l'interruttore USB "uomo morto" (**sconsigliato**) |
| `--code CODICE` / `--join PACCHETTO` | Passa il segreto come argomento. **Insicuro**: visibile in `ps` e nella cronologia della shell |

Le opzioni sconosciute o scritte male vengono rifiutate: un errore di
battitura in un'opzione di sicurezza non disattiva mai una protezione in
silenzio.

### Dentro la stanza

| Scrivi | Cosa succede |
| --- | --- |
| `qualsiasi testo` | Manda un messaggio (solo dopo che entrambi hanno confermato) |
| `//testo` | Manda un messaggio che inizia con `/` |
| `/confirm` | Il codice di sicurezza coincide |
| `/reject` | Il codice di sicurezza **non** coincide: esci subito |
| `/send PERCORSO` | Ripulisce il file in una sandbox e lo manda (testo, PNG, JPEG, WebP, fino a 8 MiB) |
| `/files` | Elenca i file mandati e ricevuti (quelli ricevuti restano cifrati in RAM) |
| `/show ID` | Stampa un file di testo ricevuto (le immagini non vengono mai mostrate) |
| `/drop ID` | Distrugge un file ricevuto |
| `/gear NOME` | Cambia velocità: `stealth`, `balanced`, `burst` |
| `/status` | Mostra lo stato della sessione |
| `/clear` | Cancella lo schermo **e** lo storico del terminale |
| `/panic` o **Ctrl+C** | Distrugge tutto, dice all'altro di fare lo stesso, esce |
| `/quit` o **Ctrl+D** | Esce normalmente dalla stanza |

Anche chiudere il terminale o perdere la connessione SSH (SIGHUP, SIGTERM)
fa scattare la cancellazione di emergenza.

### Le tre marce

Il tunnel manda sempre esattamente la stessa quantità di dati al secondo,
qualunque cosa tu faccia. Scegli solo quanto è veloce quel flusso costante:

| Marcia | Ritmo costante | Celle al secondo | Una foto da 8 MiB richiede | Quando usarla |
| --- | --- | --- | --- | --- |
| `stealth` | 16 KiB/s | 4 | ≈ 9 minuti | Solo testo, impronta minima |
| `balanced` | 128 KiB/s | 32 | ≈ 65 secondi | Predefinita |
| `burst` | 512 KiB/s | 128 | ≈ 16 secondi | Per mandare file |

Il cambio di marcia è visibile a chi osserva (il ritmo cambia), ma quello che
mandi a una data marcia no.

---

## Parlare attraverso Tor

In modalità Tor nessuno dei due conosce l'indirizzo IP dell'altro e non c'è
una connessione diretta. Il computer di chi ospita diventa un servizio
nascosto `.onion` che solo chi entra riesce anche solo a trovare.

Il problema è: come fa chi entra a conoscere l'indirizzo `.onion` segreto
senza un server che potrebbe tradirlo? PHANTOMROOM usa tre piccole "cassette
postali" che vedono sempre e solo frammenti cifrati.

```mermaid
sequenceDiagram
    autonumber
    participant A as Alice (tor-host)
    participant M as 3 cassette cieche
    participant B as Bob (tor-join)

    A->>A: avvia un servizio .onion nascosto<br/>(solo il codice stanza lo sblocca)
    A-->>B: PACCHETTO DI ACCESSO dato fuori banda<br/>(codice stanza + 3 indirizzi delle cassette)
    A->>M: messaggio SPAKE2 (+ proof of work)
    B->>M: messaggio SPAKE2 (+ proof of work)
    M-->>A: messaggio di Bob
    M-->>B: messaggio di Alice
    Note over A,B: ora condividono una chiave che solo<br/>chi ha il codice stanza può calcolare
    A->>M: indirizzo .onion tagliato in 3 pezzi cifrati<br/>(uno per cassetta, 2 qualsiasi lo ricostruiscono)
    M-->>B: almeno 2 dei 3 pezzi
    B->>B: ricostruisce l'indirizzo .onion
    B->>A: si collega attraverso Tor
    Note over A,B: stesso handshake, codice di sicurezza<br/>e chat della modalità locale
```

Come si usa:

```bash
# Tre cassette solo-RAM (idealmente gestite da tre persone o server diversi)
PHANTOM_MAILBOX_LISTEN=127.0.0.1:7001 phantom-mailboxd &
PHANTOM_MAILBOX_LISTEN=127.0.0.1:7002 phantom-mailboxd &
PHANTOM_MAILBOX_LISTEN=127.0.0.1:7003 phantom-mailboxd &

# Alice
phantomroom tor-host --mailbox 127.0.0.1:7001 --mailbox 127.0.0.1:7002 --mailbox 127.0.0.1:7003

# Bob (chiede il pacchetto PHANTOM1, inserimento nascosto)
phantomroom tor-join
```

Cose utili da sapere:

- **Le cassette non imparano niente di utile.** Conservano byte opachi per al
  massimo 120 secondi, in RAM, e ogni scrittura costa una piccola prova di
  lavoro (proof of work), così non si possono intasare a basso costo. Nessuno
  può sovrascrivere o cancellare uno spazio.
- **Una cassetta può essere spenta o mentire** e l'incontro funziona lo
  stesso: due pezzi su tre qualsiasi ricostruiscono l'indirizzo, e i pezzi
  sbagliati vengono scartati.
- **C'è una finestra di tempo.** Dopo aver stampato il pacchetto, chi ospita
  aspetta circa 100 secondi. Se scade, si ricomincia.
- La modalità Tor richiede Linux con `/dev/shm`: lo stato di lavoro di Tor
  resta in RAM. Su altri sistemi rifiuta di partire invece di scrivere sul
  disco.
- Una cassetta in ascolto su un indirizzo pubblico deve impostare
  `PHANTOM_MAILBOX_POW_ENDPOINT` all'esatto `HOST:PORTA` usato dai client.

---

## La tecnologia, spiegata da persona a persona

Ogni pezzo qui sotto ha due parti: **l'idea** in parole di tutti i giorni, e
**sotto il cofano** per chi vuole i nomi tecnici.

### 🔑 Il codice stanza

**L'idea.** Dieci parole come `5746-powwow-engaged-hypnotism-…`. Indovinarlo
è come indovinare un numero di 39 cifre: non succederà. L'ultima parola è di
controllo, così un errore di battitura viene scoperto subito invece di far
fallire tutto in modo misterioso.

**Sotto il cofano.** Un numero di spazio (1–9999) più nove parole dalla lista
EFF di 7776 parole danno ≈ 129,6 bit di entropia. La decima parola è un
checksum BLAKE3. Dal codice si ricavano due chiavi indipendenti con il KDF di
BLAKE3: un'etichetta pubblica per trovare lo spazio giusto nelle cassette, e
un segreto che non lascia mai il computer.

> L'etichetta pubblica permetterebbe di provare a indovinare il codice
> "a casa", senza contattare nessuno. È proprio per questo che il codice è
> così lungo: la sua forza viene dalle 129,6 bit, e il
> [modello formale](formal/) lo documenta esplicitamente.

### 🤝 Dimostrare di conoscere il codice senza dirlo (SPAKE2)

**L'idea.** Immagina di dimostrare a qualcuno che conosci una password senza
mai pronunciarla, in modo che chi registra tutto non impari niente, nemmeno
abbastanza da provare a indovinare a casa. È quello che fa un PAKE (scambio
di chiavi autenticato da password).

**Sotto il cofano.** SPAKE2 su Ed25519. Un attaccante che intercetta lo
scambio ottiene al massimo un tentativo online per volta, e con 129 bit di
codice non serve a nulla.

### 🔒🔒 Due serrature invece di una (ibrido post-quantistico)

**L'idea.** La crittografia di oggi potrebbe essere rotta in futuro da un
grande computer quantistico. Qualcuno potrebbe registrare la tua
conversazione adesso e decifrarla tra quindici anni ("raccogli ora, decifra
poi"). Così ogni chiave è protetta da **due serrature diverse**: una classica,
ben collaudata oggi, e una nuova pensata per resistere ai computer
quantistici. Un attaccante deve romperle entrambe.

**Sotto il cofano.** X25519 (curva ellittica classica) combinato con
ML-KEM-768 (lo standard post-quantistico del NIST, FIPS 203). L'intera
trascrizione dell'handshake è autenticata con un MAC BLAKE3 la cui chiave
viene da SPAKE2, così niente può essere scambiato lungo la strada. Il
[modello ProVerif](formal/) dimostra che la chiave resta segreta anche se una
sola delle due serrature viene rotta, e anche se il codice stanza trapela a
sessione finita.

### 🦊 Il codice di sicurezza (SAS)

**L'idea.** Se qualcuno si mette in mezzo e finge di essere Bob con Alice e
Alice con Bob, i due schermi mostreranno animali e cifre **diversi**.
Leggerseli a vicenda richiede dieci secondi e sconfigge l'attacco, per quanto
furbo sia.

**Sotto il cofano.** Una Short Authentication String di 6 emoji (da un
insieme di 16) e 6 cifre, ricavata dalla trascrizione dell'handshake. Chat e
file restano bloccati finché entrambi non confermano.

### 🔁 Serrature che cambiano di continuo (il ratchet)

**L'idea.** Anche se qualcuno rubasse la chiave in uso adesso, potrebbe
leggere solo un breve tratto di conversazione: non quello che è venuto prima,
né quello che verrà dopo. La chiave cambia continuamente e ogni chiave
vecchia viene distrutta.

**Sotto il cofano.** Un double ratchet post-quantistico. Ogni cella usa una
chiave nuova da una catena di hash, e ogni 256 celle o 60 secondi (quello che
arriva prima: circa ogni 8 secondi alla marcia predefinita) le due parti
rifanno uno scambio X25519 + ML-KEM-768 dentro il tunnel. Il ratchet si
accorge anche se un attaccante **cancella** celle dal flusso: tollera il
piccolo disordine che la rete può causare, ma una cella mancante viene
scoperta entro otto celle e il tunnel si chiude. Test di proprietà
(`proptest`) lo bombardano con conversazioni casuali, perdite, bit invertiti
e repliche.

### 🚂 Il treno che parte sempre pieno (traffico a ritmo costante)

**L'idea.** Anche quando nessuno può leggere i tuoi messaggi, il *ritmo* del
traffico può dire molto: quando scrivi, quanto sono lunghi i messaggi, quando
mandi una foto. PHANTOMROOM funziona come un treno che parte a intervalli
fissi, sempre con lo stesso numero di vagoni, tutti identici e sigillati.
Alcuni portano le tue parole, la maggior parte niente. Da fuori non si
distingue.

```text
  cosa fai:       ·  "ciao" ·   ·   ·  [ foto ................ ]  ·   ·   ·
  sul cavo:       ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮
                  ogni ▮ = esattamente 4096 byte, stesso intervallo, sempre cifrato
```

**Sotto il cofano.** Un tunnel isocrono: ogni cella è di esattamente 4096
byte e parte su un metronomo fisso. Le celle vuote sono riempitivo cifrato
(CHAFF). Un battito in ritardo viene saltato, mai recuperato con una
raffica. La stanza `decoy` produce lo stesso schema con un interlocutore
finto locale.

```text
| nonce 24B | testo cifrato 4056B | tag Poly1305 16B |
                       |
                       +-- cell_type 1B | payload_len 2B LE | stream_id 4B LE | dati/riempitivo 4049B
```

Tipi di cella: `0x00 CHAFF`, `0x01 SAS_CONFIRM`, `0x02 CHAT_MSG`,
`0x03 RATCHET_KEM_INIT`, `0x04 RATCHET_KEM_RESP`, `0x10 FILE_OFFER`,
`0x11 FILE_ACCEPT`, `0x12 FILE_REJECT`, `0x13 FILE_CHUNK`,
`0x14 FILE_COMPLETE`, `0xFF PANIC_WIPE`.

### 🧼 I file passano dalla quarantena (CDR)

**L'idea.** Una foto può portare molto più dei pixel: la posizione GPS in cui
è stata scattata, il modello del telefono, la data, commenti nascosti. Un file
malevolo può anche essere costruito apposta per attaccare il programma che lo
apre. Quindi PHANTOMROOM non si fida mai di un file: lo apre dentro una
scatola sigillata senza porte, ne estrae **solo i pixel o il testo semplice**
e ci costruisce un file nuovo e pulito. È come ricopiare una lettera a mano
invece di inoltrare la busta originale.

```mermaid
flowchart LR
    F["foto.jpg<br/>(pixel + GPS + fotocamera + commenti)"] --> S
    subgraph S ["Sandbox sigillata (interprete Wasm)"]
        direction TB
        D["decodifica"] --> K["tiene solo i pixel<br/>o il testo semplice"]
    end
    S --> N["PNG nuovo di zecca<br/>(solo pixel)"]
    N --> T["tunnel cifrato"]
    T --> V["la sandbox dell'altro<br/>lo ricontrolla"]
    V --> R["cassaforte cifrata in RAM<br/>(mai su disco)"]
```

Succede **due volte**: dalla tua parte prima di mandare, così i tuoi metadati
non lasciano mai il computer, e dalla parte dell'altro quando riceve, così un
file ostile non arriva mai direttamente al suo programma. I file di testo
perdono i codici di escape del terminale e i trucchi Unicode invisibili.

**Sotto il cofano.** Content Disarm and Reconstruction dentro un interprete
`wasmi` (niente JIT, niente memoria eseguibile) con **zero import**: il
codice ospite non può toccare file, rete, orologio o ambiente. Ogni file ha
un'istanza nuova con un limite di 64 MiB di memoria e un limite di
"carburante", così una "bomba di decompressione" viene fermata in meno di
200 ms, e la sua memoria viene cancellata dopo. I file ricevuti vivono solo
nella `RamVault`, cifrati con XChaCha20-Poly1305 sotto una chiave principale
che ruota ogni 30 secondi.

### 🧱 Chiudersi dentro (la gabbia del kernel)

**L'idea.** Prima che la sessione inizi, il programma chiede al kernel Linux
di togliergli i suoi stessi poteri: non può più creare file, avviare altri
programmi, caricare driver, fare debug di altri processi o modificare il
sistema, e può usare la rete solo nel modo strettamente necessario. Se un
attaccante trovasse mai un bug in PHANTOMROOM, si ritroverebbe in una stanza
senza porte.

**Sotto il cofano.** Landlock toglie ogni percorso scrivibile (solo la
modalità Tor tiene `/dev/shm`). Da Linux 6.7 limita anche il TCP: chi ospita
in locale può solo ascoltare sulla sua porta, chi entra può solo collegarsi
alla porta di chi ospita, la stanza esca non può fare nessuna delle due cose
e la modalità Tor può solo collegarsi verso l'esterno. Da Linux 6.12 taglia
anche i socket Unix astratti e i segnali verso altri processi. Seccomp
funziona poi come **lista di autorizzati**: sono permesse solo le circa 140
syscall che servono davvero (tutto il resto fallisce con `ENOSYS`), `prctl`
e `ioctl` sono limitate a operazioni innocue (niente iniezione di tasti con
`TIOCSTI`), e sopra c'è una lista di vietati che fa fallire con `EPERM`
`execve`, creazione di processi, `ptrace`, mount, caricamento di moduli,
`userfaultfd` e `io_uring` anche se un giorno la lista di autorizzati venisse
allargata. Core dump e debugger sono disattivati. Le chiavi vivono in memoria
`memfd_secret` o bloccata con `mlock` e pagine di guardia, quindi non finiscono
mai sullo swap, e vengono azzerate dopo l'uso. Anche il codice stanza viene
letto da tastiera direttamente in memoria bloccata. Un solo crate
(`phantom-mem`) contiene codice `unsafe`; tutti gli altri lo vietano.

### 🔌 L'interruttore dell'uomo morto (USB)

**L'idea.** Inserisci una chiavetta USB prima di iniziare. Se qualcuno la
toglie, o inserisce qualsiasi altra cosa (una finta tastiera, una memoria),
la stanza viene distrutta all'istante. Allontanati dal computer con la
chiavetta in tasca e la stanza muore alle tue spalle.

**Sotto il cofano.** All'avvio della sessione si fotografa il bus USB, poi lo
si controlla ogni 15 ms. Qualsiasi inserimento, rimozione o errore di
enumerazione fa scattare la cancellazione di emergenza. Senza un bus USB la
sessione rifiuta di partire, a meno di passare `--no-usb-guard`.

### 💥 Il pulsante antipanico

**L'idea.** Un tasto e tutto sparisce, su entrambi i computer.

```mermaid
flowchart LR
    T["Ctrl+C · /panic<br/>terminale chiuso · cambio USB<br/>panico dell'altro"] --> W["cancella la cassaforte cifrata<br/>e tutte le chiavi"]
    W --> N["manda PANIC_WIPE all'altro<br/>(anche la sua stanza viene distrutta)"]
    N --> C["pulisce schermo<br/>e storico"]
    C --> X["il processo termina<br/>immediatamente"]
```

---

## Architettura

Il progetto è diviso in piccoli crate, ognuno con un solo compito. Le frecce
significano "usa".

```mermaid
flowchart TD
    APP["<b>phantom-app</b><br/>programma da terminale: comandi,<br/>codice di sicurezza, chat, file, panico, doctor"]
    NET["<b>phantom-net</b><br/>tunnel a ritmo costante, Tor (Arti),<br/>incontro a quorum, trasferimento file, esca"]
    CRYPTO["<b>phantom-crypto</b><br/>codice stanza, SPAKE2, X25519 + ML-KEM-768,<br/>codice di sicurezza, ratchet PQ, Shamir, PoW"]
    CDR["<b>phantom-wasm-cdr</b><br/>sandbox sigillata che ripulisce<br/>immagini e testo"]
    TRIP["<b>phantom-tripwire</b><br/>interruttore USB,<br/>pulizia degli appunti"]
    MAIL["<b>phantom-mailboxd</b><br/>cassetta cieca solo-RAM<br/>(gira come server separato)"]
    MEM["<b>phantom-mem</b><br/>memoria bloccata, cassaforte cifrata in RAM,<br/>gabbia Landlock + Seccomp<br/><i>l'unico crate con codice unsafe</i>"]

    APP --> NET
    APP --> CRYPTO
    APP --> CDR
    APP --> TRIP
    APP --> MEM
    NET --> CRYPTO
    NET --> CDR
    NET --> MAIL
    NET --> MEM
    CDR --> MEM
    MAIL --> CRYPTO
```

Cosa succede all'avvio, in ordine:

```mermaid
flowchart LR
    P["legge gli argomenti<br/>(in modo rigoroso)"] --> H["irrobustisce il processo<br/>(niente core dump, niente debugger)"]
    H --> L["verifica che le chiavi possano<br/>restare bloccate in RAM"]
    L --> K["entra nella gabbia del kernel<br/>(Landlock + Seccomp)"]
    K --> S["legge il segreto<br/>(inserimento nascosto, memoria bloccata)"]
    S --> R["avvia la rete<br/>e la sessione"]
```

Si entra nella gabbia **prima** che parta qualsiasi codice di rete, quindi
niente di ciò che parla con il mondo esterno gira mai con tutti i privilegi.

### Regole di sicurezza imposte dal codice e dalla CI

- `#![forbid(unsafe_code)]` in ogni crate tranne `phantom-mem`.
- Niente toolkit grafici, sistemi a finestre, renderer o JIT: `iced`,
  `winit`, `wgpu`, `wry`, `tauri`, `webkit2gtk`, `cranelift`, `wasmtime` e
  simili vengono respinti dalla CI se mai entrano nelle dipendenze.
- Nessuna applicazione scrive su disco: niente file temporanei, log, SQLite o
  cache di Tor.
- Ogni byte controllato dall'altro (chat, nomi di file, file di testo) viene
  ripulito da escape ANSI/OSC/CSI, caratteri di controllo, ritorni a capo e
  caratteri bidirezionali/a larghezza zero prima di arrivare al terminale, e
  porta il prefisso `peer │`.
- Ogni segreto viene azzerato dopo l'uso. Codici stanza e pacchetti vengono
  letti dall'input direttamente in memoria bloccata, mai in un buffer normale.
- L'handshake è verificato in CI da un [modello ProVerif](formal/); dodici
  [bersagli di fuzzing](fuzz/) attaccano ogni parser ogni settimana; i test
  di proprietà martellano il ratchet con riordini, perdite, bit invertiti e
  repliche casuali.
- Una [vera sessione Tor](tests/chutney/) gira ogni settimana su una rete Tor
  di prova privata costruita con Chutney.
- `cargo audit` controlla entrambi i lockfile in CI; i pochi avvisi che non si
  possono correggere a monte sono elencati con una giustificazione scritta in
  [`SECURITY.md`](SECURITY.md).

---

## Da cosa protegge, e da cosa no

L'onestà conta più del marketing. Ecco il perimetro reale.

### ✅ Protegge da

| Minaccia | Come |
| --- | --- |
| Qualcuno che esamina il disco dopo | Non viene mai scritto niente: niente file, log, cronologia, cache di Tor. Il panico pulisce anche lo storico del terminale |
| Qualcuno in mezzo alla connessione | SPAKE2 + handshake ibrido + codice di sicurezza confrontato a voce |
| Registrare oggi e decifrare domani con un computer quantistico | X25519 + ML-KEM-768 e un ratchet post-quantistico che cambia chiave di continuo |
| Un attaccante che cancella messaggi in silenzio | Il ratchet scopre una cella mancante entro otto celle e chiude il tunnel |
| Analisi del traffico (quando e quanto parli) | Celle da 4096 byte a ritmo costante, riempitivo, marce fisse, stanze esca |
| Metadati nelle foto (GPS, fotocamera, data) | Immagini ricostruite dai pixel da entrambe le parti; l'originale non lascia mai il tuo computer |
| File malevoli | Aperti solo in una sandbox Wasm sigillata con limiti di memoria e tempo |
| Righe finte e trucchi del terminale | Codici di escape e caratteri invisibili rimossi, prefisso fisso `peer │` |
| Segreti che trapelano da `ps` o dalla cronologia della shell | Codici e pacchetti si scrivono con inserimento nascosto, in memoria bloccata |
| Una cassetta spenta o malevola | Bastano 2 cassette su 3; i pezzi sbagliati vengono scartati |
| Qualcuno che afferra il computer o inserisce un dispositivo USB | L'interruttore USB fa scattare la cancellazione di emergenza |
| Un bug di PHANTOMROOM sfruttato da un attaccante | La gabbia del kernel non gli lascia file da scrivere, programmi da avviare né connessioni da aprire |

### ❌ Non protegge da

- **Un computer compromesso:** firmware, kernel, hypervisor, rootkit o
  keylogger malevoli vedono tutto quello che vedi tu.
- **Il tuo terminale e i suoi strumenti:** l'emulatore di terminale,
  `tmux`/`screen`, un client SSH o un registratore di sessione possono tenersi
  una copia dello schermo. `/clear` chiede al terminale di dimenticare, ma non
  può cancellare quello che un altro programma ha già copiato. I segreti
  vengono letti in memoria bloccata, ma il buffer di riga del terminale nel
  kernel è fuori dalla portata del programma.
- **La gestione della memoria del sistema operativo:** ibernazione, swap,
  crash dump fuori dal processo, congelamento fisico della RAM o attacchi DMA.
- **Un interlocutore di cui non dovresti fidarti**, o un codice di sicurezza
  confermato senza confrontarlo davvero.
- **Avversari Tor molto potenti** capaci di osservare grandi parti della rete.
- **Attacchi di saturazione alle cassette:** un attaccante può esaurirne la
  capacità; l'incontro allora fallisce in modo sicuro e va ripetuto.
- **Dispositivi USB già presenti prima dell'avvio**, o qualsiasi evento USB
  con `--no-usb-guard`. I controlli USB rigorosi esistono solo su Linux.
- **Una toolchain di compilazione o una catena di dipendenze compromessa.**
- **La modalità TCP locale non è anonima:** l'altro vede il tuo indirizzo IP.

Per minacce estreme usa **Tails, Qubes OS o Whonix**, avvio verificato e
token hardware insieme a questo software.

---

## Compilare e testare

Serve Rust 1.92 o più recente. Nessuna libreria grafica di sistema.

```bash
# Toolchain
rustup target add wasm32-unknown-unknown
rustup component add clippy rustfmt

# Controllo, test, lint
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check

# Fuzzing (nightly + cargo-fuzz), modello formale (ProVerif 2.05), test Tor reale
cargo +nightly fuzz run ratchet_cell --fuzz-dir fuzz
formal/check.sh
CHUTNEY_PATH=/percorso/di/chutney tests/chutney/run.sh

# Programma da terminale e cassetta
cargo build --release -p phantom-app -p phantom-mailboxd
# target/release/phantomroom
# target/release/phantom-mailboxd
```

La sandbox (`wasm-guests/cdr-guest`) viene compilata e incorporata in
automatico da `crates/phantom-wasm-cdr/build.rs`. Ha **zero import Wasm**:
niente WASI, file, rete, orologio o ambiente.

### Cosa coprono i test

| Crate | Test | Copre |
| --- | --- | --- |
| `phantom-mem` | 21 unitari + sottoprocessi | livelli di memoria segreta, rotazione e quota della cassaforte, Landlock fs/rete, lista Seccomp, sonda della gabbia, lettore di input in memoria bloccata |
| `phantom-crypto` | 22 unitari + 3 integrazione + 6 di proprietà | SPAKE2, Shamir, handshake ML-KEM, codice di sicurezza, riordino e celle cancellate nel ratchet, ritiro delle catene vecchie; conversazioni casuali, perdite, bit invertiti, repliche |
| `phantom-wasm-cdr` | 4 unitari + 8 integrazione | cancellazione della memoria, limiti dell'host, rimozione EXIF, testo ANSI/bidi, bomba di decompressione < 200 ms |
| `phantom-mailboxd` | 8 unitari + 2 integrazione | legame della proof of work, TTL, budget delle richieste, protocollo v2 |
| `phantom-net` | 14 unitari + 7 integrazione | caos nel quorum, celle costanti da 4096 byte, trasferimento file, sessione esca, TCP |
| `phantom-tripwire` | 17 unitari | baseline USB che fallisce in modo sicuro, evento di panico, pulizia degli appunti |
| `phantom-app` | 20 unitari + 5 integrazione | parsing rigoroso della riga di comando, `doctor`, rimozione degli escape, codice di sicurezza, rimozione metadati PNG, vera sessione TCP |

In più:

| Strumento | Dove | Cosa |
| --- | --- | --- |
| cargo-fuzz (libFuzzer) | [`fuzz/`](fuzz/) | 12 bersagli: celle del ratchet e del tunnel, protocollo delle cassette, codici stanza, pacchetti di accesso, Shamir, pulizia della chat, CDR, riga di comando, input del terminale |
| ProVerif | [`formal/`](formal/) | segretezza, autenticazione, forward secrecy, sicurezza ibrida post-quantistica e resistenza ai tentativi offline dell'handshake |
| Chutney | [`tests/chutney/`](tests/chutney/) | una sessione completa `tor-host`/`tor-join` su una rete Tor privata |

Contro la vera rete Tor, su un Linux con accesso alla rete:
`cargo test -p phantom-net --test step9 -- --ignored`.

---

## Binari pronti e release

Ogni tag `v*` pubblica binari Linux firmati con Cosign nella
[pagina delle release](https://github.com/Francy2009/PHANTOMROOM/releases).
Le release fino alla 3.0.5 contengono la vecchia interfaccia grafica; dalla
3.1.0 in poi solo terminale.

| File (dalla 3.2.0) | Per |
| --- | --- |
| `PhantomRoom-VERSIONE-x86_64-linux` | x86_64, glibc 2.35 o più recente (Ubuntu 22.04+, Debian 12+, Fedora…) |
| `PhantomRoom-VERSIONE-x86_64-linux-musl` | x86_64, completamente statico: gira su qualsiasi distribuzione, anche Alpine e Tails |
| `PhantomRoom-VERSIONE-aarch64-linux` | ARM a 64 bit: Raspberry Pi OS 64 bit, server e portatili ARM |

```bash
version=3.2.0   # scegli un tag pubblicato
asset=PhantomRoom-$version-x86_64-linux-musl   # oppure -x86_64-linux, -aarch64-linux
curl -LO "https://github.com/Francy2009/PHANTOMROOM/releases/download/v$version/$asset"
curl -LO "https://github.com/Francy2009/PHANTOMROOM/releases/download/v$version/$asset.sha256"
sha256sum -c "$asset.sha256"

chmod +x "$asset"
./"$asset" doctor
```

I binari non hanno bisogno di librerie X11, Wayland, font o SQLite (quello
musl non ha bisogno di niente), ma di un kernel Linux con Landlock e Seccomp
(la gabbia è obbligatoria) e di `/dev/shm` per la modalità Tor. Verifica la
firma con:

```bash
cosign verify-blob --bundle "$asset.sigstore.json" \
  --certificate-identity-regexp '^https://github.com/Francy2009/PHANTOMROOM/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$asset"
```

`.github/workflows/reproducible-release.yml` controlla entrambi i lockfile e
fa girare formattazione, Clippy, tutti i test, i controlli su dipendenze
vietate e `unsafe`, tre compilazioni di release (verificando che quella musl
sia davvero statica) e la firma Sigstore senza chiavi. Il job privilegiato di
release si limita a scaricare e verificare ciò che ha compilato il job in
sola lettura, poi lo firma e lo pubblica senza eseguire alcuno script di
build.

---

## Note legali

Questo è **software di ricerca sulla sicurezza**, fornito "così com'è",
senza garanzie di alcun tipo. Sei responsabile di come lo usi.

- **La legalità dipende da dove ti trovi.** Il software crittografico è
  soggetto a controlli su importazione/esportazione, sanzioni e norme locali
  in molti paesi. Verifica la legge dove vivi e dove intendi usarlo prima di
  scaricarlo, compilarlo, distribuirlo o gestirlo.
- **Non è uno strumento per attività illegali.** Il progetto è pensato per
  privacy, ricerca e test leciti. Non usarlo per molestare, truffare,
  accedere a sistemi senza autorizzazione o violare qualsiasi legge.
- **Nessun gestore, nessuna raccolta.** Questo repository non gestisce
  relay, cassette o servizi onion per te; se li gestisci tu, sei tu il
  gestore e il responsabile della loro conformità.
- **Chi è più a rischio** (giornalisti, attivisti, ricercatori, ecc.)
  dovrebbe consultare un avvocato qualificato e usare un sistema operativo
  blindato (Tails, Qubes OS, Whonix) insieme a questo software.
- **Nessuna consulenza legale.** I manutentori non sono avvocati. Niente in
  questo repository o nella sua documentazione costituisce consulenza legale.

## Changelog e sicurezza

- [`CHANGELOG.md`](CHANGELOG.md) — storia delle versioni e limiti noti.
- [`SECURITY.md`](SECURITY.md) — segnalazione privata delle vulnerabilità e
  perimetro.
- [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md) — problemi trovati e corretti
  nell'audit 3.1.0, con il seguito della 3.2.0.
- [`formal/`](formal/) — il modello ProVerif dell'handshake e cosa dimostra.

(Questi documenti sono in inglese.)

## Licenza

Il progetto è distribuito con la **GNU Affero General Public License,
versione 3 o successiva** (`AGPL-3.0-or-later`). Il testo completo è in
[`LICENSE`](LICENSE).

Poiché l'AGPL è una licenza copyleft di rete, se fai girare una versione
modificata come servizio di rete devi offrire il codice sorgente
corrispondente agli utenti di quel servizio.
