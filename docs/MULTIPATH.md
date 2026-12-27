# Traffico su più percorsi

Autore: Francy2009 — ORCID <https://orcid.org/0009-0009-9561-725X>

**Stato: implementato. Si attiva con `phantomroom --percorsi`; di norma è spento.**

Con `--percorsi` ogni cella cifrata della conversazione viene divisa in tre
quote, e ogni quota viaggia su un circuito Tor diverso. Due quote bastano per
ricostruirla, una sola non dice nulla.

Basta che lo chieda una delle due persone. L'altra accetta da sola, tranne se
usa `--rumore` senza `--percorsi`: in quel caso si usa un percorso solo e chi
aveva chiesto i tre viene avvisato prima della verifica.

## Che cosa si ottiene

- **Difesa in profondità.** Chi un giorno riuscisse a togliere la cifratura di
  Tor da *un* circuito troverebbe byte casuali, nemmeno il testo cifrato.
- **Tenuta ai guasti.** Un circuito può cadere o bloccarsi e la conversazione
  continua senza perdere niente.
- **Scoperta delle alterazioni.** Se un percorso consegna dati modificati si sa
  quale, viene chiuso e compare un allarme.

## Che cosa non si ottiene

- **La forma del traffico non si nasconde meglio.** Ogni percorso porta lo
  stesso numero di byte negli stessi istanti, quindi chi ne osserva uno vede
  tutta la forma. A nasconderla resta il ritmo costante.
- **La guardia vede tutti e tre i circuiti**, come il provider. Non può
  leggerli, ma può bloccarli insieme. Contro il provider servono `--ponti` e
  `--rumore`.
- **Il contenuto era già protetto** da un capo all'altro: qui non cambia.
- **Si toccano più nodi.** Con tre circuiti aumenta la probabilità che almeno
  uno passi da un nodo ostile, e tre circuiti con lo stesso ritmo si possono
  riconoscere come collegati.
- **I percorsi possono avere nodi in comune.** Arti sceglie il secondo nodo tra
  4 fissi (*vanguard*): dal lato di ciascuna persona, due circuiti su tre lo
  condividono nel 62,5 % dei casi (1 − 3/4 · 2/4). Se cade proprio quello, la
  conversazione si interrompe.

## Come funziona

**Apertura.** L'handshake avviene su un solo circuito. Subito dopo, prima che
parta il tunnel, le due app si accordano sul numero di percorsi e chi si è
connesso apre altri due circuiti verso lo stesso servizio onion, ciascuno con
un token di isolamento nuovo.

| Messaggio | Verso | Contenuto | Byte |
| --- | --- | --- | --- |
| OFFER | entrambi, percorso 0 | versione, preferenza, nonce, MAC | 66 |
| ATTACH | ospite → host, percorso nuovo | numero del percorso, nonce, MAC | 65 |
| ACCEPT | host → ospite | nonce, MAC | 64 |
| CONFIRM | ospite → host | MAC | 32 |
| START | host → ospite, percorso 0 | percorsi aperti, MAC | 33 |

Le chiavi di questi MAC derivano da `root_key`, la stessa da cui derivano le
parole di verifica: quando le due persone le confrontano, garantiscono anche
per i percorsi. Nessuno lungo la strada può spegnere i percorsi multipli senza
che la connessione fallisca. Il servizio onion resta acceso solo finché serve
ad aprirli, poi viene spento e la sua chiave cancellata.

Se dopo 120 secondi i percorsi aperti sono meno di due, la connessione
**fallisce**: non si ripiega mai di nascosto su uno solo.

**Quote.** Il ratchet cifra la cella da 4096 byte, poi Shamir 2 su 3 su GF(256)
la divide. Ogni quota porta 16 byte di MAC (BLAKE3 con chiave) e ne occupa
4112. La chiave è diversa per percorso, per direzione e per apertura. Il numero
di sequenza entra nel MAC ma non viene trasmesso: ogni percorso è un flusso
ordinato che porta tutte le celle, quindi chi riceve lo conosce già. Una quota
alterata, ripetuta, spostata, saltata o rimandata al mittente viene scoperta.

**Memoria limitata.** In ricezione un percorso può essere avanti di 64 quote,
poi aspetta. In invio il tunnel può precedere di 8 celle il secondo percorso
più veloce.

**Perdita di un percorso.** Un percorso viene chiuso quando

- il circuito cade;
- una quota non supera il controllo;
- resta indietro di 1024 celle (32 secondi alla velocità normale, 8 a quella
  veloce, 4 minuti a quella lenta);
- tace per 30 secondi mentre gli altri vanno avanti di almeno 32 celle. Il tempo
  in cui si ferma tutta la rete non conta: quando riparte, un percorso che torna
  dopo gli altri non viene chiuso.

A 2 percorsi su 3 compare un avviso, perché non c'è più margine. Sotto i 2 la
conversazione si chiude: con una quota sola non si legge niente. Un percorso
perso non viene riaperto, perché il servizio onion non esiste più: per tornare
a tre serve un codice nuovo.

Se due percorsi si bloccano senza cadere, nessuno può sapere se torneranno. La
conversazione allora non si chiude: dopo 20 secondi senza ricevere niente
l'app avvisa, e se i percorsi ripartono si continua senza aver perso niente.

**Rumore di fondo.** Con `--rumore --percorsi` il rumore imita una
conversazione a tre percorsi, e durante la conversazione aggiunge solo quello
che manca (per esempio quando un percorso cade).

## Verifica del piano originale

Il piano è stato controllato riga per riga sul codice dell'app e su quello di
Arti 0.48. Queste affermazioni erano sbagliate o incomplete:

| Il piano diceva | Verifica | Che cosa si è fatto |
| --- | --- | --- |
| Chi osserva un circuito vede «solo una parte della forma del traffico» | Falso: ogni quota è grande quanto la cella e parte nello stesso istante | Obiettivo tolto |
| Servono tre servizi onion, con tre semi | Non servono: Arti separa i circuiti per token di isolamento anche verso lo stesso servizio | Un solo servizio, niente impronta in più per le directory |
| Quota di 4121 byte con sequenza e percorso in chiaro | Superflui, e rendevano i tre flussi più facili da collegare | Impliciti nel MAC: 4112 byte |
| Una chiave MAC per percorso | Non basta: una quota si poteva rimandare indietro al mittente | Chiave per percorso, direzione e apertura |
| Gli altri percorsi si agganciano «dopo la verifica» | Le prime celle avrebbero viaggiato intere su un percorso solo | Si aprono prima del tunnel; la protezione viene da `root_key` |
| Avviso «sotto 2», chiusura quando ne resta uno | È la stessa condizione: l'avviso non sarebbe mai servito | Avviso sotto 3, chiusura sotto 2 |
| «I percorsi divergono dal secondo nodo» | Vero solo perché mancava la protezione *vanguard* di Arti, che i client Tor hanno di norma | Vanguard attivate: contro chi cerca di risalire alla guardia contano di più, e con tre circuiti ancora di più. Il prezzo è il 62,5 % scritto sopra |
| «Poche guardie stabili» | A metà: lo stato di Tor è solo in RAM, quindi la guardia cambia a ogni avvio | Scritto qui; dipende dalla scelta di non toccare il disco |
| L'aritmetica Shamir «va generalizzata» | Generava una quantità di casualità quadratica nella lunghezza e usava salti dipendenti dai dati | Riscritta: 4096 byte casuali per cella, moltiplicazione senza salti |
| Verificare se Arti offre Conflux per i servizi onion | No: solo tipi segnaposto. E Conflux non darebbe né segretezza né tolleranza | Soluzione propria |
| «Senza ritmo comune si crea un nuovo segnale» | Vero | Un solo metronomo per i tre percorsi |
| «La latenza diventa quella del secondo percorso più veloce» | Vero: è la mediana di tre | Verificato nei test |
| Con `--rumore` «il volume va ricalcolato» | Vero | Ricalcolato e misurato |

Il controllo ha trovato anche tre difetti che c'erano già, con un percorso solo:

- **Celle incomplete.** L'ultimo pezzo di ogni cella restava nel buffer di Arti
  fino alla cella successiva. I messaggi arrivavano un battito più tardi, e lo
  stesso valeva per la cancellazione d'emergenza. Ora ogni cella parte intera.
  Misurato alla velocità lenta, prima e dopo: andata e ritorno da 949 a 449 ms,
  cancellazione d'emergenza da 221 a 45 ms.
- **Attesa inutile.** L'host non accettava connessioni finché Tor non dichiarava
  pubblicato il servizio (fino a 3 minuti), anche se era già raggiungibile. Ora
  accetta dal primo istante.
- **Blocco silenzioso.** Se la rete si fermava senza far cadere il circuito,
  nessuno veniva avvisato e i messaggi sembravano partiti. Ora l'app lo dice, e
  dice anche quando la connessione riparte.

## Prove

I test simulano circuiti che rallentano, si bloccano, cadono, alterano o
ripetono dati, compresa una serie di scenari casuali (400 nelle build
ottimizzate). Per controllare i test stessi, 18 regole del trasporto sono state
tolte o cambiate una alla volta: ogni volta almeno un test è fallito.

In più c'è una rete Tor privata, con `tor` vero, 3 autorità e 12 nodi, tutta in
locale. Non dice nulla sulla latenza della rete pubblica, ma i circuiti, i
servizi onion e Arti sono quelli reali:

| Misura | Un percorso | Tre percorsi |
| --- | --- | --- |
| Andata e ritorno di un messaggio, mediana (velocità normale) | 137 ms | 132 ms |
| Traffico sulla linea, per direzione (velocità normale) | 149,9 KiB/s | 448,9 KiB/s |
| Traffico del solo rumore, stesse condizioni | 149,9 KiB/s | 449,0 KiB/s |

- Un nodo **ucciso** durante la conversazione: avviso dopo 2 secondi, nessun
  messaggio perso. La mediana è passata da 138 a 165 ms, perché con due percorsi
  conta il più lento dei due.
- Un nodo **congelato**: percorso chiuso dopo 32 secondi, e nel frattempo il
  messaggio più lento ha impiegato 205 ms.
- Se il nodo ucciso serviva due percorsi, la conversazione si è chiusa.
- La **guardia congelata**, che ferma tutti i percorsi: le due persone sono state
  avvisate dopo 20 secondi e, ripartita la guardia, hanno continuato.

Per ripeterle (servono i pacchetti `tor` e `iproute2`):

```bash
scripts/tor-testnet.sh start /tmp/rete-tor
PHANTOM_TESTNET=/tmp/rete-tor cargo test --release -p phantom-app \
    --features test-network --test tor_network -- --test-threads=1 --nocapture
scripts/tor-testnet.sh stop /tmp/rete-tor
```

La funzione `test-network`, che permette di usare quella rete, non è mai
inclusa nei programmi distribuiti.

**Non provato:** la rete Tor pubblica, che da qui non è raggiungibile.

## Perché non è attivo di norma

Triplica il traffico, tocca più nodi e aggiunge un modo in cui la connessione
può fallire. Ha senso quando contano la tenuta ai guasti o la difesa in
profondità. Per nascondere *quando* si parla sono più utili `--ponti` e
`--rumore`.
