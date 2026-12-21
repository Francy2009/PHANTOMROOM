# Traffico su più percorsi: piano di implementazione

Autore: Francy2009 — ORCID <https://orcid.org/0009-0009-9561-725X>

**Stato: solo piano. Niente di quanto segue è implementato.**

## Obiettivo

Dividere ogni cella della conversazione tra più circuiti Tor, così che chi
controlla o osserva un solo circuito:

1. non possa ricostruire nemmeno il testo cifrato;
2. veda solo una parte della forma del traffico;
3. non possa interrompere la conversazione bloccando quel circuito.

## Cosa non risolve

- Il contenuto è già cifrato da un capo all'altro. Il guadagno riguarda i
  metadati, la disponibilità e la difesa in profondità.
- Tor usa apposta poche *guardie* (nodi d'ingresso) stabili. Percorsi con
  guardie diverse aumentano la probabilità di sceglierne una ostile. Il piano
  **non** cambia la scelta delle guardie di Arti: i percorsi divergono dal
  secondo nodo in poi.
- Chi osserva la linea di casa vede comunque tutti i percorsi. Contro di lui
  servono `--ponti` e `--rumore`.

## Progetto

**Percorsi.** L'host pubblica tre servizi onion invece di uno. I tre semi
derivano dal codice allungato con Argon2id, ciascuno con un proprio contesto
KDF (`onion identity v2 / path 0..2`). L'altra persona li calcola dalle stesse
parole. Ogni flusso usa un token di isolamento diverso, quindi un circuito
diverso.

**Divisione.** Shamir 2 su 3 su GF(256): `phantom-crypto/src/shamir.rs`
contiene già l'aritmetica, ma va generalizzata a celle da 4096 byte. Una quota
non rivela nulla del testo cifrato; con due si ricostruisce, quindi si tollera
la perdita di un percorso. Costo: tre volte la banda. In alternativa 2 su 2 con
XOR: costo doppio, nessuna tolleranza ai guasti.

**Ordine delle operazioni.** Prima il ratchet cifra la cella, poi la si divide.
Il ratchet resta unico e invariato.

**Formato della quota:** `sequenza (8) | percorso (1) | quota (4096) | MAC (16)`,
con una chiave MAC per percorso derivata da `root_key`. Il MAC individua il
percorso che altera i dati: Shamir da solo non se ne accorge.

**Handshake.** Avviene su un solo percorso. Gli altri si agganciano dopo la
verifica, dimostrando di conoscere `root_key`. Le parole di verifica proteggono
così tutti i percorsi.

**Ritmo.** Ogni percorso invia a velocità costante, con lo stesso orologio.
Senza questo vincolo le differenze di tempo tra percorsi creerebbero un nuovo
segnale.

## Fasi

| Fase | Lavoro | Si passa oltre se |
| --- | --- | --- |
| 1 | Divisione e ricomposizione delle celle | test con quote perse, duplicate, alterate, fuori ordine |
| 2 | Finestra di riordino con memoria limitata | nessuna crescita con un percorso fermo |
| 3 | `MultipathStream` sotto `IsochronousTunnel` | test locale con tre connessioni, una interrotta a metà |
| 4 | Tre servizi onion e aggancio autenticato | prova su Tor reale; un aggancio senza chiave è rifiutato |
| 5 | Interfaccia: `percorsi 3/3`, avviso sotto 2 | la conversazione si chiude quando ne resta uno solo |
| 6 | Misure di latenza e banda | decisione se attivarlo di norma |

## Rischi da valutare prima di iniziare

- Tre servizi onion pubblicati insieme sono più riconoscibili di uno per chi
  gestisce le directory dei servizi nascosti.
- La latenza diventa quella del secondo percorso più veloce su tre.
- Tor ha un proprio meccanismo multi-percorso (Conflux). Prima della fase 4 va
  verificato se Arti lo offre per i servizi onion: in quel caso sarebbe
  preferibile a una soluzione propria.
- Con `--rumore` il volume va ricalcolato, perché la conversazione userebbe tre
  volte la banda.
