# SecureNet Lab

**Sicurezza delle comunicazioni di rete: analisi sperimentale di TLS 1.3 e Mutual TLS**

Project work di Network Security — Università degli Studi di Napoli Federico II.

**Autori:** Antonio Emanuele Varese e Simone Sorrentino.

## Obiettivo

Quali garanzie di sicurezza possiamo ottenere con TLS 1.3 e Mutual TLS, come verificarle sperimentalmente e quale costo prestazionale comportano? Il laboratorio confronta HTTP, HTTPS, mTLS e mTLS con controllo CRL in una rete interna Docker, con PKI privata e identità fittizie.

## Risultati

- 21 test funzionali superati secondo gli autori: 15 documentati e 6 test AEAD confermati; è disponibile uno screenshot del `record layer failure` HTTPS, non il riepilogo completo degli ultimi sei test.
- 72.000 misurazioni del benchmark esteso su due PC (36.000 per PC), escluso il warm-up.
- 4 server: HTTP (18080), HTTPS (8443), mTLS (9443), mTLS + CRL (9444).
- Riduzione della latenza mediana mTLS tramite connessioni persistenti: **86,5%** sul PC 1 e **91,3%** sul PC 2.

| Protocollo | PC 1 nuova | PC 1 persistente | PC 2 nuova | PC 2 persistente |
|---|---:|---:|---:|---:|
| HTTP | 2,626 ms | 0,956 ms | 0,450 ms | 0,162 ms |
| HTTPS | 6,781 ms | 1,143 ms | 1,559 ms | 0,185 ms |
| mTLS | 8,770 ms | 1,185 ms | 2,285 ms | 0,199 ms |

![Latenza mediana](analisi/01_mediana.png)

## Struttura

- [`laboratorio/v0.2/`](laboratorio/v0.2): versione usata per il benchmark esteso.
- [`laboratorio/v0.3/`](laboratorio/v0.3): versione per i test di sicurezza, CRL e integrità AEAD.
- [`evidenze/`](evidenze): CSV grezzi, riepiloghi, ambiente sperimentale, PCAP passivi, screenshot e log.
- [`analisi/`](analisi): cinque grafici, CSV di confronto e script di verifica.
- [`documenti/`](documenti): PowerPoint definitivo (12 slide + 3 appendici) e guida all'esame, con tutti i 21 test. La relazione precedente all'estensione AEAD è conservata separatamente in `documenti/storico/`, non è la versione aggiornata dei risultati.
- [`DEMO.md`](DEMO.md): istruzioni per la demo.

## Riproduzione dei test (Windows / PowerShell)

Prerequisiti: Docker Desktop con WSL2, Docker Compose. Dalla radice del repository:

```powershell
cd laboratorio/v0.3
docker compose -p securenet-crl up -d --build
docker compose -p securenet-crl ps -a
```

Attendere `certs` Exited (0) e i quattro server in esecuzione. Usare **lo stesso nome di progetto** in tutti i comandi: altrimenti il client non condivide la rete dei server.

```powershell
docker compose -p securenet-crl run --rm client
docker compose -p securenet-crl run --rm client python advanced_tests.py
docker compose -p securenet-crl run --rm client python revocation_tests.py
docker compose -p securenet-crl run --rm -v "${PWD}/integrity_tests.py:/app/integrity_tests.py:ro" client python /app/integrity_tests.py
```

Esiti attesi: 7/7, 4/4, 4/4, 6/6. Per i test AEAD l'alterazione è controllata al confine TLS/TCP nel client di laboratorio, non un attacco MITM completo.

```powershell
docker compose -p securenet-crl logs --since 5m http-server https-server mtls-server
docker compose -p securenet-crl down
```

## Benchmark (v0.2)

Non avviare le due versioni contemporaneamente: condividono il tag locale dell'immagine. Dalla radice del repository, dopo l'arresto della v0.3:

```powershell
cd laboratorio/v0.2
docker compose -p securenet-bench up -d --build
docker compose -p securenet-bench run --rm client python benchmark.py --requests 200 --trials 30 --out /results/extended
docker compose -p securenet-bench down
```

3 protocolli × 2 modalità × 30 trial × 200 richieste = 36.000 misure per PC. I risultati ufficiali si trovano in `evidenze/PC1` e `evidenze/PC2`; le nuove esecuzioni scrivono in `results/extended`. CRL e alterazione AEAD sono escluse dal benchmark.

Dalla radice del repository, con Python 3 disponibile: `python analisi/verifica_csv.py`.

## Limiti

Ambiente locale, due dispositivi, richieste sequenziali e condizioni sperimentali differenti. Nessun test di disponibilità; CRL statica verificata durante nuovi handshake, senza disconnessione automatica delle connessioni attive. Nessun benchmark isolato della CRL o dello scambio ibrido post-quantistico. Il riuso delle connessioni riduce il costo di setup, ma politiche di rivalutazione della fiducia possono richiedere nuovi controlli o nuovi handshake: il relativo costo non è stato misurato.

## Sicurezza e uso didattico

Solo dati fittizi, nessuna porta pubblicata sull'host. Non utilizzare in produzione. Le chiavi private e i segreti delle sessioni non sono consegnati; vengono generati localmente quando necessario. Non pubblicare credenziali, chiavi o key log. I PCAP inclusi sono catture passive del laboratorio. I documenti di esame contengono le matricole degli autori: mantenere il repository privato salvo consenso esplicito alla pubblicazione.
