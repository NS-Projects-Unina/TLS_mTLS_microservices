# SecureNet Lab — Advanced v0.2

Laboratorio didattico isolato, nessuna porta pubblicata sull'host. Solo dati fittizi. Non è un sistema di produzione. La CA è effimera, l'identità applicativa usa il CN e la revoca non è implementata. I certificati sono condivisi solo entro i volumi del ruolo; il client contiene anche le identità negative di test. Non condividere chiavi private.

## Aggiornamento dalla v0.1 (PowerShell)
Nella vecchia cartella: `docker compose down -v` (elimina i volumi del laboratorio e la PKI). Conservare la vecchia cartella come backup. Estrarre questo archivio in una nuova directory, aprire la cartella SecureNet-Lab e lanciare:

```powershell
docker compose up -d --build
docker compose ps -a
docker compose logs certs http-server https-server mtls-server
docker compose run --rm client
docker compose run --rm client python advanced_tests.py
```
Attendere Listening sui tre server e certs terminato con exit 0. Attesi 7/7 + 4/4 PASS. I quattro test aggiuntivi verificano anche la causa TLS specifica del rifiuto. Eseguiti con successo in ambiente Python locale Linux; Docker Desktop e tcpdump non disponibili nell'ambiente di preparazione, quindi verificare su Windows.

## Catture di rete
```powershell
docker compose run --rm client python capture.py http
docker compose run --rm client python capture.py https
docker compose run --rm client python capture.py mtls
```
Aprire i file in results/ con Wireshark. Se necessario usare Analyze > Decode As e selezionare HTTP per TCP 18080 e TLS per TCP 8443/9443. Filtri: `tcp.port == 18080`, `tcp.port == 8443`, `tcp.port == 9443`, `tls.handshake.type == 1 || tls.handshake.type == 2`. Follow TCP Stream permette di vedere i dati HTTP; i record TLS cifrati non rendono leggibile il marker LAB_ONLY_DEMO_DATA. Non vengono esportate chiavi di sessione: in TLS 1.3 i messaggi di handshake successivi a ServerHello sono normalmente cifrati. La cattura riguarda esclusivamente il traffico del client di laboratorio.

## Benchmark
```powershell
docker compose run --rm client python benchmark.py --requests 100 --trials 5
```
3000 richieste misurate + warm-up. Stesso payload, richiesta GET /benchmark, sequenziali, una connessione nuova per richiesta oppure una persistente per blocco. Controllo status, payload e riuso del socket. Ordine dei blocchi pseudo-casuale e riproducibile, niente session resumption prevista (il codice si arresta se rilevata). setup_ms = DNS/TCP e, se presente, handshake TLS lato client; request_ms = invio GET fino a lettura completa; total_ms = somma; steady_request_ms esclude la prima richiesta per ogni blocco persistente. Mediana e p95 nearest-rank; per setup persistente solo 5 campioni: non inferire conclusioni forti dal p95. Le misure sono locali, non generalizzabili a produzione. Conservare CSV separati per PC e ripetizioni: ogni esecuzione sovrascrive i precedenti CSV. Annotare CPU, RAM, Windows, versioni Docker/Python/OpenSSL, carico, data e modalità di alimentazione. Non eseguire catture durante il benchmark.

## Arresto
`docker compose down` conserva la PKI. `docker compose down -v` la elimina. I file results/ sul PC non vengono cancellati da questi comandi.

## File
- generate_certs.py: CA effimere, certificati server/client, guest, foreign ed expired.
- server.py: endpoint /demo e /benchmark; TLS 1.3; mTLS e autorizzazione separata.
- client.py: 7 test originali; advanced_tests.py: 4 test negativi aggiuntivi.
- capture.py: tcpdump sul client e salvataggio PCAP.
- benchmark.py: misure raw e aggregate in CSV.
