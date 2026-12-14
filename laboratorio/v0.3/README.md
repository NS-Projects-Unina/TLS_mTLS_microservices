# SecureNet Lab v0.3 — revoca dei certificati

Laboratorio didattico isolato: rete interna Docker, nessuna porta pubblicata sull’host, solo identità e dati fittizi. Non è un sistema di produzione. La PKI RSA è generata all’avvio, la CA è effimera e le sue chiavi non sono distribuite. Il client contiene anche credenziali negative di prova. Mai condividere chiavi private o segreti di sessione.

## Avvio (PowerShell)

Dalla cartella v0.3, con Docker Desktop attivo e gli altri laboratori arrestati:

```powershell
docker compose -p securenet-crl up -d --build
docker compose -p securenet-crl ps -a
docker compose -p securenet-crl run --rm client
docker compose -p securenet-crl run --rm client python advanced_tests.py
docker compose -p securenet-crl run --rm client python revocation_tests.py
```

Attendere che certs termini con codice 0 e che i quattro server risultino in esecuzione. Attesi 7/7, 4/4 e 4/4 PASS. Esiti effettivi raccolti in `../../evidenze/test/output_test.txt`.

## Esperimento CRL

Il certificato `client.crt` viene revocato per seriale con motivazione keyCompromise. Il server mTLS 9443 non controlla la revoca (baseline intenzionale); il server mTLS+CRL 9444 carica la CRL firmata e usa `VERIFY_CRL_CHECK_LEAF`. Il certificato sostitutivo `backup-client.crt` ha la stessa identità CN=client ma altro seriale e chiave. Guest è autenticato ma non autorizzato. La CRL è locale (7 giorni), controllata nei nuovi handshake, senza aggiornamento dinamico, OCSP o disconnessione delle sessioni già stabilite. La CRL non è inclusa nel benchmark.

## Catture

```powershell
docker compose -p securenet-crl run --rm client python capture.py http
docker compose -p securenet-crl run --rm client python capture.py https
docker compose -p securenet-crl run --rm client python capture.py mtls
```

Aprire i PCAP in Wireshark. Per ispezione controllata, solo con traffico fittizio:

```powershell
New-Item -ItemType Directory -Force .\results\inspection
docker compose -p securenet-crl run --rm -e SSLKEYLOGFILE=/results/inspection/https.keys.log client python capture.py https --out /results/inspection
docker compose -p securenet-crl run --rm -e SSLKEYLOGFILE=/results/inspection/mtls.keys.log client python capture.py mtls --out /results/inspection
```

Associare il key log della stessa cattura in Wireshark: Edit > Preferences > Protocols > TLS. Per il certificato client compresso usare `tls.handshake.type == 25`, per CertificateRequest `== 13`, per CertificateVerify `== 15`. Non pubblicare né esportare i key log. Non abilitarli durante i benchmark.

## Prestazioni

I risultati ufficiali si riferiscono alla v0.2, da avviare separatamente. Non mescolare misure v0.2/v0.3.

## Arresto

`docker compose -p securenet-crl down` conserva la PKI. I certificati durano 30 giorni e la CRL 7 giorni. Per rigenerare la PKI scaduta, usare `docker compose -p securenet-crl down -v` e `docker compose -p securenet-crl up -d --build` (elimina solo i volumi del progetto con questo nome). I file results/ sul PC non vengono cancellati. I file sorgente Python e Compose sono invariati rispetto alla versione v0.3 verificata; questo README aggiorna la documentazione.

## Test di integrità AEAD (T16–T21)

Con lo stesso progetto Compose attivo, dalla cartella v0.3:

```powershell
docker compose -p securenet-crl run --rm -v "${PWD}/integrity_tests.py:/app/integrity_tests.py:ro" client python /app/integrity_tests.py
```

Attesi 6/6. L'alterazione controllata avviene dopo la cifratura e prima dell'invio al socket; non è un MITM completo. Gli autori hanno confermato l'esito; vedere `../../evidenze/test/LEGGIMI_AEAD.md` per le evidenze conservate.
