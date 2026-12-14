# Scaletta demo e discussione

**Prima della demo:** Avviare v0.3 e verificare stato certs (Exited 0) e quattro server (Up). Se la PKI o CRL è scaduta, rigenerare i volumi del progetto; ciò non modifica i CSV già raccolti. Aprire la presentazione, gli screenshot e la cartella dei grafici. Non serve rilanciare 72.000 richieste davanti al docente.

## Studente 1 — architettura e protocollo
1. Spiegare obiettivi e threat model, Docker internal, PKI ed endpoint.
2. Mostrare HTTP Follow TCP Stream e HTTPS cifrato: confidenzialità e metadati.
3. ServerHello: supported_versions 0x0304, suite 0x1302, gruppo 0x11EC. Spiegare differenza fra scambio chiavi, AEAD e firma digitale.
4. mTLS: CertificateRequest, CompressedCertificate tipo 25 (zlib), CertificateVerify e Finished. Key log dell’endpoint, non attacco.

## Studente 2 — test, CRL e prestazioni
1. Eseguire `docker compose -p securenet-crl run --rm client` e `docker compose -p securenet-crl run --rm client python advanced_tests.py`.
2. Eseguire `docker compose -p securenet-crl run --rm client python revocation_tests.py`: stesso certificato revocato, 200 senza CRL e rifiuto con CRL; sostitutivo 200, guest 403.
3. Eseguire i test di integrità con il comando di montaggio di `integrity_tests.py` indicato nel README. Attesi 6/6; spiegare il rifiuto AEAD e il limite delle evidenze conservate.
4. Benchmark v0.2: 30 trial × 200 richieste × 6 scenari × 2 PC; setup, mediana, P95 e overhead. Confronti intra-PC, limiti del carico e della virtualizzazione.
5. Risultato: mTLS −86,5% / −91,3% con riuso. Non è TLS session resumption e non misura la CRL.

## Domande da preparare
- Perché HTTPS non autentica automaticamente il client? Perché il certificato client è richiesto solo in mTLS; l'autenticazione applicativa può essere separata.
- Perché guest riceve 403? La sua catena è attendibile, ma la policy richiede CN=client.
- Quale differenza c'è fra revoca e scadenza? La revoca invalida anticipatamente un seriale; la scadenza è il limite temporale del certificato.
- Perché TLS 1.2 appare in alcuni campi? Il legacy version resta 0x0303; la versione effettiva è supported_versions 0x0304.
- Perché CertificateRequest non appare senza key log? È dopo ServerHello, quindi normalmente cifrato in TLS 1.3.
- Il sistema è post-quantistico? Solo lo scambio chiavi osservato è ibrido; l'autenticazione resta RSA. Non abbiamo misurato l'overhead di ML-KEM isolatamente.
- Perché non includere CRL nel benchmark? È un esperimento di sicurezza separato; nessuna affermazione sul suo overhead.
- Perché non affermare che le differenze tra PC derivano dalla CPU? Hardware, Docker, WSL2, alimentazione e carico differiscono.
- Che cosa misura il P95? Il valore nearest-rank al 95° percentile; non equivale al massimo.
- Il riuso elimina l'handshake? Evita nuovi handshake per le richieste successive sullo stesso socket; il primo rimane.

- Perché non tenere aperte le connessioni indefinitamente? Le credenziali o le autorizzazioni possono cambiare; nuove verifiche possono ridurre il vantaggio prestazionale. Non abbiamo misurato tale costo.
