# 32 — CVE e vulnerabilità (M21)

Decisioni: ADR-089. Base M10–M11: `docs/19-SECURITY-ANALYSIS.md`, `docs/20-RISK-ENGINE.md`. Identificazione dei dispositivi: M20 (ADR-076).

## 1. Obiettivo e perimetro
- Per ogni problema: gravità, CVE, evidenze, spiegazione IT/EN e rimedio concreto (aggiornamento con pagina del produttore, disattivazione del servizio, isolamento del dispositivo).
- CVE associate sia ai servizi di rete (banner, M10) sia al modello e al firmware del dispositivo (M20).
- Una CVE è **confermata** solo con prodotto e versione verificati; altrimenti è **da verificare**: mostrata a parte, peso 0 nel punteggio.
- Esclusioni per singola CVE su un singolo dispositivo, tracciate e reversibili.
- Fuori perimetro: test attivi sui dispositivi (nessun exploit), servizi a pagamento, esclusioni globali per CVE.

## 2. Fonti
| Feed | Contenuto | Uso |
|---|---|---|
| NVD | CVE, CVSS (4.0 → 3.1 → 3.0 → 2), CWE, criteri CPE con intervalli e piattaforme AND | abbinamento, gravità, spiegazione |
| CISA KEV | CVE sfruttate attivamente | gravità +1 livello, rischio ×1,5, priorità |
| FIRST EPSS | probabilità di sfruttamento | solo priorità |

- Sincronizzazione avviata da un amministratore della piattaforma (`vulnerability_feed_status`). Il NVD viene interrogato per i prodotti del dizionario curato: servizi, hardware e firmware dei dispositivi.
- Dalla V028 ogni criterio di una configurazione AND memorizza in `platform_cpes` gli altri componenti (`vendor:product`); `*` = componente non memorizzabile, piattaforma sconosciuta. Serve una nuova sincronizzazione dopo la migrazione.

## 3. Abbinamento
**Servizi (M10, invariato)**: `CpeDictionary.lookup(servizio, prodotto)`; il nome del prodotto deve corrispondere per intero; mai il solo produttore.

**Dispositivo (M21)**: sezione `devices` di `vulnintel/cpe-dictionary.json`.
- Ogni voce: `hardware` (CPE NVD dell'hardware), `aliases` (altri `vendor:product` dello stesso hardware, ad esempio il CPE ricavato da produttore e modello), `firmware` (CPE NVD del firmware), `versionPattern` facoltativo.
- Il campo CPE di M20 deve essere l'hardware o un alias **per intero**. Un dispositivo fuori dal dizionario non riceve CVE hardware/firmware.
- Versione: campo FIRMWARE di M20; si toglie solo una `v` iniziale; con `versionPattern` (una sola parte catturata) si estrae la versione NVD. Una stringa non confrontabile (spazi, numero di build) equivale a versione sconosciuta.
- Criteri: quelli dell'hardware e del firmware. Un criterio AND la cui piattaforma nota è un altro hardware viene scartato.
- Qualità (`VulnerabilityMatcher`): `EXACT_VERSION`, `VERSION_RANGE` (limiti confrontabili), `PRODUCT_ONLY` (versione sconosciuta o criterio senza limiti); versione nota fuori da ogni intervallo = nessun abbinamento; criterio con versione `-` = nessun abbinamento.
- **Doppioni**: un solo problema per dispositivo e CVE. Vince l'abbinamento più forte (confermato > con versione > solo prodotto); a parità il servizio, così i problemi M10 non cambiano. Una CVE di un servizio su più porte mantiene un problema per porta (come M10).
- Regole: `cve.version-match`, `cve.product-only` (servizi), `cve.device-firmware`, `cve.device-product-only` (dispositivo). Versione delle regole CVE: 2.

## 4. Confermata o da verificare
Classificazione in `findings/CveVerification`.

| Motivo | Origine | Quando |
|---|---|---|
| `CPE_CONFLICT` | dispositivo | le fonti M20 indicano CPE diversi |
| `CPE_PROBABLE` | dispositivo | CPE non `VERIFIED` (sempre, se ricavato da produttore e modello e non confermato) |
| `CPE_ALIAS` | dispositivo | il CPE è un alias, non l'hardware NVD |
| `FIRMWARE_UNKNOWN` | dispositivo | nessuna versione del firmware |
| `FIRMWARE_CONFLICT` | dispositivo | versioni del firmware in conflitto |
| `FIRMWARE_PROBABLE` | dispositivo | firmware non `VERIFIED` |
| `VERSION_UNPARSABLE` | dispositivo | firmware non leggibile come versione NVD |
| `SERVICE_UNCONFIRMED` | servizio | servizio non identificato con certezza |
| `VERSION_INCOMPLETE` | servizio | versione del banner senza major.minor o non numerica (`9`, `for_Windows_8.1`) |
| `SERVICE_DISTRO_BUILD` | servizio | banner di distribuzione o produttore (`Ubuntu-3ubuntu13.5`, `Debian-2+deb12u3`, `(Debian)`): correzioni probabilmente retroportate |
| `VERSION_NOT_RELIABLE` | servizio | versione da intestazione HTTP/RTSP (dizionario `MEDIUM`) |
| `PRODUCT_ONLY` | entrambe | versione sconosciuta o criterio senza limiti |
| `PLATFORM_UNKNOWN` | entrambe | configurazione AND con piattaforma non verificabile |
| `DISPUTED` | entrambe | CVE contestata (`** DISPUTED **`) |
| `SERVICE_BANNER_ONLY` | servizio | in tutti gli altri casi: la versione viene solo dal banner, il livello di patch non è verificabile |

- **Le CVE di un servizio non sono mai confermate** (ADR-090): il banner dichiara la versione upstream, non le patch retroportate (Ubuntu, Debian, Alpine, RHEL). Il banner completo (`ServiceBanner`, da `evidence.banner` o `evidence.server`) è nelle evidenze del problema. V029 riclassifica quelle confermate prima.
- Confermata (solo firmware/hardware del dispositivo): tipo `CONFIRMED_VULNERABILITY`, confidenza alta.
- Da verificare: tipo `VULNERABILITY_TO_VERIFY`, confidenza media (con versione) o bassa (piattaforma, solo prodotto).
- I problemi CVE salvati prima di M21 (`POTENTIAL_RISK` delle regole `cve.version-match` e `cve.product-only`) sono convertiti in `VULNERABILITY_TO_VERIFY` dalla migrazione V028: stessa classificazione di una nuova analisi. Le regole di configurazione `POTENTIAL_RISK` non cambiano. Verificato da `MigrationV028UpgradeTest` (database a V027 con dati, poi V028).
- Le CVE da verificare non generano avvisi "nuovo problema" (un avviso aperto prima di M21 viene chiuso) e nella Panoramica non sono contate per gravità né come KEV: hanno un conteggio separato (`toVerifyFindings`).
- Eccezione (ADR-091): una CVE di servizio da verificare presente nel catalogo KEV genera un avviso prioritario `KEV_TO_VERIFY` (uno per dispositivo e CVE), sempre indicato come "da verificare" e senza peso nel punteggio. Si chiude con l'esclusione della CVE, il falso positivo o il rischio accettato, la risoluzione del problema o l'uscita dal catalogo KEV ([22-ALERTS-REPORTS.md](22-ALERTS-REPORTS.md) §1).

## 5. Priorità
`punteggio = 6 × CVSS + 25 (se KEV) + fascia EPSS`, massimo 100. Fasce EPSS: 0 sotto 0,01; 5 sotto 0,1; 10 sotto 0,5; 15 da 0,5.

| Livello | Condizione |
|---|---|
| P1 Urgente | in KEV, oppure ≥ 70 |
| P2 Alta | 50–69 |
| P3 Media | 30–49 |
| P4 Bassa | < 30 |

| Esempio | Calcolo | Livello |
|---|---|---|
| CVSS 9,8, EPSS 0,6 | 58,8 + 15 = 74 | P1 |
| CVSS 9,8, EPSS 0,001 | 59 | P2 |
| CVSS 7,5, EPSS 0,2 | 45 + 10 = 55 | P2 |
| CVSS assente | 30 (segnalato) | P3 |

- Calcolata alla lettura (`VulnerabilityPriority`), nessuna colonna salvata; per un problema con più CVE nessuna priorità.
- Per le CVE da verificare è "indicativa" e l'elenco le mostra sempre dopo le confermate.
- Non entra nel punteggio di rischio.

## 6. Rischio
- Modello `2026.11-2`: `VULNERABILITY_TO_VERIFY` pesa 0; tutti gli altri pesi invariati (docs/20).
- Esclusioni: il problema della CVE esclusa è `FALSE_POSITIVE` o `ACCEPTED_RISK`, quindi fuori dal punteggio come prima.
- Non regressione: `RiskEngineTest.vulnerabilitiesToVerifyWeighNothing` verifica che aggiungere CVE da verificare non cambi punteggio né deduzioni.
- Dati esistenti: dopo V028 i problemi CVE non confermati pesano 0 come quelli nuovi. Le istantanee di rischio già calcolate restano (storico, modello `2026.11-1`); il punteggio corrente si aggiorna alla scansione successiva o a un cambio di stato di un problema.

## 7. Spiegazioni e rimedi
- **CWE**: `findings.cwe.CWE-n` (IT/EN), prima CWE della CVE; `findings.cwe.other` se manca o non è in elenco.
- **Rimedio** (`Remediation`), salvato nei parametri del problema dall'analisi:
  1. `UPDATE_FIRMWARE`: l'intervallo NVD indica la prima versione corretta (`fixedVersion`; `fixedAfter` se il limite è incluso);
  2. `DISABLE_SERVICE`: CVE di un servizio senza correzione nota;
  3. `ISOLATE_DEVICE`: CVE in KEV senza correzione nota;
  4. `CHECK_VENDOR`: altri casi.
- **Pagina del produttore**: `vulnintel/vendor-support.json`, per nome NVD del produttore. All'avvio: solo HTTPS, nessuna credenziale nell'URL, host uguale a un dominio del produttore o suo sottodominio. Elenco curato a mano, da ricontrollare a ogni rilascio; nessun servizio esterno interrogato.

## 8. Esclusioni
Tabella `vulnerability_exclusions` (V028, RLS per tenant).

| Campo | Significato |
|---|---|
| `device_id`, `cve_id`, `home_id`, `tenant_id` | ambito: un dispositivo |
| `reason` | `FALSE_POSITIVE`, `VENDOR_PATCHED`, `NOT_APPLICABLE`, `MITIGATED`, `ACCEPTED_RISK` |
| `note` | obbligatoria, massimo 1000 caratteri |
| `matched_source`, `matched_product`, `matched_version` | abbinamento al momento dell'esclusione |
| `created_by`, `created_at` | chi e quando |
| `revoked_at`, `revoked_by`, `revoke_reason`, `revoke_note`, `new_version` | revoca (`USER` o `VERSION_CHANGED`) |

- Al massimo un'esclusione attiva per (dispositivo, CVE) (indice unico parziale).
- Righe mai modificate: un trigger permette solo di registrare la revoca, una volta. Lo storico sono le righe di (dispositivo, CVE).
- **Effetti**: il problema della sola CVE diventa `FALSE_POSITIVE` (motivi falso positivo, backport, non applicabile) o `ACCEPTED_RISK` (mitigata, rischio accettato), legato all'esclusione (`findings.exclusion_id`); cambiarne lo stato richiede di riattivare la CVE (`409 FINDING_EXCLUDED_BY_CVE`). Da un problema con più CVE la CVE viene tolta e l'analisi non la rimette.
- **Riattivazione**: dall'utente con nota; i problemi chiusi dall'esclusione tornano `OPEN` e il rischio viene ricalcolato.
- **Riattivazione automatica**: se l'analisi abbina la CVE, dalla stessa origine, su una versione diversa, l'esclusione si chiude con `VERSION_CHANGED` e la CVE torna valutabile.
- **Audit**: `VULNERABILITY_EXCLUDED`, `VULNERABILITY_REINSTATED` (anche dal sistema), con dispositivo, CVE, motivo, versioni.

## 9. API e permessi
| Metodo e percorso | Permesso |
|---|---|
| `POST /api/v1/devices/{deviceId}/vulnerabilities/{cveId}/exclusion` `{reason, note}` | `vulnerability:exclude` |
| `POST /api/v1/devices/{deviceId}/vulnerabilities/{cveId}/exclusion/revoke` `{note}` | `vulnerability:exclude` |
| `GET /api/v1/devices/{deviceId}/vulnerabilities/{cveId}/exclusions` | `finding:read` |
| `GET /api/v1/homes/{homeId}/vulnerability-exclusions?active=true` | `finding:read` |

- Errori: `CVE_NOT_MATCHED`, `ALREADY_EXCLUDED`, `NOT_EXCLUDED` (409); `INVALID_CVE`, `INVALID_EXCLUSION_REASON`, `NOTE_REQUIRED`, `INVALID_NOTE` (400).
- Risposte dei problemi e delle vulnerabilità arricchite con `priority`, `remediation` (tipo, versione corretta, pagina del produttore), `source`, `verification`, `verificationReason`, `cwe`, esclusione attiva. Dettaglio in `docs/05-API.md`.
- `vulnerability:exclude`: SUPER_ADMIN, ORGANIZATION_ADMIN, TECHNICIAN, CUSTOMER (come `finding:triage`); READ_ONLY no.

## 10. Interfaccia e report
- **Problemi**: tabella dei problemi e, separata, "Vulnerabilità da verificare"; priorità e rimedio con link al produttore; per ogni CVE verifica e motivo, origine, CWE, esclusione e riattivazione con storico.
- **Vulnerabilità**: sezioni confermate (per priorità), da verificare, escluse; filtri KEV, gravità, priorità, origine.
- **Report PDF**: conteggi senza le CVE da verificare; per ogni problema tipo di debolezza, rimedio e pagina del produttore; sezioni "Vulnerabilità da verificare" (con il motivo) e "CVE escluse" (motivo, nota, data). Testi copiati dai file i18n con `infrastructure/scripts/sync-report-texts.mjs`.

## 11. Dataset di riferimento e accettazione
- `backend/spring-boot-api/src/test/resources/vulnintel/cve-reference-dataset.json` (MOCK: produttore `mockvendor`, CVE-2099-*): casi con CPE verificato, probabile, alias, in conflitto, firmware probabile, con numero di build, già corretto, assente, dispositivo fuori dizionario, piattaforma AND propria, altrui e sconosciuta, CVE contestata.
- `CveReferenceDatasetTest`: 0 falsi positivi tra le confermate, nessuna confermata attesa mancante, CVE da verificare e assenti come previsto.
- Criteri di completamento M21: 0 falsi positivi sul dataset di riferimento; i18n IT/EN completa; non regressione di rischio e report (`RiskEngineTest`, `RiskScoreTest`, `ReportRendererTest`).
- **Casi reali NVD** (`NvdReferenceCasesTest`): record NVD API 2.0 scaricati il 25/11/2026 e salvati senza modifiche in `src/test/resources/vulnintel/nvd/`, letti dal parser di produzione: CVE-2023-1389 (TP-Link Archer AX21, KEV), CVE-2016-6277 (Netgear R7000 tra 11 modelli), CVE-2019-17621 (D-Link DIR-859, versioni `1.05b03` e `1.06b01 beta1`), CVE-2024-6387 e CVE-2023-38408 (OpenSSH). Verificano: solo i criteri dei prodotti del dizionario, piattaforma AND propria, limiti inclusi/esclusi, versione corretta non abbinata, alias e CPE probabile da verificare, firmware con numero di build non leggibile, modelli fuori dizionario ignorati.
- I nomi `vendor:product` dei 5 dispositivi del dizionario (hardware e firmware) sono stati controllati sul dizionario CPE NVD (25/11/2026): esistono tutti; gli alias (`tplink`, `d-link`, `asustek_computer`) non esistono nel NVD, come previsto.
- **Integrazione** (`CveExclusionIntegrationTest`, database PostgreSQL di test): CVE del firmware confermata, priorità P1, rimedio e CWE nell'API, conteggi della Panoramica, avvisi; esclusione con permessi (READ_ONLY 403, altro tenant 404), validazioni ed errori; problema chiuso dall'esclusione e triage bloccato; riattivazione automatica al cambio firmware e manuale con nota; storico immutabile (trigger) e RLS; problema risolto con il firmware corretto; CPE alias solo da verificare, senza avvisi né peso; esclusione di una CVE da un gruppo "solo prodotto" e suo ritorno dopo la riattivazione.

## 12. Limiti noti
- Intervalli NVD incompleti per molti firmware IoT: molte CVE resteranno da verificare.
- Firmware con numero di build o formati del produttore: da verificare finché non si aggiunge un `versionPattern` controllato sul NVD.
- Backport del produttore: mai dedotti, solo con esclusione `VENDOR_PATCHED`.
- Dizionario dei dispositivi e pagine dei produttori: piccoli e mantenuti a mano.
- Una conferma di CPE o firmware nella scheda del dispositivo ha effetto alla scansione successiva.
- Un'esclusione di una CVE in un gruppo "solo prodotto" che viene revocata dall'utente ricompare nel gruppo alla scansione successiva.
