# 31 — Interazione e controllo dei dispositivi (Milestone 25)

Leggere informazioni, mostrare messaggi e impartire comandi ai dispositivi compatibili, dichiarando solo quello che il dispositivo supporta davvero. Decisioni in ADR-084; obiettivi, dipendenze e criteri in [29-ROADMAP-M19-M23.md](29-ROADMAP-M19-M23.md) §M25.

## 1. Stato
| Parte | Contenuto | Stato |
|---|---|---|
| 1 | Capacità (lettura, comandi, messaggi), messaggi a un dispositivo e a tutti i compatibili, storico | Implementata, testata solo con dati MOCK |
| 2 | Esecuzione dei comandi tramite Home Assistant | Pianificata |
| 3 | Adapter diretti (UPnP/SOAP, API dei produttori) | Pianificata, un ADR per adapter |
| 4 | Monitoraggio dello stato letto | Pianificata, dopo la M22 |

## 2. Architettura
```
Dashboard ──HTTPS──▶ Backend ──job firmato Ed25519 (long-poll esistente)──▶ Agent (LAN)
                       │                                                     │
                 device_messages                       verifica firma, scadenza, agent, reti
                 audit (senza testo)                   abilitazione locale, servizio esistente
                       ▲                                                     │
                       └──── esito SENT / FAILED (coda persistente) ◀────────┘
                                                                             ▼
                                                     Home Assistant ──▶ notify.<servizio> ──▶ TV / telefono
```
- Il backend non contatta mai i dispositivi né Home Assistant.
- L'agent riceve i messaggi come job firmati, sullo stesso canale delle scansioni (`kind: DEVICE_MESSAGE`).

## 3. Rilevamento delle capacità
Calcolate dal backend a ogni richiesta, solo da evidenze raccolte dalle scansioni.

| Capacità | Supportata quando | Fonte |
|---|---|---|
| Lettura | il dispositivo ha risposto con informazioni: Home Assistant, UPnP/SSDP, SNMP, mDNS, NetBIOS, TR-064 | `detected_protocols` dell'ultima scansione, inventario Home Assistant |
| Comandi | in Home Assistant ha entità di un dominio comandabile (`light`, `switch`, `media_player`, `climate`, `cover`, `lock`…) | domini delle entità letti dall'agent |
| Messaggi | Home Assistant ha un servizio `notify` del dispositivo **e** l'agent ha i messaggi abilitati | servizi `notify` letti dall'agent |

Comandi e messaggi sono dichiarati **solo con un collegamento `VERIFIED`** e una destinazione che Home Assistant lega al dispositivo.

Il collegamento è automatico (ADR-085); l'utente può, se vuole, confermarlo, revocarlo o correggerlo (ADR-086).

**1. Dispositivo SHSC ↔ dispositivo di Home Assistant: collegamenti conservati** (`device_links`, V027)

Ogni collegamento conserva: dispositivo di Home Assistant (id del registro), tipo (`MAC`, `IP`, `NAME`, `USER`), fonte (`AUTOMATIC`/`USER`), evidenza (MAC o IP), scansione di origine, ultima scansione, date di creazione, aggiornamento e verifica, stato con motivo. Ogni cambio di stato è un evento in `device_link_events`, con scansione o utente.

Evidenze, ricalcolate alla fine di ogni scansione che legge Home Assistant:
- **MAC** uno a uno: `VERIFIED` subito, alle condizioni di "Quando un MAC è una prova affidabile" (sotto);
- **IP** uno a uno: un'entità del dispositivo di Home Assistant riporta un IPv4 privato che la stessa scansione ha visto sul dispositivo SHSC. Fonti: lo stato di un'entità (sensore "Indirizzo IP Wi-Fi" dell'app Companion) o gli attributi `ip`, `ip_address`, `host`. Gli indirizzi pubblici vengono scartati dall'agent. Stato `PROBABLE`, anche dopo molte scansioni coerenti: diventa `VERIFIED` solo con la conferma dell'utente o con un MAC dei due lati (ADR-086, revisione 2026-11-23);
- **nome**: dispositivo di Home Assistant senza MAC con lo stesso nome di un solo dispositivo: `UNVERIFIED`, mai verificato automaticamente.

| Stato | Comandi/messaggi | Quando |
|---|---|---|
| `VERIFIED` | sì | MAC dei due lati, conferma o correzione dell'utente |
| `PROBABLE` | no (`LINK_PROBABLE`) | solo IP, in qualunque numero di scansioni |
| `UNVERIFIED` | no (`LINK_NOT_VERIFIED`) | solo nome |
| `SUSPENDED` | no (`LINK_SUSPENDED` o `AMBIGUOUS_LINK`) | vedi motivi sotto |
| `REVOKED` | no | revocato dall'utente: mai ricreato automaticamente |

Motivi di sospensione:
- `IP_CHANGED`: l'indirizzo è cambiato, o il dispositivo è stato visto senza l'evidenza;
- `REASSIGNED`: il dispositivo di Home Assistant ora corrisponde a un altro dispositivo (riassegnazione DHCP). Il nuovo dispositivo parte da `PROBABLE`, mai `VERIFIED` subito;
- `CONTRADICTED`: una scansione lega uno dei due lati a un altro dispositivo (vale anche per i collegamenti dell'utente);
- `AMBIGUOUS`: l'evidenza corrisponde a più dispositivi;
- `MAC_NOT_SEEN`, `NAME_CHANGED`, `SUPERSEDED` (sostituito da una scelta dell'utente).

Un collegamento sospeso torna `PROBABLE` quando una scansione successiva trova un'evidenza pulita per IP, e resta tale finché l'utente non lo conferma; torna `VERIFIED` solo con un MAC dei due lati o con la conferma dell'utente. Senza nuove evidenze (dispositivo non visto) lo stato non cambia.

**Quando un MAC è una prova affidabile** (unica evidenza automatica che dà `VERIFIED`):
1. Home Assistant lo riporta come connessione `mac` nel registro del dispositivo (non è dedotto da nome, IP o titolo);
2. coincide con il MAC principale o con quello di un'interfaccia del dispositivo nell'inventario della casa;
3. la corrispondenza è uno a uno: se lo stesso MAC o lo stesso dispositivo di Home Assistant porta a più dispositivi, il collegamento è sospeso (`AMBIGUOUS`);
4. la coppia non è stata revocata dall'utente.

**MAC randomizzati** (bit "amministrato localmente", es. indirizzo Wi-Fi privato di telefoni e tablet): l'inventario li riconosce (`mac_randomized`, vedi [17](17-DEVICE-FINGERPRINTING.md)), ma il collegamento oggi li tratta come gli altri MAC. Se Home Assistant e la scansione vedono lo stesso MAC privato, il collegamento è `VERIFIED`. Questo è accettabile per l'identità: è lo stesso indirizzo hardware visto dai due lati, e due dispositivi con lo stesso MAC casuale sono improbabili. Non garantisce però la stabilità:
- un MAC privato "non persistente" cambia nel tempo o per rete: il collegamento si sospende (`MAC_NOT_SEEN`) o non viene ricreato, e serve una nuova evidenza o la conferma dell'utente;
- Home Assistant può conservare nel registro un MAC privato non più in uso: non collega niente finché non ricompare;
- nessun messaggio parte su un MAC che la scansione non ha associato al dispositivo: l'invio richiede sempre un collegamento `VERIFIED` e il controllo della destinazione su Home Assistant prima dell'invio.

**Azioni dell'utente** (facoltative, permesso `device:classify`, conferma esplicita, audit):
- conferma: `VERIFIED` con fonte `USER`; gli altri collegamenti attivi dei due lati vengono sospesi (`SUPERSEDED`);
- revoca: `REVOKED`;
- correzione: collega il dispositivo a un dispositivo di Home Assistant dell'ultimo inventario.

**2. Dispositivo di Home Assistant ↔ destinazione notify** (scelta dall'agent con un'evidenza di attribuzione, ADR-086):
1. `ENTITY_DEVICE`: l'entità `notify.<oggetto>` che il registro delle entità assegna al dispositivo, se è una sola; si invia con `notify.send_message` solo a quell'entità;
2. `CONFIG_ENTRY`: il servizio legacy che l'integrazione chiama come il titolo della voce di configurazione del dispositivo, solo se quella voce ha solo quel dispositivo e il servizio esiste:
   - app Companion (`mobile_app`): `mobile_app_<titolo>`;
   - LG webOS (`webostv`): `<titolo>`.

Regole comuni:
- mai per somiglianza di nome, mai perché è "l'unico servizio disponibile";
- senza l'evidenza (agent precedente) la destinazione non viene usata: `NOTIFY_NOT_ATTRIBUTED`;
- una destinazione rivendicata da due dispositivi non viene assegnata a nessuno; lato backend diventa `AMBIGUOUS_LINK` per entrambi.

Registro, entità e voci di configurazione si leggono con tre template di sola lettura. Se un Home Assistant vecchio non supporta il secondo o il terzo, l'inventario arriva comunque, ma senza destinazioni.

Casi tipici:
- telefono Android con l'app Companion e il sensore IP Wi-Fi attivo: collegato per IP (probabile; verificato solo se l'utente conferma), messaggi tramite la sua voce `mobile_app`;
- TV LG webOS: collegata per MAC o per IP, messaggi tramite la sua voce di configurazione;
- iPhone senza sensore IP e senza MAC in Home Assistant: "collegato per nome", senza messaggi finché l'utente non lo conferma.

**Stati delle capacità**:
- `SUPPORTED`;
- `DISABLED` (possibile, ma messaggi disattivati sull'agent);
- `NOT_SUPPORTED`, sempre con motivo: `NO_HOME_ASSISTANT`, `NOT_IN_HOME_ASSISTANT`, `NO_NOTIFY_SERVICE`, `NOTIFY_NOT_ATTRIBUTED`, `NO_CONTROLLABLE_ENTITIES`, `LINK_PROBABLE`, `LINK_NOT_VERIFIED`, `LINK_SUSPENDED`, `AMBIGUOUS_LINK`.

**Alternative mostrate** quando un dispositivo non può ricevere messaggi:
- `OWNER_NOTIFICATION` (avvisi al proprietario);
- `HOME_ASSISTANT_TV`, `HOME_ASSISTANT_COMPANION`, `HOME_ASSISTANT_TTS`, `ENABLE_ON_AGENT`, `ADD_TO_HOME_ASSISTANT`.

Nessuna funzione viene simulata.

## 4. Messaggi
- **Un dispositivo**: dal dettaglio, titolo facoltativo (≤ 60) e testo (1–500, senza caratteri di controllo), casella di conferma obbligatoria.
- **Tutti i compatibili**:
  - l'anteprima elenca destinatari ed esclusi con il motivo e restituisce un `previewToken` (SHA-256 di casa, testo e destinatari);
  - l'invio richiede token e conferma; se destinatari o testo cambiano, `409 PREVIEW_CHANGED`;
  - massimo 50 destinatari.
- **Consegna**:
  - il job scade dopo 10 minuti (poi `EXPIRED`);
  - il messaggio registra il dispositivo di Home Assistant del collegamento (`ha_device_id`);
  - **verifica prima di ogni invio, nel backend**: quando l'agent prende il job, il backend ricalcola collegamento e destinazione. Se il collegamento non è più `VERIFIED` verso lo stesso dispositivo di Home Assistant, il messaggio fallisce con `LINK_CHANGED`, senza partire; se è cambiata la destinazione, `TARGET_CHANGED`;
  - **verifica prima di ogni invio, nell'agent**: rilegge da Home Assistant le stesse evidenze dell'inventario e invia solo se la destinazione è ancora legata a quel dispositivo e a nessun altro, altrimenti `NOTIFY_TARGET_MISMATCH`, senza chiamare alcun servizio;
  - poi chiama solo `notify.<servizio>` (o `notify.send_message` sull'entità) e riporta `SENT` (accettato da Home Assistant) o `FAILED` con codice;
  - codici di errore: `HA_OUT_OF_SCOPE`, `HA_UNREACHABLE`, `HA_AUTH_FAILED`, `NOTIFY_SERVICE_MISSING`, `NOTIFY_TARGET_MISMATCH`, `HA_REJECTED`, `MESSAGES_DISABLED_ON_AGENT`, `LINK_CHANGED`, `TARGET_CHANGED`, `DEVICE_REMOVED`.
- **Limite**: 60 messaggi all'ora per casa (`429 MESSAGE_RATE_LIMIT`).
- **Storico**: ultimi 100 messaggi della casa con esito. Il testo resta solo in `device_messages` (V025, RLS, cancellato con la casa).

## 5. API
| Metodo | Percorso | Permesso | Note |
|---|---|---|---|
| GET | `/api/v1/homes/{homeId}/device-capabilities` | `device:read` | capacità di tutti i dispositivi |
| GET | `/api/v1/devices/{deviceId}/capabilities` | `device:read` | |
| POST | `/api/v1/devices/{deviceId}/messages` `{title?, message, confirm}` | `device:message` | `202`; `400 CONFIRMATION_REQUIRED`/`INVALID_MESSAGE`; `409 MESSAGE_NOT_SUPPORTED`/`MESSAGES_DISABLED_ON_AGENT`/`AGENT_OFFLINE`; `429` |
| POST | `/api/v1/homes/{homeId}/messages/preview` `{title?, message}` | `device:message` | destinatari, esclusi, `previewToken` |
| POST | `/api/v1/homes/{homeId}/messages/broadcast` `{title?, message, previewToken, confirm}` | `device:message` | `202`; `409 PREVIEW_CHANGED`/`NO_RECIPIENTS` |
| GET | `/api/v1/homes/{homeId}/messages` | `device:read` | storico |
| POST | `/api/v1/agent/messages/{id}/result` `{status, errorCode?}` | agent | `SENT` o `FAILED` |
| GET | `/api/v1/homes/{homeId}/device-links` | `device:read` | collegamenti con stato, fonte, evidenza, scansioni, date; dispositivi di Home Assistant dell'ultimo inventario |
| GET | `/api/v1/device-links/{id}/events` | `device:read` | storico del collegamento (azione, stati, motivo, scansione o utente) |
| POST | `/api/v1/device-links/{id}/confirm` `{confirm}` | `device:classify` | `VERIFIED` dall'utente |
| POST | `/api/v1/device-links/{id}/revoke` `{confirm}` | `device:classify` | `REVOKED` |
| PUT | `/api/v1/devices/{deviceId}/home-assistant-link` `{haDeviceId, confirm}` | `device:classify` | correzione; `400 UNKNOWN_HOME_ASSISTANT_DEVICE` |

- Le capacità includono `link` (id, dispositivo di Home Assistant, tipo, fonte, stato, motivo, evidenza, scansioni, date).
- Audit: `DEVICE_MESSAGE_SENT`, `DEVICE_MESSAGE_BROADCAST` (numero di destinatari ed esclusi), `DEVICE_MESSAGE_DELIVERY` (esito, dall'agent o dalla verifica prima dell'invio), `DEVICE_LINK_CONFIRMED`, `DEVICE_LINK_REVOKED`, `DEVICE_LINK_CORRECTED`. Mai il testo.
- Heartbeat: `capabilities.deviceControl: ["HA_NOTIFY"]` quando il proprietario ha abilitato i messaggi e Home Assistant è configurato.

## 6. Agent
- `shsc-agent messages enable|disable|show`: predefinito disattivato. Serve Home Assistant configurato (`shsc-agent homeassistant set`); dopo una modifica si riavvia l'agent.

### Configurazione necessaria
Nulla di questo viene fatto in automatico da SHSC: lo fa il proprietario.

**Home Assistant**
1. Raggiungibile dall'agent con un indirizzo IP dentro una rete **già autorizzata** della casa. Se è fuori, i messaggi falliscono con `HA_OUT_OF_SCOPE`: SHSC non modifica le reti autorizzate.
2. Un token di accesso a lunga durata (Profilo → Sicurezza), meglio di un utente dedicato a SHSC.
3. Sul dispositivo che deve ricevere i messaggi: l'app Home Assistant Companion installata e registrata. Crea il servizio `notify.mobile_app_<nome>`; verificalo in Strumenti per sviluppatori → Azioni. La voce dell'integrazione "Mobile App" deve avere il titolo da cui deriva il servizio (non rinominarla in modo diverso dal servizio).
4. Perché l'associazione sia verificabile, Home Assistant deve conoscere il MAC del dispositivo (connessione `mac` nel registro) **oppure** il suo indirizzo IP. Per i telefoni Android basta attivare nell'app Companion il sensore "Indirizzo IP Wi-Fi". Con il solo IP il collegamento resta probabile: per ricevere messaggi va confermato dall'utente. Senza MAC né IP il dispositivo risulta "collegato per nome" e riceve messaggi solo se l'utente conferma il collegamento.
5. Nomi dei dispositivi Companion diversi tra loro: due dispositivi con lo stesso nome non ricevono messaggi.

**Agent** (sul PC dell'agent, nella cartella di stato in uso):
1. `shsc-agent homeassistant set --url http://<IP>:8123`, con il token passato su stdin; `shsc-agent homeassistant show` per controllare.
2. `shsc-agent messages enable`, poi `shsc-agent messages show`.
3. Riavvio dell'agent: l'heartbeat dichiara `deviceControl: ["HA_NOTIFY"]`.
4. Una scansione avviata dalla dashboard: l'agent rilegge registro e servizi `notify`, e le capacità si aggiornano.
5. Per tornare alla sola lettura: `shsc-agent messages disable` e riavvio. I messaggi in coda scadono dopo 10 minuti.

**Account SHSC**: il permesso `device:message` (non disponibile per `READ_ONLY`).
- **Lettura** (a ogni scansione, sola lettura): `GET /api/services` per i servizi `notify` e i domini delle entità nel template del registro.
- **Scrittura**: solo `notify.<servizio>` di un job firmato.
  - il nome del servizio accetta solo `[a-z0-9_]`, quindi niente percorsi o altri domini;
  - il testo non viene mai registrato nei log;
  - l'esito passa dalla coda persistente.

## 7. Sicurezza
| Requisito | Come |
|---|---|
| Sola lettura predefinita | messaggi disattivati finché il proprietario non li abilita sull'agent; comandi solo rilevati |
| Autorizzazione e conferma | permesso `device:message` (non `READ_ONLY`), `confirm: true` obbligatorio, anteprima con token per l'invio a tutti |
| Credenziali protette | token di Home Assistant solo sull'agent (DPAPI), mai al backend |
| Reti autorizzate | il job elenca le reti autorizzate; l'agent contatta Home Assistant solo se è in una di esse |
| Integrità | job firmati Ed25519 con chiave fissata all'enrollment, per un solo agent, scadenza 10 minuti |
| Audit | invio, invio a tutti, esito di consegna; senza testo |
| Abuso | 60 messaggi all'ora per casa, 50 destinatari per invio, testo breve senza caratteri di controllo |

## 8. Test
- Backend `DeviceMessagesTest` **[MOCK]**:
  - capacità (MAC, nome non verificato, ambiguità, solo comandi, nessun canale);
  - invio rifiutato per i collegamenti non verificati o ambigui;
  - invio a tutti con esito parziale (uno `SENT`, uno `FAILED HA_REJECTED`) e storico;
  - ogni job consegnato porta solo il servizio del destinatario confermato; nessun job in più;
  - esito definitivo (risposta diversa `409`, stato non valido `400`), agent di un'altra casa `404`;
  - sola lettura predefinita;
  - conferma e testo;
  - job firmato con le reti;
  - esito;
  - anteprima e token;
  - isolamento tra tenant;
  - IP sempre probabile, anche dopo più scansioni; verificato solo con la conferma del proprietario; servizio senza evidenza di attribuzione mai usato (`NOTIFY_NOT_ATTRIBUTED`); il job porta `haDeviceId`.
- Backend `LinkPlannerTest` **[MOCK]**: IP sempre probabile in cinque scansioni consecutive, collegamento IP già verificato con la regola precedente riportato a probabile (`IP_ONLY`), MAC che verifica un collegamento IP, MAC verificato subito, telefono offline con IP conservato (resta probabile), cambio IP (sospeso, poi solo probabile), dispositivo visto senza evidenza o non visto, riassegnazione DHCP, ambiguità, revoca mai ripristinata, collegamento dell'utente mantenuto o contraddetto, nome non verificato e cambiato.
- Backend `DeviceLinksTest` **[MOCK]**: tre scansioni IP coerenti sempre probabili (messaggio rifiutato), telefono offline, riassegnazione DHCP, ritorno a probabile, conferma dell'utente, messaggio in coda bloccato con `LINK_CHANGED` dopo una contraddizione, eventi del collegamento, revoca non ripristinata da una scansione, correzione e conferma dell'utente con audit, isolamento tra tenant (lettura, eventi, conferma, revoca, correzione: `404`).
- Agent:
  - `homeassistant/notify_test.go` **[MOCK]**: attribuzione `ENTITY_DEVICE`/`CONFIG_ENTRY`, id del dispositivo, nessuna destinazione senza evidenze, chiamata del solo servizio indicato, verifica prima dell'invio (destinazione di un altro dispositivo, ambigua, non attribuita, id mancante o non valido: `NOTIFY_TARGET_MISMATCH` senza chiamate), rifiuti di percorso, dominio, testo, servizio sparito, fuori ambito, token errato;
  - `scan/message_test.go`: firma, agent, scadenza, reti, disattivato per default, esito in coda.
- Angular `devices.page.spec.ts`: colonna e sezione capacità, stato del collegamento e conferma con casella esplicita, invio con conferma, alternative, anteprima e invio a tutti.
- Angular `network-map.page.spec.ts`: rete dell'ultima scansione per prima, dispositivi delle scansioni precedenti mantenuti, selezione di un'altra rete autorizzata.

## 9. Limiti
- Mai provato con un Home Assistant o un TV reali.
- `SENT` significa accettato da Home Assistant, non visto dall'utente.
- L'app Companion consegna tramite il servizio push di Home Assistant (fuori dalla LAN).
- Dispositivi senza Home Assistant non hanno ancora un canale: TV LG/Samsung diretti, Kodi, UPnP sono nella parte 3.
- Android TV "Notifications for Android TV" non crea un dispositivo in Home Assistant: non è associabile.
- La regola LG webOS (servizio = slug del titolo della voce) è presa dal comportamento attuale dell'integrazione e non è stata provata su una TV reale.
- Un sensore IP di Home Assistant non aggiornato (telefono spento) può far collegare un altro dispositivo che ha preso quell'indirizzo: resta `PROBABLE` anche se la situazione si ripete, quindi non riceve messaggi senza la conferma dell'utente. Il vecchio collegamento viene comunque sospeso (`REASSIGNED`) e l'agent verifica la destinazione sul dispositivo di Home Assistant prima di inviare.
- I collegamenti esistono dalla prima scansione con Home Assistant fatta dopo V027: prima di quella, nessun dispositivo riceve messaggi.
- La verifica dell'agent prima dell'invio richiede che il template delle evidenze funzioni: con un Home Assistant vecchio non si invia nulla.
- App Flutter: non ancora aggiornata.
