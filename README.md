# SOC Assistant

## Presentazione del progetto

Ho sviluppato SOC Assistant per il corso di laurea in Informatica per le Aziende Digitali. Il progetto simula il lavoro di un analista del Security Operations Center (SOC) di **Puntozero S.r.l.**, un’azienda fittizia di servizi informatici e sicurezza digitale. Il database contiene solo dati sintetici.

## Obiettivi

L’assistente Leo aiuta l’analista a ricostruire la cronologia di una segnalazione, identificare la risorsa coinvolta e consultare la reputazione di un indicatore. L’operatore decide se aprire un incidente o aggiornare lo stato di una pratica e deve autorizzare ogni scrittura.

## Assistente Leo

L’analista scrive una richiesta al terminale. L’[harness](agente/harness.py) seleziona gli strumenti pertinenti, gestisce le risposte del modello locale e inoltra le chiamate al [server MCP](mcp_server/server.py). Il server delega l’accesso a SQLite al [back-end](backend/database.py).

Ogni richiesta avvia una nuova conversazione. Il limite è di cinque iterazioni, con la possibilità di un ulteriore riepilogo senza strumenti. Le modifiche confermate restano nel database tra una richiesta e la successiva.

## Strumenti e linguaggi utilizzati

Python 3.12, SQLite, SDK Python di Model Context Protocol, HTTPX, Ollama con `qwen2.5:3b` e Git.

## Struttura del progetto

| Percorso | Contenuto |
|---|---|
| [agente](agente/) | Ciclo, collegamento a Ollama e registrazione delle attività |
| [mcp_server](mcp_server/) | Server MCP e definizioni dei sei strumenti |
| [backend](backend/) | Schema SQL, inizializzazione e accesso ai dati |
| [data](data/) | Script per il caricamento dei dati sintetici |
| [tests](tests/) | Test automatici del back-end e dell’harness |
| `logs/` | Registro locale creato durante l’esecuzione |
| [diagrams](diagrams/) | Diagrammi in formato Mermaid e SVG |
| [screenshots](screenshots/) | Diagrammi, test automatici e prove funzionali |

## Requisiti

Per seguire i comandi in Windows PowerShell servono Python 3.12 con il launcher `py` e Ollama. È possibile scaricare il progetto come archivio oppure clonarlo con Git. Le versioni dei pacchetti Python sono fissate in [requirements.txt](requirements.txt).

## Installazione e configurazione

Chi usa Git può scaricare il progetto in PowerShell con questi comandi.

```powershell
git clone https://github.com/Roberto4380/SOC_Assistant.git
Set-Location .\SOC_Assistant
```

Chi ha già scaricato l’archivio può estrarlo e aprire PowerShell nella cartella che contiene `requirements.txt`. Tutti i comandi successivi si eseguono da quella cartella.

Creare un ambiente virtuale e installare le dipendenze. I comandi richiamano direttamente l’interprete dell’ambiente virtuale.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Configurazione di Ollama

Avviare Ollama, scaricare il modello e verificarne la presenza nell’elenco.

```powershell
ollama pull qwen2.5:3b
ollama list
```

Lasciare Ollama in esecuzione durante le prove funzionali. Il [provider](agente/llm_provider.py) si collega a `http://localhost:11434`.

## Inizializzazione del database

Al primo utilizzo, su una copia priva di `data/soc_assistant.db`, creare le otto tabelle e caricare i dati sintetici.

```powershell
.\.venv\Scripts\python.exe .\backend\init_db.py
.\.venv\Scripts\python.exe .\data\seed_db.py
```

Il campione iniziale contiene cinque segnalazioni, cinque risorse, sei indicatori, dieci eventi e tre incidenti. Eseguire il caricamento una sola volta per archivio. Ripeterlo sulla stessa base può duplicare gli eventi. Per confrontare esecuzioni indipendenti, conservare una copia dell’archivio appena popolato e lavorare su copie distinte.

## Avvio di SOC Assistant (LEO)

```powershell
.\.venv\Scripts\python.exe -m agente.harness
```

L’harness avvia il server MCP tramite `stdio` e ne acquisisce i sei strumenti. Quando compare `Tu:`, digitare una richiesta in linguaggio naturale e premere Invio. Per una prima consultazione si può usare la domanda di S01.

> Analizza ALERT-001. Quali accessi risultano, in quale ordine e su quale risorsa?

Se Leo chiede un chiarimento, riformulare la richiesta completa. Per chiudere la sessione digitare `esci`, `exit` o `quit`.

## Strumenti MCP disponibili

| Strumento | Operazione | Effetto |
|---|---|---|
| `recupera_segnalazione_sicurezza` | Cerca un avviso per codice | Lettura |
| `cerca_ioc` | Cerca un indicatore e la reputazione registrata | Lettura |
| `recupera_informazioni_risorsa` | Cerca la scheda di una macchina per hostname | Lettura |
| `analizza_eventi_sicurezza` | Elenca gli eventi di una segnalazione in ordine cronologico | Lettura |
| `crea_incidente_sicurezza` | Apre una pratica e la collega alle segnalazioni indicate | Scrittura |
| `aggiorna_stato_incidente` | Aggiorna lo stato di una pratica esistente e, se indicata, la risoluzione | Scrittura |

## Conferma delle operazioni

Prima della scrittura controllare lo strumento e i parametri mostrati. Digitare `s` per autorizzare o `n` per rifiutare. Un rifiuto blocca la proposta corrente. Le operazioni già concluse restano valide.

Per l’aggiornamento l’harness cerca un codice nel formato `INC-2026-002` e uno stato tra `open`, `investigating`, `resolved` e `closed`. La regola 20 invita Leo a chiedere solo le informazioni mancanti. Il filtro Python abilita lo strumento di aggiornamento quando riconosce l’intenzione, il codice e lo stato. Il codice INC-PW-005 usato per la creazione in S05 resta escluso dal filtro di aggiornamento perché manca il gruppo di quattro cifre dopo il prefisso.

## Registrazione delle attività

Il file locale `logs/attivita_agente.jsonl` raccoglie una riga JSON per evento. Per ricostruire una richiesta, seguire la sequenza da `avvio_ciclo` a `fine_ciclo`. In caso di scrittura, distinguere il consenso dell’utente dall’esito restituito dallo strumento.

Il riepilogo finale riporta i token di ingresso e uscita e la loro somma. Per calcolare il consumo di una prova utilizzare il totale una sola volta.

## Test automatici

Dopo il caricamento dei dati sintetici, avviare la suite dalla radice del progetto.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

I 39 test comprendono 20 verifiche del back-end, 12 delle funzioni dell’harness e 7 del ciclo agentico. I test del ciclo simulano le risposte del modello e della sessione MCP. Le schermate della [suite](screenshots/06_test_automatici.png) e del [riepilogo](screenshots/07_esito_test_automatici.png) documentano il collaudo precedente all’introduzione della domanda interattiva.

## Diagrammi e schermate

La cartella [diagrams](diagrams/) raccoglie i diagrammi di architettura, casi d’uso, classi, sequenza e schema entità-relazione. Nella radice di [screenshots](screenshots/) si trovano cinque immagini dei diagrammi e due dei test automatici. Le 37 schermate suddivise per scenario si trovano in [screenshots/Scenari](screenshots/Scenari/).

| Prova | Operazione documentata | Token totali |
|---|---|---:|
| [S01](screenshots/Scenari/S01/) | Cronologia degli accessi su SRV-DC01 | 7.540 |
| [S02](screenshots/Scenari/S02/) | E-mail sospetta e tentativo di accesso su WS-FIN01 | 8.094 |
| [S03](screenshots/Scenari/S03/) | Connessione e richiesta DNS su SRV-WEB01 | 8.999 |
| [S04](screenshots/Scenari/S04/) | Reputazione di un indicatore | 2.295 |
| [S05](screenshots/Scenari/S05/) | Creazione autorizzata di INC-PW-005 | 10.855 |
| [S06](screenshots/Scenari/S06/) | Aggiornamento autorizzato di INC-2026-002 | 4.085 |
| [S07](screenshots/Scenari/S07/) | Richiesta incompleta e chiarimento | 1.069 |
| [S08](screenshots/Scenari/S08/) | Errore del tool di creazione con un codice già presente | 7.397 |
| [S09](screenshots/Scenari/S09/) | Segnalazione assente | 2.397 |
| [S10](screenshots/Scenari/S10/) | Conferma negata nella versione con domanda preimpostata | 1.594 |

S01–S09 utilizzano l’interfaccia da terminale. S10 conserva le schermate della [versione con domanda preimpostata](https://github.com/Roberto4380/SOC_Assistant/blob/22d664190bd22755c6597bdcc45e93f7f1426f16/agente/harness.py#L365-L374). Le prove S05, S06 e S08 comprendono anche una verifica dei dati in SQLite.

## Dati utilizzati e limiti del progetto

Il prototipo opera in locale, senza collegamenti a sistemi SIEM o piattaforme aziendali di ticketing. Alcune schermate riportano dati diversi da quelli prodotti dallo script di popolamento attuale. Per confrontare le esecuzioni verificare le date degli eventi di ALERT-001 e il numero degli eventi associati ad ALERT-005. Le sintesi del modello richiedono il confronto con i dati restituiti dagli strumenti.

## Nota sul progetto

Project Work del corso di laurea in Informatica per le Aziende Digitali, tema 1, traccia 26.
