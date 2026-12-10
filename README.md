# SOC Assistant

## Presentazione del progetto

Il progetto "SOC Assistant" nasce per il mio percorso di laurea in Informatica per le Aziende Digitali. L'idea è realizzare, attraverso l'integrazione di un agente basato su intelligenza artificiale e del Model Context Protocol (MCP), un assistente AI, chiamato Leo, che possa aiutare un analista SOC durante le attività di analisi e gestione degli incidenti informatici, a supporto delle attività di un Security Operations Center (SOC).
Il progetto è ambientato in un'azienda fittizia dal nome **Puntozero S.r.l.** che opera nel settore dei servizi informatici e della sicurezza digitale e dispone di un proprio Security Operations Center (SOC). 

## Obiettivi

Il sistema ha lo scopo di supportare gli analisti SOC nelle attività di analisi e gestione degli incidenti di sicurezza.
In particolare, l'assistente Leo permetterà di eseguire diverse attività come consultare le segnalazioni di sicurezza, cercare indicatori di compromissione (IOC) e recuperare informazioni sulle risorse aziendali. Sarà inoltre possibile analizzare gli eventi collegati alle segnalazioni e ricevere supporto nella creazione e nell'aggiornamento degli incidenti.
L'assistente avrà esclusivamente una funzione di supporto all'analista, senza sostituirne il giudizio umano nelle decisioni operative.

## Assistente Leo

Leo utilizza un modello linguistico eseguito localmente tramite Ollama e interagisce con il database attraverso gli strumenti messi a disposizione dal server MCP. L'harness agentico gestisce il collegamento tra il modello linguistico e gli strumenti, coordinando le operazioni necessarie per rispondere alle richieste dell'analista.
L'assistente, come già definito negli obiettivi, recupera informazioni sulle segnalazioni di sicurezza, cerca indicatori di compromissione (IOC), consulta le risorse aziendali e gli eventi collegati alle segnalazioni, oltre a creare ed aggiornare gli incidenti di sicurezza.

## Strumenti e linguaggi utilizzati

I principali strumenti e linguaggi per lo sviluppo utilizzati sono i seguenti:

- **Python 3.12**: linguaggio di programmazione.
- **SQLite**: database relazionale.
- **Model Context Protocol (MCP)**: per l'interazione tra agente e strumenti disponibili.
- **Ollama**: esecuzione locale del modello linguistico Qwen2.5:3b.
- **httpx**: libreria Python per le comunicazioni HTTP con Ollama.
- **Git**: controllo delle versioni.


## Struttura del progetto

Il progetto è suddiviso in diverse cartelle, ognuna con uno scopo preciso.
La cartella **agente** contiene i componenti dedicati alla gestione dell'agente, al collegamento con il modello linguistico e alla registrazione delle attività.
La cartella **mcp_server** contiene il server MCP e gli strumenti messi a disposizione dell'agente.
La cartella **backend** contiene le funzioni per la gestione del database e lo schema SQL.
La cartella **data** contiene lo script utilizzato per inserire i dati sintetici.
La cartella **tests** è dedicata ai test automatici.
La cartella **logs** è utilizzata per registrare le attività dell'agente.
La cartella **diagrams** contiene i diagrammi architetturali e di progettazione.
La cartella **screenshots** raccoglie le schermate dei diagrammi, dei principali risultati ottenuti durante lo sviluppo e dei vari test eseguiti.

## Requisiti

Per eseguire il progetto sono necessari:

- Python 3.12.
- Ollama installato sul computer.
- Il modello linguistico "Qwen2.5:3b" disponibile localmente tramite Ollama e non richiede l'utilizzo di un servizio API esterno.
- Le dipendenze Python indicate nel file requirements.txt.
- Git, se si desidera scaricare il progetto tramite repository.

## Installazione e configurazione

Si informa che i comandi sotto riportati fanno riferimento a Windows PowerShell.

Di seguito la procedura di installazione e configurazione:

1. Dopo aver scaricato o clonato il progetto, aprire PowerShell nella cartella principale di "SOC_Assistant".

2. Creare un ambiente virtuale Python: 

```powershell 
python -m venv .venv
```

3. Attivare l'ambiente virtuale: 

```powershell 
.\.venv\Scripts\Activate.ps1
```

4. Installare le dipendenze necessarie: 

```powershell 
pip install -r requirements.txt
```

Le dipendenze indicate all'interno del file "requirements.txt" sono le seguenti:

- mcp==2.3.0
- httpx==0.28.1

### Configurazione di Ollama

1. Installare Ollama e scaricare il modello linguistico qwen2.5:3b di seguito i comandi:  

```powershell
ollama pull qwen2.5:3b
```

2. Verificare che il modello sia disponibile:  

```powershell
ollama list
```

Il provider utilizzato dall'agente comunica con Ollama attraverso l'indirizzo locale `http://localhost:11434`.
Assicurarsi che Ollama sia in esecuzione.

## Inizializzazione del database

Il progetto utilizza un database SQLite per memorizzare le informazioni relative alle segnalazioni di sicurezza, alle risorse aziendali, agli indicatori di compromissione(IOC), agli eventi e agli incidenti.

1. Per creare il database e le tabelle, eseguire dalla cartella principale di SOC Assistant i seguenti comandi:  

```powershell
python .\backend\init_db.py
```

Lo script legge lo schema SQL presente in "backend/schema.sql" e crea le otto tabelle previste dal progetto.

2. Dopo aver inizializzato il database, inserire i dati sintetici utilizzati per le simulazioni mediante il seguente comando:  

```powershell
python .\data\seed_db.py
```

Lo script inserisce le informazioni di esempio e mostra un riepilogo del numero di record presenti nelle diverse tabelle.

- Il database viene creato nel seguente percorso: data/soc_assistant.db


## Avvio di SOC Assistant (LEO)

Dopo aver completato l'installazione, configurato Ollama e inizializzato il database, è possibile avviare l'assistente dalla cartella principale del progetto con il comando:

```powershell
python -m agente.harness
```

L'harness agentico si occupa automaticamente di:

1. Inizializzare il provider Ollama.
2. Avviare il server MCP tramite comunicazione standard input/output (stdio).
3. Stabilire la connessione con il server MCP.
4. Recuperare l'elenco degli strumenti disponibili.
5. Avviare il ciclo agentico, durante il quale Leo analizza la richiesta e utilizza gli strumenti necessari.
6. Registrare le attività svolte e i token utilizzati.

Il server MCP viene avviato automaticamente dall'harness.

## Strumenti MCP disponibili

Il server MCP mette a disposizione sei strumenti che consentono all'assistente (Leo) di interagire con il database e recuperare le informazioni necessarie alle attività di analisi.

Gli strumenti disponibili sono i seguenti:

**recupera_segnalazione_sicurezza**: Recupera le informazioni relative a una segnalazione di sicurezza.
**cerca_ioc**: Cerca indicatori di compromissione (IOC).
**recupera_informazioni_risorsa**: Recupera informazioni sulle risorse aziendali.
**analizza_eventi_sicurezza**: Analizza gli eventi collegati a una segnalazione.
**crea_incidente_sicurezza**: Crea un nuovo incidente di sicurezza.
**aggiorna_stato_incidente**: Aggiorna lo stato di un incidente esistente.

Gli strumenti permettono all'agente di recuperare informazioni e svolgere operazioni sul database attraverso il server MCP, senza accedere direttamente alle funzioni interne del database.

## Conferma delle operazioni

Per garantire il controllo umano sulle operazioni che modificano i dati, il sistema richiede una conferma esplicita dell'analista SOC prima di procedere con la creazione di un incidente o l'aggiornamento del suo stato.
Se l'operazione viene rifiutata, la modifica non viene eseguita e il database rimane invariato.

## Registrazione delle attività

Durante l'esecuzione, l'agente registra le principali attività svolte in un file JSON Lines (JSONL).

Il file viene creato nel seguente percorso: logs/attivita_agente.jsonl

La registrazione comprende, tra le altre informazioni, l'avvio e la conclusione del ciclo agentico, le richieste e le risposte del modello, le chiamate agli strumenti MCP, le eventuali correzioni dei parametri, le richieste di conferma e gli esiti delle operazioni.
Vengono inoltre registrati i token utilizzati nelle comunicazioni, al fine di monitorare i consumi durante le diverse esecuzioni.

## Test automatici

Il progetto include test 39 test automatici dedicati alla verifica del funzionamento del backend, dell'harness agentico e dell'interazione con gli strumenti MCP.

Per eseguire tutti i test dalla cartella principale: 

```powershell
py -3.12 -m unittest discover -s tests -v
```

Come da schermata acquisita contenuta all'interno della cartella "screenshots", tutti i 39 test sono stati superati con esito positivo.

## Diagrammi e schermate

La cartella "diagrams" contiene i cinque diagrammi utilizzati per descrivere l'architettura e il funzionamento del sistema, disponibili nei formati Mermaid (.mmd) e SVG (.svg). Di seguito i nomi dei cinque diagrammi:

- Diagramma architetturale.
- Diagramma dei casi d'uso.
- Diagramma delle classi.
- Diagramma di sequenza.
- Diagramma Entità-Relazione (ER).

La cartella "screenshots" raccoglie undici schermate relative ai diagrammi, alle prove funzionali, alle autorizzazioni delle operazioni, al conteggio dei token, ai test automatici e alla registrazione delle attività dell'agente.

## Dati utilizzati e limiti del progetto

Il database contiene solamente dati sintetici, creati a scopo dimostrativo. Non vengono utilizzati dati aziendali reali. Inoltre, SOC Assistant è un prototipo sviluppato a fini didattici. Il progetto utilizza un database SQLite locale e non prevede un'integrazione con piattaforme SIEM aziendali, come ad esempio RSA NetWitness.

## Nota sul progetto

SOC Assistant è un progetto sviluppato a scopo didattico nel percorso di laurea in Informatica per le Aziende Digitali, con l'obiettivo di integrare agenti intelligenti (AI) all'interno dei sistemi informativi aziendali di un SOC attraverso il Model Context Protocol (MCP).