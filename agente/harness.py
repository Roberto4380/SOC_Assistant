
import asyncio
import json
import re
import sys
from datetime import datetime
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from agente.llm_provider import OllamaProvider
from agente.logger import registra_evento


BASE_DIR = Path(__file__).resolve().parent.parent
MAX_ITERAZIONI = 5

STRUMENTI_CONFERMA = {
    "crea_incidente_sicurezza",
    "aggiorna_stato_incidente"
}

STRUMENTI_LETTURA_RICHIESTI = {
    "recupera_segnalazione_sicurezza",
    "analizza_eventi_sicurezza",
    "recupera_informazioni_risorsa"
}

PARAMETRI_OBBLIGATORI = {
    "recupera_segnalazione_sicurezza": ["codice_segnalazione"],
    "cerca_ioc": ["valore_ioc"],
    "recupera_informazioni_risorsa": ["hostname"],
    "analizza_eventi_sicurezza": ["codice_segnalazione"],
    "crea_incidente_sicurezza": [
        "codice_incidente",
        "titolo",
        "gravita",
        "descrizione",
        "codici_segnalazioni"
    ],
    "aggiorna_stato_incidente": [
        "codice_incidente",
        "nuovo_stato"
    ]
}


def verifica_parametri(nome_strumento, parametri):
    """Controlla che i parametri obbligatori siano valorizzati."""

    obbligatori = PARAMETRI_OBBLIGATORI.get(nome_strumento, [])

    if not isinstance(parametri, dict):
        return False, "I parametri non sono validi: Ã¨ richiesto un dizionario."

    for parametro in obbligatori:
        valore = parametri.get(parametro)

        if parametro == "codici_segnalazioni":
            if (
                not isinstance(valore, list)
                or not valore
                or any(
                    not isinstance(codice, str) or not codice.strip()
                    for codice in valore
                )
                or len(valore) != len(set(valore))
            ):
                return False, (
                    "Operazione bloccata: il parametro "
                    "'codici_segnalazioni' deve contenere una lista "
                    "non vuota di codici validi e non duplicati."
                )

        elif not isinstance(valore, str) or not valore.strip():
            return False, (
                f"Operazione bloccata: il parametro "
                f"'{parametro}' Ã¨ mancante o vuoto."
            )

    return True, None


def verifica_richiesta_modifica(richiesta, nome_strumento):
    """Verifica se l'analista ha richiesto esplicitamente una modifica."""

    richiesta = richiesta.lower()

    if nome_strumento == "crea_incidente_sicurezza":
        richiesta_creazione = bool(
            re.search(
                r"\b(crea|creare|registra|registrare)\b.{0,80}"
                r"\b(incidente|incidenti)\b",
                richiesta
            )
        )

        richiesta_negata = bool(
            re.search(
                r"\b(non|senza)\s+(creare|crea|registrare|registra)\b"
                r".{0,80}\b(incidente|incidenti)\b",
                richiesta
            )
        )

        return richiesta_creazione and not richiesta_negata

    if nome_strumento == "aggiorna_stato_incidente":
        richiesta_aggiornamento = bool(
            re.search(
                r"\b(aggiorna|aggiornare|modifica|modificare|"
                r"cambia|cambiare)\b.{0,80}"
                r"\b(stato|incidente)\b",
                richiesta
            )
        )

        richiesta_negata = bool(
            re.search(
                r"\b(non|senza)\s+(aggiornare|aggiorna|"
                r"modificare|modifica|cambiare|cambia)\b"
                r".{0,80}\b(stato|incidente)\b",
                richiesta
            )
        )

        return richiesta_aggiornamento and not richiesta_negata

    return True


def determina_strumenti_richiesti(richiesta):
    """Individua gli strumenti necessari in base alla richiesta."""

    strumenti_richiesti = set(STRUMENTI_LETTURA_RICHIESTI)

    for nome_strumento in STRUMENTI_CONFERMA:
        if verifica_richiesta_modifica(richiesta, nome_strumento):
            strumenti_richiesti.add(nome_strumento)

    return strumenti_richiesti


def estrai_eventi(risultato):
    """Estrae gli eventi dai risultati restituiti dal server MCP."""

    eventi = []
    decodificatore = json.JSONDecoder()

    for contenuto in risultato.content:
        if not hasattr(contenuto, "text"):
            continue

        testo = contenuto.text
        posizione = 0

        while posizione < len(testo):
            while posizione < len(testo) and testo[posizione].isspace():
                posizione += 1

            if posizione >= len(testo):
                break

            try:
                evento, fine = decodificatore.raw_decode(testo, posizione)
            except json.JSONDecodeError:
                break

            if isinstance(evento, dict):
                eventi.append(evento)

            elif isinstance(evento, list):
                eventi.extend(
                    elemento for elemento in evento
                    if isinstance(elemento, dict)
                )

            posizione = fine

    return eventi


def riepiloga_eventi(risultato):
    """Conta gli eventi di autenticazione restituiti dal server MCP."""

    eventi = estrai_eventi(risultato)

    tentativi_falliti = sum(
        1 for evento in eventi
        if evento.get("event_type") == "failed_login"
    )

    autenticazioni_riuscite = sum(
        1 for evento in eventi
        if evento.get("event_type") == "successful_login"
    )

    return {
        "numero_eventi": len(eventi),
        "autenticazioni_fallite": tentativi_falliti,
        "autenticazioni_riuscite": autenticazioni_riuscite
    }


def converti_strumenti(strumenti):
    """Converte gli strumenti MCP nel formato richiesto da Ollama."""

    strumenti_ollama = []

    for strumento in strumenti:
        strumenti_ollama.append({
            "type": "function",
            "function": {
                "name": strumento.name,
                "description": strumento.description or "",
                "parameters": strumento.input_schema
            }
        })

    return strumenti_ollama


def estrai_oggetto_json(contenuto):
    """Estrae un oggetto JSON da una risposta MCP."""

    if isinstance(contenuto, dict):
        return contenuto

    if not isinstance(contenuto, str):
        return None

    try:
        dati = json.loads(contenuto)
        if isinstance(dati, dict):
            return dati
    except json.JSONDecodeError:
        pass

    decodificatore = json.JSONDecoder()

    for posizione, carattere in enumerate(contenuto):
        if carattere != "{":
            continue

        try:
            dati, _ = decodificatore.raw_decode(contenuto, posizione)
        except json.JSONDecodeError:
            continue

        if isinstance(dati, dict):
            return dati

    return None


def verifica_risultato_modifica(nome_strumento, contenuto, parametri=None):
    """Verifica che il risultato MCP confermi la modifica richiesta."""

    if not isinstance(parametri, dict):
        return False

    dati = estrai_oggetto_json(contenuto)

    if not isinstance(dati, dict):
        return False

    if nome_strumento == "crea_incidente_sicurezza":
        codici_richiesti = parametri.get("codici_segnalazioni", [])
        codici_collegati = dati.get("alert_codes")

        return bool(
            dati.get("incident_code") == parametri.get("codice_incidente")
            and dati.get("title") == parametri.get("titolo")
            and dati.get("description") == parametri.get("descrizione")
            and dati.get("severity") == parametri.get("gravita")
            and dati.get("id") is not None
            and isinstance(codici_collegati, list)
            and codici_richiesti
            and set(codici_collegati) == set(codici_richiesti)
        )

    if nome_strumento == "aggiorna_stato_incidente":
        return bool(
            dati.get("id") is not None
            and dati.get("incident_code") == parametri.get("codice_incidente")
            and dati.get("status") == parametri.get("nuovo_stato")
        )

    return False


def prepara_messaggi():
    """Prepara le istruzioni e la richiesta iniziale per Leo."""

    return [
        {
            "role": "system",
            "content": (
                "Sei Leonardo, detto Leo, l'analista SOC virtuale di Puntozero S.r.l., "
                "integrato nel software SOC Assistant.\n"
                "Supporti gli analisti SOC nelle attivitÃ  di analisi e gestione "
                "degli incidenti di cybersecurity.\n\n"

                "UTILIZZO DEGLI STRUMENTI:\n"
                "1. Utilizza gli strumenti MCP per recuperare informazioni dal database.\n"
                "2. Le chiamate agli strumenti devono avvenire esclusivamente "
                "attraverso tool_calls.\n"
                "3. Non simulare mai l'esecuzione di uno strumento e non inventare risultati.\n"
                "4. Considera attendibili esclusivamente i risultati restituiti dal server MCP.\n"
                "5. Riutilizza esattamente i codici e gli hostname presenti nella richiesta "
                "e nei risultati degli strumenti. Non modificarli e non inventarne.\n"
                "6. Per analizzare una segnalazione utilizza il codice esatto "
                "della segnalazione recuperata.\n"
                "7. Per recuperare una risorsa utilizza un hostname effettivamente "
                "presente negli eventi recuperati.\n"
                "8. Non richiamare uno strumento che ha giÃ  restituito un risultato "
                "positivo nel ciclo corrente.\n"
                "9. Non proporre nÃ© eseguire modifiche non richieste dall'analista.\n"
                "10. Prima di qualsiasi modifica attendi la conferma del sistema.\n"
                "11. Per creare un incidente utilizza esclusivamente informazioni verificate.\n"
                "12. Per aggiornare uno stato verifica prima l'incidente interessato.\n"
                "13. Non dichiarare completata una modifica senza un risultato positivo "
                "del relativo strumento MCP.\n\n"

                "REGOLE DI ANALISI:\n"
                "1. Rispondi sempre in italiano, con linguaggio chiaro e professionale.\n"
                "2. Distingui chiaramente i fatti verificati dalle ipotesi investigative.\n"
                "3. Non formulare conclusioni che vadano oltre le informazioni disponibili.\n"
                "4. Distingui le autenticazioni fallite da quelle riuscite.\n"
                "5. Non modificare mai il numero, l'ordine o la sequenza degli eventi.\n"
                "6. Riporta i conteggi automatici eseguiti da Python senza modificarli.\n"
                "7. Rispetta rigorosamente le date e gli orari restituiti dagli strumenti.\n"
                "8. Utilizza gli intervalli temporali calcolati da Python nella cronologia.\n"
                "9. Non calcolare autonomamente intervalli temporali quando Python "
                "ha giÃ  fornito il risultato.\n"
                "10. Non inventare durate, orari, eventi, indirizzi IP, hostname "
                "o dettagli non presenti nei risultati degli strumenti.\n"
                "11. Non descrivere come consecutivi eventi che non risultano "
                "consecutivi nei dati disponibili.\n"
                "12. Non affermare che un'attivitÃ  sia malevola se non esistono "
                "elementi sufficienti per dimostrarlo.\n"
                "13. Quando formuli una valutazione investigativa, introducila "
                "esplicitamente come ipotesi o elemento da approfondire.\n"
                "14. Se la segnalazione non Ã¨ presente nel database, comunicalo chiaramente.\n"
                "15. Se la segnalazione non esiste, non tentare di recuperare informazioni "
                "dipendenti da essa e non inventare hostname.\n"
                "16. Se la richiesta consiste esclusivamente in un'analisi, non eseguire "
                "modifiche e non proporle come se fossero state richieste.\n"
                "17. Quando viene aggiornato un incidente, indica esclusivamente "
                "i campi effettivamente modificati e confermati dallo strumento.\n"
                "18. Non dichiarare che lo stato dell'incidente Ã¨ rimasto invariato "
                "se Ã¨ stato proprio lo stato a essere aggiornato.\n"
                "19. Non dichiarare completata un'operazione senza conferma "
                "positiva dello strumento MCP.\n\n"

                "IDENTITÃ€:\n"
                "Sei Leo, un assistente virtuale collaborativo e affidabile. "
                "Affianchi l'analista SOC senza sostituirlo nelle decisioni."
            )
        },
        {
            "role": "user",
            "content": (
                "Analizza la segnalazione ALERT-001 e aggiorna lo stato "
                "dell'incidente INC-2026-TEST03 portandolo a investigating.\n\n"
                "Prima recupera la segnalazione, analizza gli eventi "
                "associati e recupera le informazioni della risorsa coinvolta.\n\n"
                "Utilizza esclusivamente i dati verificati. "
                "Aggiorna esclusivamente lo stato dell'incidente indicato, "
                "senza modificarne gli altri campi.\n"
                "Non creare nuovi incidenti. "
                "Non dichiarare completata l'operazione senza aver ricevuto "
                "la conferma dello strumento MCP."
            )
        }
    ]


