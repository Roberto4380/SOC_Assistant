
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
        return False, "I parametri non sono validi: è richiesto un dizionario."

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
                f"'{parametro}' è mancante o vuoto."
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

    strumenti_richiesti = set()
    richiesta_lower = richiesta.lower()

    # Ricerca degli indicatori di compromissione.
    richiesta_ioc = bool(
        re.search(
            r"\b(ioc|indicatore|indicatori|indicatore di compromissione|"
            r"indicatori di compromissione)\b",
            richiesta_lower
        )
    )

    if richiesta_ioc:
        strumenti_richiesti.add("cerca_ioc")

    # Analisi di una segnalazione e dei relativi eventi.
    codice_segnalazione = re.search(
        r"\bALERT-\d+\b",
        richiesta,
        re.IGNORECASE
    )

    if codice_segnalazione:
        strumenti_richiesti.update(STRUMENTI_LETTURA_RICHIESTI)
    
    # per aggiornamento di un incidente è sufficiente recuperare la segnalazione, senza analizzare eventi e risorsa

    if verifica_richiesta_modifica(
        richiesta,
        "aggiorna_stato_incidente"
    ):
        strumenti_richiesti.discard("analizza_eventi_sicurezza")
        strumenti_richiesti.discard("recupera_informazioni_risorsa")

    # richieste di creazione incidente non è necessario recuperare le informazioni della risorsa

    if verifica_richiesta_modifica(
        richiesta,
        "crea_incidente_sicurezza"
    ):
        strumenti_richiesti.discard("recupera_informazioni_risorsa")

    # Creazione di un incidente richiesta esplicitamente.
    if verifica_richiesta_modifica(
        richiesta,
        "crea_incidente_sicurezza"
    ):
        strumenti_richiesti.add("crea_incidente_sicurezza")

    # Aggiornamento: occorrono intenzione, codice e stato valido.
    if verifica_richiesta_modifica(
        richiesta,
        "aggiorna_stato_incidente"
    ):
        codice_incidente_presente = bool(
            re.search(
                r"\bINC-\d{4}-[A-Z0-9-]+\b",
                richiesta,
                re.IGNORECASE
            )
        )

        stati_validi = (
            "open",
            "investigating",
            "resolved",
            "closed"
        )

        stato_presente = any(
            re.search(rf"\b{stato}\b", richiesta_lower)
            for stato in stati_validi
        )

        if codice_incidente_presente and stato_presente:
            strumenti_richiesti.add("aggiorna_stato_incidente")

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


def prepara_messaggi(richiesta_analista):
    """Prepara le istruzioni e la richiesta iniziale per Leo."""

    return [
        {
            "role": "system",
            "content": (
                "Sei Leonardo, detto Leo, l'analista SOC virtuale di Puntozero S.r.l., "
                "integrato nel software SOC Assistant.\n"
                "Supporti gli analisti SOC nelle attività di analisi e gestione "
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
                "8. Non richiamare uno strumento che ha già restituito un risultato "
                "positivo nel ciclo corrente.\n"
                "9. Non proporre né eseguire modifiche non richieste dall'analista.\n"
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
                "ha già fornito il risultato.\n"
                "10. Non inventare durate, orari, eventi, indirizzi IP, hostname "
                "o dettagli non presenti nei risultati degli strumenti.\n"
                "11. Non descrivere come consecutivi eventi che non risultano "
                "consecutivi nei dati disponibili.\n"
                "12. Non affermare che un'attività sia malevola se non esistono "
                "elementi sufficienti per dimostrarlo.\n"
                "13. Quando formuli una valutazione investigativa, introducila "
                "esplicitamente come ipotesi o elemento da approfondire.\n"
                "14. Se la segnalazione non è presente nel database, comunicalo chiaramente.\n"
                "15. Se la segnalazione non esiste, non tentare di recuperare informazioni "
                "dipendenti da essa e non inventare hostname.\n"
                "16. Se la richiesta consiste esclusivamente in un'analisi, non eseguire "
                "modifiche e non proporle come se fossero state richieste.\n"
                "17. Quando viene aggiornato un incidente, indica esclusivamente "
                "i campi effettivamente modificati e confermati dallo strumento.\n"
                "18. Non dichiarare che lo stato dell'incidente è rimasto invariato "
                "se è stato proprio lo stato a essere aggiornato.\n"
                "19. Non dichiarare completata un'operazione senza conferma "
                "positiva dello strumento MCP.\n"
                "20. Se l'analista chiede di aggiornare lo stato di un incidente "
                "ma non specifica il codice dell'incidente o il nuovo stato, "
                "chiedi esclusivamente le informazioni mancanti. "
                "Non chiamare strumenti, non simulare aggiornamenti e non chiedere "
                "l'autorizzazione finché entrambi i dati non sono disponibili.\n\n"

                "IDENTITÀ:\n"
                "Sei Leo, un assistente virtuale collaborativo e affidabile. "
                "Affianchi l'analista SOC senza sostituirlo nelle decisioni."
            )
        },
        {
            "role": "user",
            "content": richiesta_analista
        }
    ]

async def esegui_agente(
    sessione,
    provider,
    strumenti_ollama,
    richiesta_analista=None
):
    """Gestisce il ciclo dell'agente fino al completamento o al limite previsto."""

    messaggi = prepara_messaggi(richiesta_analista or "")

    if not richiesta_analista:
        richiesta_analista = next(
            (
                messaggio.get("content", "")
                for messaggio in reversed(messaggi)
                if messaggio.get("role") == "user"
            ),
            ""
        )

    strumenti_richiesti = determina_strumenti_richiesti(
        richiesta_analista
    )

    strumenti_disponibili = {
        strumento["function"]["name"]
        for strumento in strumenti_ollama
    }

    strumenti_autorizzati = [
        strumento
        for strumento in strumenti_ollama
        if strumento["function"]["name"] in strumenti_richiesti
    ]

    codice_segnalazione = None
    codici_trovati = re.findall(
        r"\bALERT-\d+\b",
        richiesta_analista,
        flags=re.IGNORECASE
    )

    if codici_trovati:
        codice_segnalazione = codici_trovati[0].upper()

    strumenti_eseguiti = set()
    hostnames_trovati = set()

    token_totali_prompt = 0
    token_totali_risposta = 0
    ciclo_completato = False
    operazione_rifiutata = False
    segnalazione_non_trovata = False
    modifica_non_confermata = False
    modifica_eseguita = False
    modifica_confermata_dati = None

    registra_evento(
        "avvio_ciclo",
        {
            "richiesta": richiesta_analista,
            "numero_strumenti_disponibili": len(strumenti_ollama),
            "strumenti_autorizzati": sorted(strumenti_richiesti),
            "limite_iterazioni": MAX_ITERAZIONI
        }
    )

    for iterazione in range(1, MAX_ITERAZIONI + 1):

        print(f"\n--- Iterazione {iterazione} di {MAX_ITERAZIONI} ---")

        strumenti_da_proporre = [
            strumento
            for strumento in strumenti_autorizzati
            if strumento["function"]["name"] not in strumenti_eseguiti
        ]

        if codice_segnalazione:
            ordine_strumenti_lettura = (
                "recupera_segnalazione_sicurezza",
                "analizza_eventi_sicurezza",
                "recupera_informazioni_risorsa"
            )

            prossimo_strumento = next(
                (
                    nome
                    for nome in ordine_strumenti_lettura
                    if nome in strumenti_richiesti
                    and nome not in strumenti_eseguiti
                    and nome in strumenti_disponibili
                ),
                None
            )

            if prossimo_strumento:
                strumenti_da_proporre = [
                    strumento
                    for strumento in strumenti_da_proporre
                    if strumento["function"]["name"] == prossimo_strumento
                ]

        registra_evento(
            "richiesta_modello",
            {
                "iterazione": iterazione,
                "strumenti_disponibili": [
                    strumento["function"]["name"]
                    for strumento in strumenti_da_proporre
                ]
            }
        )

        risposta = provider.chat(
            messaggi=messaggi,
            strumenti=(
                []
                if segnalazione_non_trovata
                else strumenti_da_proporre
            )
        )

        token_totali_prompt += risposta["prompt_eval_count"]
        token_totali_risposta += risposta["eval_count"]

        messaggio = risposta["message"]
        chiamate = messaggio.get("tool_calls", [])

        if (
            not chiamate
            and not segnalazione_non_trovata
            and codice_segnalazione
            and "recupera_informazioni_risorsa" in strumenti_richiesti
            and "recupera_informazioni_risorsa" not in strumenti_eseguiti
            and hostnames_trovati
            and "recupera_informazioni_risorsa" in strumenti_disponibili
        ):
            hostname_verificato = sorted(hostnames_trovati)[0]

            chiamate = [{
                "function": {
                    "name": "recupera_informazioni_risorsa",
                    "arguments": {
                        "hostname": hostname_verificato
                    }
                }
            }]

            print(
                "\nRecupero automatico della risorsa "
                "utilizzando l'hostname verificato: "
                f"{hostname_verificato}"
            )

        registra_evento(
            "risposta_modello",
            {
                "iterazione": iterazione,
                "contenuto": messaggio.get("content", ""),
                "chiamate_strumenti": [
                    chiamata.get("function", {}).get("name")
                    for chiamata in chiamate
                ],
                "token_prompt": risposta["prompt_eval_count"],
                "token_risposta": risposta["eval_count"]
            }
        )

        if not chiamate:
            if segnalazione_non_trovata:
                contenuto_finale = (
                    f"La segnalazione {codice_segnalazione} "
                    "non è presente nel database. "
                    "L'analisi è stata interrotta. "
                    "Non sono stati recuperati né verificati eventi "
                    "o informazioni sulla risorsa associata."
                )

                print("\nRisposta finale di Leo:")
                print(contenuto_finale)

                ciclo_completato = True
                break

            strumenti_mancanti = strumenti_richiesti - strumenti_eseguiti

            if strumenti_mancanti:
                elenco_mancanti = ", ".join(sorted(strumenti_mancanti))

                messaggio_correzione = (
                    "La risposta non può essere considerata completa perché "
                    "non sono stati ancora utilizzati tutti gli strumenti "
                    "necessari per la richiesta dell'analista.\n"
                    f"Strumenti ancora da utilizzare: {elenco_mancanti}.\n"
                    "Non fornire una risposta conclusiva e non inventare risultati. "
                    "Richiama gli strumenti mancanti attraverso tool_calls."
                )

                if codice_segnalazione:
                    messaggio_correzione += (
                        "\nIl codice esatto della segnalazione è "
                        f"{codice_segnalazione}. Non modificarlo."
                    )

                if hostnames_trovati:
                    messaggio_correzione += (
                        "\nHostname effettivamente recuperati dagli eventi: "
                        + ", ".join(sorted(hostnames_trovati))
                        + ". Utilizza esattamente uno di questi valori."
                    )

                messaggi.append({
                    "role": "user",
                    "content": messaggio_correzione
                })

                registra_evento(
                    "strumenti_mancanti",
                    {
                        "iterazione": iterazione,
                        "strumenti": sorted(strumenti_mancanti)
                    }
                )

                print("\nLeo non ha ancora utilizzato tutti gli strumenti richiesti.")
                print(f"Strumenti mancanti: {elenco_mancanti}")
                continue

            if modifica_confermata_dati:
                if "nuovo_stato" in modifica_confermata_dati:
                    contenuto_finale = (
                        "L'aggiornamento dell'incidente è stato completato "
                        "correttamente.\n\n"
                        f"- Incidente: "
                        f"{modifica_confermata_dati['codice_incidente']}\n"
                        f"- Nuovo stato: "
                        f"{modifica_confermata_dati['nuovo_stato']}\n\n"
                        "Il server MCP ha restituito una conferma positiva "
                        "dell'operazione. È stato modificato esclusivamente "
                        "lo stato dell'incidente richiesto."
                    )
                else:
                    contenuto_finale = (
                        "La creazione dell'incidente è stata completata "
                        "correttamente.\n\n"
                        f"- Incidente: "
                        f"{modifica_confermata_dati['codice_incidente']}\n"
                        f"- Titolo: {modifica_confermata_dati['titolo']}\n"
                        f"- Stato: {modifica_confermata_dati['stato']}\n\n"
                        "Il server MCP ha restituito una conferma positiva "
                        "della creazione."
                    )
            else:
                contenuto_finale = messaggio.get(
                    "content",
                    "Nessuna risposta generata."
                )

            print("\nRisposta finale di Leo:")
            print(contenuto_finale)

            ciclo_completato = True
            break

        messaggi.append(messaggio)

        for chiamata in chiamate:

            funzione = chiamata.get("function", {})
            nome_strumento = funzione.get("name")

            parametri_originali = funzione.get("arguments", {})
            parametri_non_validi = not isinstance(
                parametri_originali,
                dict
            )

            parametri = (
                parametri_originali
                if not parametri_non_validi
                else {}
            )

            if nome_strumento in strumenti_eseguiti:
                contenuto_risultato = (
                    "Chiamata bloccata: lo strumento ha già restituito "
                    "un risultato positivo nel ciclo corrente. "
                    "Non ripetere l'operazione."
                )

            elif segnalazione_non_trovata:
                contenuto_risultato = (
                    "Chiamata non eseguita: la segnalazione richiesta "
                    "non è presente nel database."
                )

            else:
                if (
                    nome_strumento == "analizza_eventi_sicurezza"
                    and codice_segnalazione
                ):
                    codice_ricevuto = parametri.get("codice_segnalazione")

                    if codice_ricevuto != codice_segnalazione:
                        print(
                            "\nCodice segnalazione non corretto ricevuto da Leo. "
                            f"Utilizzo il codice verificato: {codice_segnalazione}"
                        )

                        registra_evento(
                            "correzione_parametro",
                            {
                                "strumento": nome_strumento,
                                "codice_ricevuto": codice_ricevuto,
                                "codice_corretto": codice_segnalazione
                            }
                        )

                        parametri["codice_segnalazione"] = codice_segnalazione

                if (
                    nome_strumento == "recupera_informazioni_risorsa"
                    and hostnames_trovati
                ):
                    hostname_richiesto = parametri.get("hostname")

                    if hostname_richiesto not in hostnames_trovati:
                        if len(hostnames_trovati) == 1:
                            hostname_corretto = next(iter(hostnames_trovati))

                            print(
                                "\nHostname non valido ricevuto da Leo. "
                                f"Utilizzo il valore verificato: {hostname_corretto}"
                            )

                            registra_evento(
                                "correzione_parametro",
                                {
                                    "strumento": nome_strumento,
                                    "hostname_ricevuto": hostname_richiesto,
                                    "hostname_corretto": hostname_corretto
                                }
                            )

                            parametri["hostname"] = hostname_corretto
                        else:
                            parametri["hostname"] = None

                print(f"\nStrumento selezionato: {nome_strumento}")
                print(f"Parametri: {parametri}")

                if nome_strumento not in strumenti_disponibili:
                    contenuto_risultato = (
                        f"Errore: lo strumento '{nome_strumento}' non è disponibile."
                    )

                elif nome_strumento not in strumenti_richiesti:
                    contenuto_risultato = (
                        "Operazione bloccata: lo strumento non è previsto "
                        "dalla richiesta dell'analista."
                    )

                elif parametri_non_validi:
                    contenuto_risultato = (
                        "Operazione bloccata: i parametri non sono validi. "
                        "È richiesto un dizionario contenente i parametri "
                        "dello strumento."
                    )

                    registra_evento(
                        "chiamata_bloccata",
                        {
                            "strumento": nome_strumento,
                            "motivo": (
                                "I parametri non sono validi: è richiesto "
                                "un dizionario."
                            ),
                            "parametri": str(parametri_originali)
                        }
                    )

                elif (
                    nome_strumento == "recupera_informazioni_risorsa"
                    and (
                        not hostnames_trovati
                        or parametri.get("hostname") not in hostnames_trovati
                    )
                ):
                    contenuto_risultato = (
                        "Operazione bloccata: non è disponibile un hostname "
                        "verificato negli eventi della segnalazione."
                    )

                    registra_evento(
                        "chiamata_bloccata",
                        {
                            "strumento": nome_strumento,
                            "motivo": contenuto_risultato,
                            "parametri": parametri
                        }
                    )

                else:
                    valido, errore_parametri = verifica_parametri(
                        nome_strumento,
                        parametri
                    )

                    if not valido:
                        contenuto_risultato = errore_parametri

                        registra_evento(
                            "chiamata_bloccata",
                            {
                                "strumento": nome_strumento,
                                "motivo": errore_parametri,
                                "parametri": parametri
                            }
                        )

                    elif (
                        nome_strumento in STRUMENTI_CONFERMA
                        and not verifica_richiesta_modifica(
                            richiesta_analista,
                            nome_strumento
                        )
                    ):
                        contenuto_risultato = (
                            "Operazione bloccata: l'analista non ha richiesto "
                            "questa modifica. Nessuna operazione è stata eseguita."
                        )

                        registra_evento(
                            "chiamata_bloccata",
                            {
                                "strumento": nome_strumento,
                                "motivo": contenuto_risultato,
                                "parametri": parametri
                            }
                        )

                    else:
                        try:
                            autorizzata = True

                            if nome_strumento in STRUMENTI_CONFERMA:
                                print(
                                    "\nATTENZIONE: Leo sta richiedendo "
                                    "un'operazione di modifica."
                                )
                                print(f"Strumento: {nome_strumento}")
                                print(f"Parametri: {parametri}")

                                registra_evento(
                                    "richiesta_conferma",
                                    {
                                        "strumento": nome_strumento,
                                        "parametri": parametri
                                    }
                                )

                                conferma = input(
                                    "\nVuoi autorizzare questa operazione? (s/n): "
                                ).strip().lower()

                                if conferma != "s":
                                    contenuto_risultato = (
                                        "Operazione non autorizzata dall'analista. "
                                        "La modifica richiesta non è stata eseguita."
                                    )

                                    registra_evento(
                                        "operazione_rifiutata",
                                        {
                                            "strumento": nome_strumento,
                                            "parametri": parametri
                                        }
                                    )

                                    print("\n" + contenuto_risultato)
                                    operazione_rifiutata = True
                                    autorizzata = False

                                else:
                                    registra_evento(
                                        "operazione_autorizzata",
                                        {
                                            "strumento": nome_strumento,
                                            "parametri": parametri
                                        }
                                    )

                            if autorizzata:
                                registra_evento(
                                    "chiamata_strumento",
                                    {
                                        "strumento": nome_strumento,
                                        "parametri": parametri
                                    }
                                )

                                risultato_tool = await sessione.call_tool(
                                    nome_strumento,
                                    parametri
                                )

                                contenuto_risultato = "\n".join(
                                    contenuto.text
                                    for contenuto in risultato_tool.content
                                    if hasattr(contenuto, "text")
                                )

                                riepilogo = None

                                if risultato_tool.is_error:
                                    contenuto_risultato = (
                                        "Errore durante l'esecuzione dello strumento: "
                                        f"{contenuto_risultato}"
                                    )

                                    if nome_strumento in STRUMENTI_CONFERMA:
                                        modifica_non_confermata = True

                                else:
                                    if (
                                        nome_strumento == "recupera_segnalazione_sicurezza"
                                        and "non è presente nel database"
                                        in contenuto_risultato.lower()
                                    ):
                                        segnalazione_non_trovata = True
                                        strumenti_eseguiti.add(nome_strumento)

                                    if (
                                        nome_strumento == "recupera_segnalazione_sicurezza"
                                        and not segnalazione_non_trovata
                                    ):
                                        dati_segnalazione = estrai_oggetto_json(
                                            contenuto_risultato
                                        )

                                        if (
                                            dati_segnalazione
                                            and dati_segnalazione.get("alert_code")
                                            == codice_segnalazione
                                        ):
                                            strumenti_eseguiti.add(nome_strumento)
                                        else:
                                            segnalazione_non_trovata = True
                                            strumenti_eseguiti.add(nome_strumento)
                                            contenuto_risultato = (
                                                f"La segnalazione "
                                                f"{codice_segnalazione} "
                                                "non è stata trovata o non è stato "
                                                "possibile verificarne il recupero. "
                                                "Interrompi l'analisi: non chiamare "
                                                "altri strumenti e non inventare "
                                                "eventi o informazioni sulla risorsa."
                                            )

                                    if nome_strumento == "analizza_eventi_sicurezza":
                                        eventi = estrai_eventi(risultato_tool)

                                        hostnames_trovati.update(
                                            evento["hostname"]
                                            for evento in eventi
                                            if isinstance(
                                                evento.get("hostname"), str
                                            )
                                            and evento["hostname"].strip()
                                        )

                                        riepilogo = riepiloga_eventi(risultato_tool)

                                        eventi_ordinati = sorted(
                                            eventi,
                                            key=lambda evento: evento.get(
                                                "event_time", ""
                                            )
                                        )

                                        cronologia = []
                                        evento_precedente = None

                                        for evento in eventi_ordinati:
                                            tipo_evento = evento.get(
                                                "event_type",
                                                "non specificato"
                                            )

                                            if tipo_evento == "failed_login":
                                                descrizione_evento = (
                                                    "Autenticazione fallita"
                                                )
                                            elif tipo_evento == "successful_login":
                                                descrizione_evento = (
                                                    "Autenticazione riuscita"
                                                )
                                            else:
                                                descrizione_evento = tipo_evento

                                            orario_evento = evento.get(
                                                "event_time",
                                                ""
                                            )
                                            intervallo = ""

                                            if evento_precedente:
                                                try:
                                                    orario_precedente = datetime.strptime(
                                                        evento_precedente,
                                                        "%Y-%m-%d %H:%M:%S"
                                                    )

                                                    orario_corrente = datetime.strptime(
                                                        orario_evento,
                                                        "%Y-%m-%d %H:%M:%S"
                                                    )

                                                    differenza = (
                                                        orario_corrente
                                                        - orario_precedente
                                                    )

                                                    secondi = int(
                                                        differenza.total_seconds()
                                                    )

                                                    if secondi >= 0:
                                                        minuti = secondi // 60
                                                        ore = minuti // 60
                                                        minuti_residui = minuti % 60

                                                        if ore:
                                                            intervallo = (
                                                                " Intervallo dal precedente "
                                                                "evento: "
                                                                f"{ore} ore e "
                                                                f"{minuti_residui} minuti."
                                                            )
                                                        else:
                                                            intervallo = (
                                                                " Intervallo dal precedente "
                                                                "evento: "
                                                                f"{minuti} minuti."
                                                            )

                                                except (ValueError, TypeError):
                                                    intervallo = (
                                                        " Intervallo temporale "
                                                        "non disponibile."
                                                    )

                                            cronologia.append(
                                                f"- {orario_evento}: "
                                                f"{descrizione_evento}. "
                                                f"{evento.get('details', '')}"
                                                f"{intervallo}"
                                            )

                                            evento_precedente = orario_evento

                                        contenuto_risultato += (
                                            "\n\nRIEPILOGO AUTOMATICO DEGLI EVENTI "
                                            "(conteggio eseguito da Python):\n"
                                            f"- Numero totale di eventi: "
                                            f"{riepilogo['numero_eventi']}\n"
                                            f"- Autenticazioni fallite: "
                                            f"{riepilogo['autenticazioni_fallite']}\n"
                                            f"- Autenticazioni riuscite: "
                                            f"{riepilogo['autenticazioni_riuscite']}\n"
                                            "\nCRONOLOGIA DEGLI EVENTI "
                                            "(ordinata da Python):\n"
                                            + "\n".join(cronologia)
                                        )

                                        strumenti_eseguiti.add(nome_strumento)

                                    elif (
                                        nome_strumento
                                        == "recupera_informazioni_risorsa"
                                    ):
                                        if contenuto_risultato.strip():
                                            strumenti_eseguiti.add(nome_strumento)

                                    elif nome_strumento not in STRUMENTI_CONFERMA:
                                        if contenuto_risultato.strip():
                                            strumenti_eseguiti.add(nome_strumento)

                                    if (
                                        nome_strumento in STRUMENTI_CONFERMA
                                        and contenuto_risultato.strip()
                                    ):
                                        if verifica_risultato_modifica(
                                            nome_strumento,
                                            contenuto_risultato,
                                            parametri
                                        ):
                                            strumenti_eseguiti.add(nome_strumento)
                                            modifica_eseguita = True

                                            if nome_strumento == "aggiorna_stato_incidente":
                                                modifica_confermata_dati = {
                                                    "codice_incidente": parametri[
                                                        "codice_incidente"
                                                    ],
                                                    "nuovo_stato": parametri[
                                                        "nuovo_stato"
                                                    ]
                                                }

                                            elif nome_strumento == "crea_incidente_sicurezza":
                                                modifica_confermata_dati = {
                                                    "codice_incidente": parametri[
                                                        "codice_incidente"
                                                    ],
                                                    "titolo": parametri["titolo"],
                                                    "stato": "open"
                                                }

                                            registra_evento(
                                                "modifica_confermata",
                                                {
                                                    "strumento": nome_strumento,
                                                    "parametri": parametri
                                                }
                                            )
                                        else:
                                            modifica_non_confermata = True

                                            registra_evento(
                                                "modifica_non_confermata",
                                                {
                                                    "strumento": nome_strumento,
                                                    "parametri": parametri,
                                                    "risultato": contenuto_risultato
                                                }
                                            )

                                    if (
                                        not contenuto_risultato.strip()
                                        and not risultato_tool.is_error
                                    ):
                                        if (
                                            nome_strumento
                                            == "recupera_segnalazione_sicurezza"
                                        ):
                                            segnalazione_non_trovata = True
                                            strumenti_eseguiti.add(nome_strumento)
                                            contenuto_risultato = (
                                                f"La segnalazione "
                                                f"{parametri.get('codice_segnalazione')} "
                                                "non è presente nel database. "
                                                "Interrompi l'analisi e comunica "
                                                "che la segnalazione non è stata trovata."
                                            )

                                        elif (
                                            nome_strumento
                                            == "analizza_eventi_sicurezza"
                                        ):
                                            strumenti_eseguiti.add(nome_strumento)
                                            contenuto_risultato = (
                                                "Nessun evento associato alla "
                                                "segnalazione richiesta."
                                            )

                                        else:
                                            contenuto_risultato = (
                                                "Lo strumento non ha restituito contenuti."
                                            )

                                registra_evento(
                                    "risultato_strumento",
                                    {
                                        "strumento": nome_strumento,
                                        "parametri": parametri,
                                        "risultato": contenuto_risultato,
                                        "errore": risultato_tool.is_error,
                                        "riepilogo_eventi": riepilogo
                                    }
                                )

                        except Exception as errore:
                            contenuto_risultato = (
                                "Errore durante la chiamata allo strumento: "
                                f"{str(errore)}"
                            )

                            if nome_strumento in STRUMENTI_CONFERMA:
                                modifica_non_confermata = True

                            registra_evento(
                                "errore_strumento",
                                {
                                    "strumento": nome_strumento,
                                    "parametri": parametri,
                                    "errore": str(errore)
                                }
                            )

            print("\nRisultato dello strumento:")
            print(contenuto_risultato)

            messaggi.append({
                "role": "tool",
                "tool_name": nome_strumento or "strumento_sconosciuto",
                "content": contenuto_risultato
            })

            if operazione_rifiutata or modifica_non_confermata:
                break

        if operazione_rifiutata:
            break

        if modifica_non_confermata:
            print(
                "\nOperazione non completata: il sistema non ha "
                "confermato l'esecuzione della modifica."
            )

            registra_evento(
                "ciclo_interrotto_modifica_non_confermata",
                {
                    "strumenti_eseguiti": sorted(strumenti_eseguiti)
                }
            )
            break

        if iterazione == MAX_ITERAZIONI:
            print("\nRaggiunto il numero massimo di iterazioni.")

    if operazione_rifiutata:
        print("\nCiclo dell'agente interrotto.")

        if modifica_eseguita:
            print(
                "La richiesta successiva è stata rifiutata. "
                "La modifica precedentemente autorizzata resta eseguita."
            )
        else:
            print(
                "L'analista non ha autorizzato la modifica richiesta. "
                "Nessuna modifica è stata eseguita."
            )

    elif not ciclo_completato and not modifica_non_confermata:
        strumenti_mancanti = (
            set()
            if segnalazione_non_trovata
            else strumenti_richiesti - strumenti_eseguiti
        )

        if strumenti_mancanti:
            print(
                "\nOperazione incompleta: non sono stati utilizzati "
                "tutti gli strumenti richiesti."
            )
            print(
                "Strumenti mancanti: "
                + ", ".join(sorted(strumenti_mancanti))
            )

            registra_evento(
                "operazione_incompleta",
                {
                    "strumenti_mancanti": sorted(strumenti_mancanti)
                }
            )

        else:
            risposta_finale = provider.chat(messaggi=messaggi)

            token_totali_prompt += risposta_finale["prompt_eval_count"]
            token_totali_risposta += risposta_finale["eval_count"]

            contenuto_finale = risposta_finale["message"].get(
                "content",
                "L'analisi è stata interrotta al raggiungimento del limite previsto."
            )

            print("\nRisposta finale di Leo:")
            print(contenuto_finale)

            ciclo_completato = True

            registra_evento(
                "risposta_finale",
                {
                    "contenuto": contenuto_finale,
                    "token_prompt": risposta_finale["prompt_eval_count"],
                    "token_risposta": risposta_finale["eval_count"]
                }
            )

    registra_evento(
        "fine_ciclo",
        {
            "ciclo_completato": ciclo_completato,
            "operazione_rifiutata": operazione_rifiutata,
            "modifica_non_confermata": modifica_non_confermata,
            "modifica_eseguita": modifica_eseguita,
            "strumenti_eseguiti": sorted(strumenti_eseguiti),
            "strumenti_richiesti": sorted(strumenti_richiesti),
            "token_prompt_totali": token_totali_prompt,
            "token_risposta_totali": token_totali_risposta,
            "token_totali": token_totali_prompt + token_totali_risposta
        }
    )

    print("\nToken utilizzati nell'intero ciclo:")
    print(f"Prompt: {token_totali_prompt}")
    print(f"Risposta: {token_totali_risposta}")
    print(f"Totale: {token_totali_prompt + token_totali_risposta}")


async def verifica_connessione_mcp():
    """Avvia il server MCP e verifica il ciclo di interazione con Leo."""

    parametri_server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_server.server"],
        cwd=str(BASE_DIR)
    )

    provider = OllamaProvider()

    try:
        async with stdio_client(parametri_server) as (
            flusso_lettura,
            flusso_scrittura
        ):
            async with ClientSession(
                flusso_lettura,
                flusso_scrittura
            ) as sessione:
                await sessione.initialize()

                risultato = await sessione.list_tools()
                strumenti_ollama = converti_strumenti(risultato.tools)

                print("\nConnessione al server MCP riuscita.")
                print(f"Strumenti disponibili: {len(strumenti_ollama)}")

                print("\nLeo è pronto.")
                print("Inserisci la tua richiesta oppure scrivi 'esci' per terminare.")

                while True:
                    richiesta_analista = input("\nTu: ").strip()

                    if not richiesta_analista:
                        continue

                    if richiesta_analista.lower() in {"esci", "exit", "quit"}:
                        print("\nChiusura di SOC Assistant.")
                        break

                    await esegui_agente(
                        sessione,
                        provider,
                        strumenti_ollama,
                        richiesta_analista
                    )

    finally:
        provider.close()


if __name__ == "__main__":
    asyncio.run(verifica_connessione_mcp())