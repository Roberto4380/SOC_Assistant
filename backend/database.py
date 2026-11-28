
from pathlib import Path
import sqlite3


BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_PATH = BASE_DIR / "data" / "soc_assistant.db"


def recupera_segnalazione_sicurezza(codice_segnalazione: str) -> dict | None:
    """Recupera una segnalazione di sicurezza tramite il suo codice."""

    # Connessione al database
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        # Ricerca della segnalazione tramite il codice
        cursor = connection.execute("""
            SELECT
                id,
                alert_code,
                title,
                description,
                severity,
                status,
                source,
                created_at,
                updated_at
            FROM security_alert
            WHERE alert_code = ?
        """, (codice_segnalazione,))

        # Risultato della ricerca
        segnalazione = cursor.fetchone()

        return dict(segnalazione) if segnalazione is not None else None

    finally:
        connection.close()


def cerca_ioc(valore_ioc: str) -> dict | None:
    """Cerca un indicatore di compromissione tramite il suo valore."""

    # Connessione al database
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        # Ricerca dell'indicatore di compromissione
        cursor = connection.execute("""
            SELECT
                id,
                ioc_type,
                ioc_value,
                reputation,
                description,
                source,
                first_seen,
                last_seen
            FROM indicatori_compromissione
            WHERE ioc_value = ?
        """, (valore_ioc,))

        # Risultato della ricerca
        indicatore = cursor.fetchone()

        return dict(indicatore) if indicatore is not None else None

    finally:
        connection.close()


def recupera_informazioni_risorsa(hostname: str) -> dict | None:
    """Recupera le informazioni di una risorsa aziendale tramite hostname."""

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        # Ricerca della risorsa aziendale tramite hostname
        cursor = connection.execute("""
            SELECT
                id,
                hostname,
                ip_address,
                operating_system,
                criticality,
                environment,
                created_at
            FROM assets
            WHERE hostname = ?
        """, (hostname,))

        # Risultato della ricerca
        risorsa = cursor.fetchone()

        return dict(risorsa) if risorsa is not None else None

    finally:
        connection.close()


def analizza_eventi_sicurezza(codice_segnalazione: str) -> list[dict]:
    """Recupera gli eventi di sicurezza collegati a una segnalazione."""

    # Connessione al database
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        # Recupera gli eventi associati alla segnalazione
        cursor = connection.execute("""
            SELECT
                eventi_sicurezza.id,
                security_alert.alert_code,
                eventi_sicurezza.event_type,
                eventi_sicurezza.source,
                eventi_sicurezza.event_time,
                eventi_sicurezza.details,
                assets.hostname,
                assets.ip_address
            FROM eventi_sicurezza
            INNER JOIN security_alert
                ON eventi_sicurezza.alert_id = security_alert.id
            LEFT JOIN assets
                ON eventi_sicurezza.asset_id = assets.id
            WHERE security_alert.alert_code = ?
            ORDER BY eventi_sicurezza.event_time
        """, (codice_segnalazione,))

        # Recupera tutti gli eventi trovati
        eventi = cursor.fetchall()

        # Restituisce lista di dizionari
        return [dict(evento) for evento in eventi]

    finally:
        connection.close()


def crea_incidente_sicurezza(
    codice_incidente: str,
    titolo: str,
    descrizione: str,
    gravita: str,
    codici_segnalazioni: list[str]
) -> dict:
    """Crea un nuovo incidente e lo collega alle segnalazioni indicate."""

    # Verifica dei parametri obbligatori
    if not isinstance(codice_incidente, str) or not codice_incidente.strip():
        raise ValueError("Codice dell'incidente non valido.")

    if not isinstance(titolo, str) or not titolo.strip():
        raise ValueError("Titolo dell'incidente non valido.")

    if not isinstance(descrizione, str) or not descrizione.strip():
        raise ValueError("Descrizione dell'incidente non valida.")

    if gravita not in ("low", "medium", "high", "critical"):
        raise ValueError("Livello di gravità non valido.")

    if not isinstance(codici_segnalazioni, list) or not codici_segnalazioni:
        raise ValueError(
            "È necessario indicare almeno una segnalazione da collegare."
        )

    if any(
        not isinstance(codice, str) or not codice.strip()
        for codice in codici_segnalazioni
    ):
        raise ValueError("Uno o più codici delle segnalazioni non sono validi.")

    if len(codici_segnalazioni) != len(set(codici_segnalazioni)):
        raise ValueError("Non è possibile inserire segnalazioni duplicate.")

    # Connessione al database
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    try:
        segnalazioni = []

        # Verifica l'esistenza di tutte le segnalazioni
        for codice in codici_segnalazioni:
            cursor = connection.execute("""
                SELECT id, alert_code
                FROM security_alert
                WHERE alert_code = ?
            """, (codice,))

            segnalazione = cursor.fetchone()

            if segnalazione is None:
                raise ValueError(
                    f"Segnalazione non trovata: {codice}"
                )

            segnalazioni.append({
                "id": segnalazione["id"],
                "codice": segnalazione["alert_code"]
            })

        # Creazione del nuovo incidente
        cursor = connection.execute("""
            INSERT INTO incidenti_sicurezza
            (incident_code, title, description, severity, status)
            VALUES (?, ?, ?, ?, 'open')
        """, (
            codice_incidente,
            titolo,
            descrizione,
            gravita
        ))

        id_incidente = cursor.lastrowid

        # Collegamento dell'incidente alle segnalazioni
        for segnalazione in segnalazioni:
            connection.execute("""
                INSERT INTO alert_incidenti
                (incident_id, alert_id)
                VALUES (?, ?)
            """, (
                id_incidente,
                segnalazione["id"]
            ))

        connection.commit()

        # Recupero dei dati dell'incidente appena creato
        cursor = connection.execute("""
            SELECT *
            FROM incidenti_sicurezza
            WHERE id = ?
        """, (id_incidente,))

        incidente = cursor.fetchone()

        if incidente is None:
            raise RuntimeError(
                "Non è stato possibile verificare l'incidente creato."
            )

        # Recupero dei codici delle segnalazioni effettivamente collegate
        cursor = connection.execute("""
            SELECT security_alert.alert_code
            FROM alert_incidenti
            INNER JOIN security_alert
                ON alert_incidenti.alert_id = security_alert.id
            WHERE alert_incidenti.incident_id = ?
            ORDER BY security_alert.alert_code
        """, (id_incidente,))

        codici_collegati = [
            riga["alert_code"]
            for riga in cursor.fetchall()
        ]

        risultato = dict(incidente)
        risultato["alert_codes"] = codici_collegati

        return risultato

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def aggiorna_stato_incidente(
    codice_incidente: str,
    nuovo_stato: str,
    risoluzione: str | None = None
) -> dict | None:
    """Aggiorna lo stato di un incidente di sicurezza."""

    # Verifica dei parametri obbligatori
    if not isinstance(codice_incidente, str) or not codice_incidente.strip():
        raise ValueError("Codice dell'incidente non valido.")

    stati_validi = ("open", "investigating", "resolved", "closed")

    if not isinstance(nuovo_stato, str) or nuovo_stato not in stati_validi:
        raise ValueError("Stato dell'incidente non valido.")

    if risoluzione is not None and not isinstance(risoluzione, str):
        raise ValueError("Descrizione della risoluzione non valida.")

    # Connessione al database
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    try:
        # Verifica l'esistenza dell'incidente
        cursor = connection.execute("""
            SELECT id
            FROM incidenti_sicurezza
            WHERE incident_code = ?
        """, (codice_incidente,))

        incidente_esistente = cursor.fetchone()

        if incidente_esistente is None:
            return None

        # Aggiornamento dello stato dell'incidente
        connection.execute("""
            UPDATE incidenti_sicurezza
            SET status = ?,
                resolution = COALESCE(?, resolution),
                updated_at = CURRENT_TIMESTAMP
            WHERE incident_code = ?
        """, (
            nuovo_stato,
            risoluzione,
            codice_incidente
        ))

        connection.commit()

        cursor = connection.execute("""
            SELECT *
            FROM incidenti_sicurezza
            WHERE incident_code = ?
        """, (codice_incidente,))

        incidente = cursor.fetchone()

        return dict(incidente)

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
