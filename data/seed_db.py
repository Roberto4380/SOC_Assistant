
from pathlib import Path
import sqlite3


# Percorso database #
BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_PATH = BASE_DIR / "data" / "soc_assistant.db"


def popola_database():
    """Inserisce dati sintetici nel database del SOC."""

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute("PRAGMA foreign_keys = ON")

        cursor = connection.cursor()
         # Risorse Aziendali
        risorse = [
            ("SRV-DC01", "192.168.10.10", "Windows Server 2022", "critical", "production"),
            ("SRV-WEB01", "192.168.10.20", "Ubuntu 22.04", "high", "production"),
            ("SRV-DB01", "192.168.10.30", "Windows Server 2019", "critical", "production"),
            ("WS-FIN01", "192.168.20.15", "Windows 11", "high", "office"),
            ("WS-HR01", "192.168.20.25", "Windows 11", "medium", "office"),
        ]

        cursor.executemany("""
            INSERT OR IGNORE INTO assets
            (hostname, ip_address, operating_system, criticality, environment)
            VALUES (?, ?, ?, ?, ?)
        """, risorse)

        # Indicatori di Compromissione(IOC)
        indicatori = [
            ("ip", "203.0.113.45", "malicious", "IP associato a tentativi di accesso sospetti", "Synthetic Threat Intelligence"),
            ("ip", "198.51.100.78", "suspicious", "IP coinvolto in attività anomala", "Synthetic Threat Intelligence"),
            ("domain", "login-security-example.test", "malicious", "Dominio utilizzato in una simulazione di phishing", "Synthetic Threat Intelligence"),
            ("domain", "update-service-example.test", "suspicious", "Dominio sospetto rilevato durante un'indagine", "Synthetic Threat Intelligence"),
            ("hash", "a" * 64, "malicious", "Hash SHA-256 di un malware simulato", "Synthetic Malware Analysis"),
            ("url", "https://login-security-example.test/auth", "malicious", "URL associato a una simulazione di phishing", "Synthetic Threat Intelligence"),
        ]

        cursor.executemany("""
            INSERT OR IGNORE INTO indicatori_compromissione
            (ioc_type, ioc_value, reputation, description, source)
            VALUES (?, ?, ?, ?, ?)
        """, indicatori)


        # Segnalazioni di Sicurezza
        segnalazioni = [
            ("ALERT-001", "Accesso anomalo al server aziendale",
             "Rilevati numerosi tentativi di autenticazione non riusciti.",
             "high", "new", "Identity Protection"),

            ("ALERT-002", "Possibile campagna di phishing",
             "Rilevata un'e-mail contenente un collegamento sospetto.",
             "critical", "in_progress", "Email Security"),

            ("ALERT-003", "Comunicazione con IP sospetto",
             "Il server web ha stabilito una connessione verso un IP segnalato.",
             "medium", "new", "Network Monitoring"),

            ("ALERT-004", "Rilevamento di file sospetto",
             "Identificato un file con hash associato a malware simulato.",
             "critical", "in_progress", "Endpoint Security"),

            ("ALERT-005", "Attività anomala su workstation",
             "Rilevato un comportamento insolito su una workstation aziendale.",
             "low", "closed", "Endpoint Monitoring"),
        ]

        cursor.executemany("""
            INSERT OR IGNORE INTO security_alert
            (alert_code, title, description, severity, status, source)
            VALUES (?, ?, ?, ?, ?, ?)
        """, segnalazioni)

        # Incidenti di sicurezza
        incidenti = [
            ("INC-2026-001", "Tentativo di compromissione account",
             "Indagine relativa a tentativi di autenticazione anomali.",
             "high", "investigating"),

            ("INC-2026-002", "Campagna di phishing aziendale",
             "Analisi di una possibile campagna di phishing.",
             "critical", "open"),

            ("INC-2026-003", "Rilevamento malware simulato",
             "Indagine relativa al rilevamento di un file sospetto.",
             "critical", "resolved"),
        ]

        cursor.executemany("""
            INSERT OR IGNORE INTO incidenti_sicurezza
            (incident_code, title, description, severity, status)
            VALUES (?, ?, ?, ?, ?)
        """, incidenti)


        # Eventi di sicurezza
        eventi = [
            (1, 1, "failed_login", "Identity Protection", "2026-11-18 08:15:00", "Primo tentativo di autenticazione fallito."),
            (1, 1, "failed_login", "Identity Protection", "2026-11-18 08:17:00", "Sequenza di autenticazioni fallite."),
            (1, 1, "successful_login", "Identity Protection", "2026-11-18 08:20:00", "Autenticazione riuscita dopo diversi tentativi falliti."),
            (2, 4, "phishing_email", "Email Security", "2026-11-18 09:30:00", "E-mail contenente un URL sospetto."),
            (2, 4, "url_access", "Web Proxy", "2026-11-18 09:35:00", "Tentativo di accesso al dominio sospetto."),
            (3, 2, "outbound_connection", "Network Monitoring", "2026-11-18 10:10:00", "Connessione verso un IP con reputazione sospetta."),
            (3, 2, "dns_query", "DNS Monitoring", "2026-11-18 10:12:00", "Risoluzione di un dominio sospetto."),
            (4, 5, "malware_detection", "Endpoint Security", "2026-11-18 11:45:00", "Rilevamento di un file con hash malevolo."),
            (4, 5, "file_quarantine", "Endpoint Security", "2026-11-18 11:47:00", "File sospetto messo in quarantena."),
            (5, 5, "unusual_process", "Endpoint Monitoring", "2026-11-18 12:15:00", "Avvio di un processo non abituale."),
        ]

        cursor.executemany("""
            INSERT INTO eventi_sicurezza
            (alert_id, asset_id, event_type, source, event_time, details)
            VALUES (?, ?, ?, ?, ?, ?)
        """, eventi)

        # Segnalazioni - Assets
        relazioni_segnalazioni_risorse = [
            (1, 1),
            (2, 4),
            (3, 2),
            (4, 5),
            (5, 5),
        ]

        cursor.executemany("""
            INSERT OR IGNORE INTO alert_assets
            (alert_id, asset_id)
            VALUES (?, ?)
        """, relazioni_segnalazioni_risorse)

        # Segnalazioni - Indicatori Compromissione
        relazioni_segnalazioni_indicatori = [
            (1, 1),
            (2, 3),
            (2, 6),
            (3, 2),
            (3, 4),
            (4, 5),
        ]

        cursor.executemany("""
            INSERT OR IGNORE INTO alert_indicatori_compromissione
            (alert_id, ioc_id)
            VALUES (?, ?)
        """, relazioni_segnalazioni_indicatori)

        # Segnalazioni - Incidenti
        relazioni_incidenti_segnalazioni = [
            (1, 1),
            (2, 2),
            (3, 4),
        ]

        cursor.executemany("""
            INSERT OR IGNORE INTO alert_incidenti
            (incident_id, alert_id)
            VALUES (?, ?)
        """, relazioni_incidenti_segnalazioni)

        print("\nDatabase popolato correttamente!")
        print("\nRiepilogo dei dati:")

        tabelle = [
            "security_alert",
            "assets",
            "indicatori_compromissione",
            "eventi_sicurezza",
            "incidenti_sicurezza",
            "alert_assets",
            "alert_indicatori_compromissione",
            "alert_incidenti",
        ]

        for tabella in tabelle:
            cursor.execute(f"SELECT COUNT(*) FROM {tabella}")
            conteggio = cursor.fetchone()[0]
            print(f"- {tabella}: {conteggio} record")


if __name__ == "__main__":
    popola_database()