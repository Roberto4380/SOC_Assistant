import unittest
import sqlite3
import tempfile
from pathlib import Path
from contextlib import closing
from unittest.mock import patch

from backend.database import (
    recupera_segnalazione_sicurezza,
    cerca_ioc,
    recupera_informazioni_risorsa,
    analizza_eventi_sicurezza,
    crea_incidente_sicurezza,
    aggiorna_stato_incidente
)


class TestRecuperaSegnalazioneSicurezza(unittest.TestCase):

    def test_recupero_segnalazione_esistente(self):
        """Verifica il recupero di una segnalazione presente nel database."""

        segnalazione = recupera_segnalazione_sicurezza("ALERT-001")

        self.assertIsNotNone(segnalazione)
        self.assertEqual(segnalazione["alert_code"], "ALERT-001")
        self.assertEqual(segnalazione["title"], "Accesso anomalo al server aziendale")
        self.assertEqual(segnalazione["severity"], "high")

    def test_recupero_segnalazione_inesistente(self):
        """Verifica il comportamento quando la segnalazione non esiste."""

        segnalazione = recupera_segnalazione_sicurezza("ALERT-INESISTENTE")

        self.assertIsNone(segnalazione)


class TestCercaIoc(unittest.TestCase):

    def test_ricerca_ioc_esistente(self):
        """Verifica la ricerca di un indicatore presente nel database."""

        ioc = cerca_ioc("203.0.113.45")

        self.assertIsNotNone(ioc)
        self.assertEqual(ioc["ioc_value"], "203.0.113.45")
        self.assertEqual(ioc["ioc_type"], "ip")
        self.assertEqual(ioc["reputation"], "malicious")

    def test_ricerca_ioc_inesistente(self):
        """Verifica il comportamento quando l'indicatore non esiste."""

        ioc = cerca_ioc("192.0.2.250")

        self.assertIsNone(ioc)


class TestRecuperaInformazioniRisorsa(unittest.TestCase):

    def test_recupero_risorsa_esistente(self):
        """Verifica il recupero di una risorsa presente nel database."""

        risorsa = recupera_informazioni_risorsa("SRV-DC01")

        self.assertIsNotNone(risorsa)
        self.assertEqual(risorsa["hostname"], "SRV-DC01")
        self.assertEqual(risorsa["criticality"], "critical")

    def test_recupero_risorsa_inesistente(self):
        """Verifica il comportamento quando la risorsa non esiste."""

        risorsa = recupera_informazioni_risorsa("HOST-INESISTENTE")

        self.assertIsNone(risorsa)


class TestAnalizzaEventiSicurezza(unittest.TestCase):

    def test_recupero_eventi_esistenti(self):
        """Verifica il recupero degli eventi collegati a una segnalazione."""

        eventi = analizza_eventi_sicurezza("ALERT-001")

        self.assertEqual(len(eventi), 3)
        self.assertEqual(eventi[0]["event_type"], "failed_login")
        self.assertEqual(eventi[-1]["event_type"], "successful_login")

    def test_recupero_eventi_segnalazione_inesistente(self):
        """Verifica il comportamento quando la segnalazione non esiste."""

        eventi = analizza_eventi_sicurezza("ALERT-INESISTENTE")

        self.assertEqual(eventi, [])


class TestCreaIncidenteSicurezza(unittest.TestCase):

    def setUp(self):
        """Prepara un database temporaneo per i test."""

        self.cartella_temporanea = tempfile.TemporaryDirectory()
        self.database_temporaneo = Path(self.cartella_temporanea.name) / "test.db"

        percorso_schema = Path(__file__).resolve().parent.parent / "backend" / "schema.sql"
        schema = percorso_schema.read_text(encoding="utf-8")

        with closing(sqlite3.connect(self.database_temporaneo)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.executescript(schema)

            connection.execute("""
                INSERT INTO security_alert
                (alert_code, title, severity)
                VALUES ('ALERT-TEST-001', 'Segnalazione di prova', 'high')
            """)

            connection.commit()

        self.patch_database = patch(
            "backend.database.DATABASE_PATH",
            self.database_temporaneo
        )
        self.patch_database.start()

    def tearDown(self):
        """Ripristina il percorso originale e rimuove il database temporaneo."""

        self.patch_database.stop()
        self.cartella_temporanea.cleanup()

    def test_creazione_incidente_senza_segnalazioni(self):
        """Verifica che non sia possibile creare un incidente senza segnalazioni."""

        with self.assertRaises(ValueError):
            crea_incidente_sicurezza(
                "INC-TEST-001",
                "Incidente di prova",
                "Descrizione dell'incidente",
                "high",
                []
            )

        with closing(sqlite3.connect(self.database_temporaneo)) as connection:
            cursor = connection.execute("""
                SELECT COUNT(*)
                FROM incidenti_sicurezza
            """)

            self.assertEqual(cursor.fetchone()[0], 0)

    def test_creazione_incidente_con_segnalazione(self):
        """Verifica il collegamento di una segnalazione a un nuovo incidente."""

        incidente = crea_incidente_sicurezza(
            "INC-TEST-002",
            "Incidente collegato",
            "Descrizione dell'incidente",
            "critical",
            ["ALERT-TEST-001"]
        )

        with closing(sqlite3.connect(self.database_temporaneo)) as connection:
            cursor = connection.execute("""
                SELECT COUNT(*)
                FROM alert_incidenti
                WHERE incident_id = ?
            """, (incidente["id"],))

            conteggio = cursor.fetchone()[0]

        self.assertEqual(conteggio, 1)
        self.assertEqual(incidente["description"], "Descrizione dell'incidente")
        self.assertEqual(incidente["alert_codes"], ["ALERT-TEST-001"])

    def test_creazione_incidente_con_segnalazione_inesistente(self):
        """Verifica il comportamento quando la segnalazione non esiste."""

        with self.assertRaises(ValueError):
            crea_incidente_sicurezza(
                "INC-TEST-003",
                "Incidente di prova",
                "Descrizione dell'incidente",
                "high",
                ["ALERT-INESISTENTE"]
            )

        with closing(sqlite3.connect(self.database_temporaneo)) as connection:
            cursor = connection.execute("""
                SELECT COUNT(*)
                FROM incidenti_sicurezza
            """)

            self.assertEqual(cursor.fetchone()[0], 0)

    def test_creazione_incidente_con_gravita_non_valida(self):
        """Verifica il comportamento quando il livello di gravità non è valido."""

        with self.assertRaises(ValueError):
            crea_incidente_sicurezza(
                "INC-TEST-004",
                "Incidente di prova",
                "Descrizione dell'incidente",
                "urgent",
                ["ALERT-TEST-001"]
            )

    def test_creazione_incidente_con_codice_non_valido(self):
        """Verifica il rifiuto di un codice incidente non valido."""

        with self.assertRaises(ValueError):
            crea_incidente_sicurezza(
                "",
                "Incidente di prova",
                "Descrizione dell'incidente",
                "high",
                ["ALERT-TEST-001"]
            )

    def test_creazione_incidente_con_descrizione_non_valida(self):
        """Verifica il rifiuto di una descrizione vuota."""

        with self.assertRaises(ValueError):
            crea_incidente_sicurezza(
                "INC-TEST-007",
                "Incidente di prova",
                "",
                "high",
                ["ALERT-TEST-001"]
            )

    def test_creazione_incidente_con_segnalazioni_duplicate(self):
        """Verifica il rifiuto di segnalazioni duplicate."""

        with self.assertRaises(ValueError):
            crea_incidente_sicurezza(
                "INC-TEST-005",
                "Incidente di prova",
                "Descrizione dell'incidente",
                "high",
                ["ALERT-TEST-001", "ALERT-TEST-001"]
            )

    def test_creazione_incidente_con_elenco_non_valido(self):
        """Verifica il rifiuto di un elenco di segnalazioni non valido."""

        with self.assertRaises(ValueError):
            crea_incidente_sicurezza(
                "INC-TEST-006",
                "Incidente di prova",
                "Descrizione dell'incidente",
                "high",
                "ALERT-TEST-001"
            )


class TestAggiornaStatoIncidente(unittest.TestCase):

    def setUp(self):
        """Prepara un database temporaneo per i test."""

        self.cartella_temporanea = tempfile.TemporaryDirectory()
        self.database_temporaneo = Path(self.cartella_temporanea.name) / "test.db"

        percorso_schema = Path(__file__).resolve().parent.parent / "backend" / "schema.sql"
        schema = percorso_schema.read_text(encoding="utf-8")

        with closing(sqlite3.connect(self.database_temporaneo)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.executescript(schema)

            connection.execute("""
                INSERT INTO incidenti_sicurezza
                (incident_code, title, severity)
                VALUES ('INC-TEST-001', 'Incidente di prova', 'high')
            """)

            connection.commit()

        self.patch_database = patch(
            "backend.database.DATABASE_PATH",
            self.database_temporaneo
        )
        self.patch_database.start()

    def tearDown(self):
        """Ripristina il percorso originale e rimuove il database temporaneo."""

        self.patch_database.stop()
        self.cartella_temporanea.cleanup()

    def test_aggiornamento_stato_incidente(self):
        """Verifica l'aggiornamento dello stato di un incidente esistente."""

        incidente = aggiorna_stato_incidente(
            "INC-TEST-001",
            "investigating"
        )

        self.assertIsNotNone(incidente)
        self.assertEqual(incidente["status"], "investigating")

    def test_aggiornamento_incidente_inesistente(self):
        """Verifica il comportamento quando l'incidente non esiste."""

        incidente = aggiorna_stato_incidente(
            "INC-INESISTENTE",
            "investigating"
        )

        self.assertIsNone(incidente)

    def test_aggiornamento_con_stato_non_valido(self):
        """Verifica il rifiuto di uno stato non consentito."""

        with self.assertRaises(ValueError):
            aggiorna_stato_incidente(
                "INC-TEST-001",
                "in_attesa"
            )

    def test_aggiornamento_con_descrizione_risoluzione(self):
        """Verifica il salvataggio della descrizione della risoluzione."""

        incidente = aggiorna_stato_incidente(
            "INC-TEST-001",
            "resolved",
            "Attività sospetta verificata e contenuta."
        )

        self.assertEqual(incidente["status"], "resolved")
        self.assertEqual(
            incidente["resolution"],
            "Attività sospetta verificata e contenuta."
        )


if __name__ == "__main__":
    unittest.main()