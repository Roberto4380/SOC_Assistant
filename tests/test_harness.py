
import unittest
from types import SimpleNamespace

from agente.harness import (
    verifica_parametri,
    verifica_richiesta_modifica,
    estrai_eventi,
    riepiloga_eventi,
    converti_strumenti
)


class TestVerificaParametri(unittest.TestCase):

    def test_parametri_obbligatori_validi(self):
        """Verifica l'accettazione di parametri corretti."""

        valido, errore = verifica_parametri(
            "recupera_segnalazione_sicurezza",
            {"codice_segnalazione": "ALERT-001"}
        )

        self.assertTrue(valido)
        self.assertIsNone(errore)

    def test_parametro_obbligatorio_mancante(self):
        """Verifica il blocco di un parametro mancante."""

        valido, errore = verifica_parametri(
            "recupera_segnalazione_sicurezza",
            {}
        )

        self.assertFalse(valido)
        self.assertIn("codice_segnalazione", errore)

    def test_parametro_obbligatorio_vuoto(self):
        """Verifica il blocco di un parametro vuoto."""

        valido, errore = verifica_parametri(
            "cerca_ioc",
            {"valore_ioc": "   "}
        )

        self.assertFalse(valido)
        self.assertIn("valore_ioc", errore)


class TestVerificaRichiestaModifica(unittest.TestCase):

    def test_creazione_incidente_richiesta(self):
        """Verifica il riconoscimento di una richiesta di creazione."""

        risultato = verifica_richiesta_modifica(
            "Crea un nuovo incidente di sicurezza",
            "crea_incidente_sicurezza"
        )

        self.assertTrue(risultato)

    def test_creazione_incidente_non_richiesta(self):
        """Verifica il blocco di una creazione non richiesta."""

        risultato = verifica_richiesta_modifica(
            "Analizza la segnalazione senza creare incidenti",
            "crea_incidente_sicurezza"
        )

        self.assertFalse(risultato)

    def test_aggiornamento_stato_richiesto(self):
        """Verifica il riconoscimento di una richiesta di aggiornamento."""

        risultato = verifica_richiesta_modifica(
            "Aggiorna lo stato dell'incidente",
            "aggiorna_stato_incidente"
        )

        self.assertTrue(risultato)

    def test_aggiornamento_stato_non_richiesto(self):
        """Verifica il blocco di un aggiornamento non richiesto."""

        risultato = verifica_richiesta_modifica(
            "Analizza l'incidente senza modificare nulla",
            "aggiorna_stato_incidente"
        )

        self.assertFalse(risultato)


class TestEstraiEventi(unittest.TestCase):

    def test_estrazione_eventi_json(self):
        """Verifica l'estrazione di un evento in formato JSON."""

        risultato = SimpleNamespace(content=[
            SimpleNamespace(text='{"event_type": "failed_login"}')
        ])

        eventi = estrai_eventi(risultato)

        self.assertEqual(len(eventi), 1)
        self.assertEqual(eventi[0]["event_type"], "failed_login")

    def test_estrazione_elenco_eventi(self):
        """Verifica l'estrazione di più eventi da un elenco JSON."""

        risultato = SimpleNamespace(content=[
            SimpleNamespace(text=(
                '[{"event_type": "failed_login"}, '
                '{"event_type": "successful_login"}]'
            ))
        ])

        eventi = estrai_eventi(risultato)

        self.assertEqual(len(eventi), 2)
        self.assertEqual(eventi[1]["event_type"], "successful_login")

    def test_risultato_senza_eventi(self):
        """Verifica il comportamento in assenza di eventi."""

        risultato = SimpleNamespace(content=[
            SimpleNamespace(text="Nessun evento disponibile")
        ])

        eventi = estrai_eventi(risultato)

        self.assertEqual(eventi, [])


class TestRiepilogaEventi(unittest.TestCase):

    def test_conteggio_eventi_autenticazione(self):
        """Verifica il conteggio delle autenticazioni fallite e riuscite."""

        risultato = SimpleNamespace(content=[
            SimpleNamespace(text=(
                '[{"event_type": "failed_login"}, '
                '{"event_type": "failed_login"}, '
                '{"event_type": "successful_login"}]'
            ))
        ])

        riepilogo = riepiloga_eventi(risultato)

        self.assertEqual(riepilogo["numero_eventi"], 3)
        self.assertEqual(riepilogo["autenticazioni_fallite"], 2)
        self.assertEqual(riepilogo["autenticazioni_riuscite"], 1)


class TestConvertiStrumenti(unittest.TestCase):

    def test_conversione_strumento_mcp(self):
        """Verifica la conversione di uno strumento nel formato Ollama."""

        strumento = SimpleNamespace(
            name="recupera_segnalazione_sicurezza",
            description="Recupera una segnalazione",
            input_schema={
                "type": "object",
                "properties": {
                    "codice_segnalazione": {"type": "string"}
                }
            }
        )

        strumenti = converti_strumenti([strumento])

        self.assertEqual(len(strumenti), 1)
        self.assertEqual(strumenti[0]["type"], "function")
        self.assertEqual(
            strumenti[0]["function"]["name"],
            "recupera_segnalazione_sicurezza"
        )


if __name__ == "__main__":
    unittest.main()
