import asyncio
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from agente.harness import (
    esegui_agente,
    MAX_ITERAZIONI
)


class TestCicloAgente(unittest.TestCase):

    def test_rispetto_limite_massimo_iterazioni(self):
        """Verifica che l'agente non superi il limite previsto."""

        provider = MagicMock()

        provider.chat.return_value = {
            "prompt_eval_count": 10,
            "eval_count": 5,
            "message": {
                "content": "Analisi non ancora completata."
            }
        }

        with patch("agente.harness.registra_evento") as logger:
            asyncio.run(
                esegui_agente(
                    sessione=None,
                    provider=provider,
                    strumenti_ollama=[],
                    richiesta_analista="Analizza la segnalazione ALERT-001."
                )

            )

        richieste_modello = [
            chiamata
            for chiamata in logger.call_args_list
            if chiamata.args[0] == "richiesta_modello"
        ]

        self.assertEqual(len(richieste_modello), MAX_ITERAZIONI)
        self.assertEqual(provider.chat.call_count, MAX_ITERAZIONI)

    def test_rifiuto_operazione_impedisce_chiamata_tool(self):
        """Verifica che un rifiuto impedisca la modifica nel database."""

        richiesta = "Crea un nuovo incidente di sicurezza."

        messaggi = [
            {"role": "system", "content": "Istruzioni di prova."},
            {"role": "user", "content": richiesta}
        ]

        provider = MagicMock()
        provider.chat.return_value = {
            "prompt_eval_count": 10,
            "eval_count": 5,
            "message": {
                "content": "",
                "tool_calls": [
                    {
                        "function": {
                            "name": "crea_incidente_sicurezza",
                            "arguments": {
                                "codice_incidente": "INC-TEST-RIFIUTO",
                                "titolo": "Incidente di prova",
                                "gravita": "high",
                                "descrizione": "Descrizione dell'incidente di prova.",
                                "codici_segnalazioni": ["ALERT-TEST-001"]
                            }
                        }
                    }
                ]
            }
        }

        sessione = MagicMock()
        sessione.call_tool = AsyncMock()

        strumenti = [
            {
                "type": "function",
                "function": {
                    "name": "crea_incidente_sicurezza"
                }
            }
        ]

        with (
            patch("agente.harness.prepara_messaggi", return_value=messaggi),
            patch("agente.harness.registra_evento") as logger,
            patch("builtins.input", return_value="n")
        ):
            asyncio.run(
                esegui_agente(
                    sessione=sessione,
                    provider=provider,
                    strumenti_ollama=strumenti
                )
            )

        eventi = [
            chiamata.args[0]
            for chiamata in logger.call_args_list
        ]

        self.assertIn("richiesta_conferma", eventi)
        self.assertIn("operazione_rifiutata", eventi)
        self.assertNotIn("operazione_autorizzata", eventi)

        sessione.call_tool.assert_not_awaited()

    def test_autorizzazione_operazione_esegue_chiamata_tool(self):
        """Verifica che l'autorizzazione consenta la chiamata allo strumento."""

        richiesta = "Crea un nuovo incidente di sicurezza."

        messaggi = [
            {"role": "system", "content": "Istruzioni di prova."},
            {"role": "user", "content": richiesta}
        ]

        risposta_con_tool = {
            "prompt_eval_count": 10,
            "eval_count": 5,
            "message": {
                "content": "",
                "tool_calls": [
                    {
                        "function": {
                            "name": "crea_incidente_sicurezza",
                            "arguments": {
                                "codice_incidente": "INC-TEST-AUTORIZZATO",
                                "titolo": "Incidente di prova autorizzato",
                                "gravita": "high",
                                "descrizione": "Descrizione dell'incidente autorizzato.",
                                "codici_segnalazioni": ["ALERT-TEST-001"]
                            }
                        }
                    }
                ]
            }
        }

        risposta_finale = {
            "prompt_eval_count": 10,
            "eval_count": 5,
            "message": {
                "content": "Operazione completata."
            }
        }

        risultato_creazione = {
            "id": 1,
            "incident_code": "INC-TEST-AUTORIZZATO",
            "title": "Incidente di prova autorizzato",
            "description": "Descrizione dell'incidente autorizzato.",
            "severity": "high",
            "status": "open",
            "alert_codes": ["ALERT-TEST-001"]
        }

        provider = MagicMock()
        provider.chat.side_effect = [
            risposta_con_tool,
            risposta_finale,
            risposta_finale,
            risposta_finale,
            risposta_finale
        ]

        sessione = MagicMock()
        sessione.call_tool = AsyncMock(
            return_value=MagicMock(
                content=[
                    MagicMock(
                        text=__import__("json").dumps(risultato_creazione)
                    )
                ],
                is_error=False
            )
        )

        strumenti = [
            {
                "type": "function",
                "function": {
                    "name": "crea_incidente_sicurezza"
                }
            }
        ]

        with (
            patch("agente.harness.prepara_messaggi", return_value=messaggi),
            patch("agente.harness.registra_evento") as logger,
            patch("builtins.input", return_value="s")
        ):
            asyncio.run(
                esegui_agente(
                    sessione=sessione,
                    provider=provider,
                    strumenti_ollama=strumenti
                )
            )

        eventi = [
            chiamata.args[0]
            for chiamata in logger.call_args_list
        ]

        self.assertIn("richiesta_conferma", eventi)
        self.assertIn("operazione_autorizzata", eventi)
        self.assertNotIn("operazione_rifiutata", eventi)

        sessione.call_tool.assert_awaited_once()

    def test_parametro_obbligatorio_mancante_blocca_chiamata_tool(self):
        """Verifica che un parametro obbligatorio mancante blocchi lo strumento."""

        messaggi = [
            {"role": "system", "content": "Istruzioni di prova."},
            {"role": "user", "content": "Analizza la segnalazione ALERT-001."}
        ]

        risposta_con_tool = {
            "prompt_eval_count": 10,
            "eval_count": 5,
            "message": {
                "content": "",
                "tool_calls": [
                    {
                        "function": {
                            "name": "recupera_segnalazione_sicurezza",
                            "arguments": {}
                        }
                    }
                ]
            }
        }

        risposta_finale = {
            "prompt_eval_count": 10,
            "eval_count": 5,
            "message": {
                "content": "Non posso completare l'analisi."
            }
        }

        provider = MagicMock()
        provider.chat.side_effect = [
            risposta_con_tool,
            risposta_finale,
            risposta_finale,
            risposta_finale,
            risposta_finale
        ]

        sessione = MagicMock()
        sessione.call_tool = AsyncMock()

        strumenti = [
            {
                "type": "function",
                "function": {
                    "name": "recupera_segnalazione_sicurezza"
                }
            }
        ]

        with (
            patch("agente.harness.prepara_messaggi", return_value=messaggi),
            patch("agente.harness.registra_evento") as logger
        ):
            asyncio.run(
                esegui_agente(
                    sessione=sessione,
                    provider=provider,
                    strumenti_ollama=strumenti
                )
            )

        eventi = [
            chiamata.args[0]
            for chiamata in logger.call_args_list
        ]

        self.assertIn("chiamata_bloccata", eventi)
        sessione.call_tool.assert_not_awaited()

        chiamate_bloccate = [
            chiamata
            for chiamata in logger.call_args_list
            if chiamata.args[0] == "chiamata_bloccata"
        ]

        self.assertTrue(
            any(
                "codice_segnalazione" in chiamata.args[1]["motivo"]
                for chiamata in chiamate_bloccate
            )
        )

    def test_parametri_con_tipo_non_valido_bloccano_chiamata_tool(self):
        """Verifica che parametri non rappresentati da un dizionario siano bloccati."""

        messaggi = [
            {"role": "system", "content": "Istruzioni di prova."},
            {"role": "user", "content": "Recupera la segnalazione ALERT-001."}
        ]

        risposta_con_tool = {
            "prompt_eval_count": 10,
            "eval_count": 5,
            "message": {
                "content": "",
                "tool_calls": [
                    {
                        "function": {
                            "name": "recupera_segnalazione_sicurezza",
                            "arguments": ["ALERT-001"]
                        }
                    }
                ]
            }
        }

        risposta_finale = {
            "prompt_eval_count": 10,
            "eval_count": 5,
            "message": {
                "content": "Non posso completare l'operazione."
            }
        }

        provider = MagicMock()
        provider.chat.side_effect = [
            risposta_con_tool,
            risposta_finale,
            risposta_finale,
            risposta_finale,
            risposta_finale
        ]

        sessione = MagicMock()
        sessione.call_tool = AsyncMock()

        strumenti = [
            {
                "type": "function",
                "function": {
                    "name": "recupera_segnalazione_sicurezza"
                }
            }
        ]

        with (
            patch("agente.harness.prepara_messaggi", return_value=messaggi),
            patch("agente.harness.registra_evento") as logger
        ):
            asyncio.run(
                esegui_agente(
                    sessione=sessione,
                    provider=provider,
                    strumenti_ollama=strumenti
                )
            )

        chiamate_bloccate = [
            chiamata
            for chiamata in logger.call_args_list
            if chiamata.args[0] == "chiamata_bloccata"
        ]

        self.assertTrue(chiamate_bloccate)
        self.assertIn(
            "non sono validi",
            chiamate_bloccate[0].args[1]["motivo"]
        )

        sessione.call_tool.assert_not_awaited()

    def test_errore_chiamata_mcp_viene_gestito(self):
        """Verifica che un'eccezione MCP venga intercettata e registrata."""

        messaggi = [
            {"role": "system", "content": "Istruzioni di prova."},
            {"role": "user", "content": "Recupera la segnalazione ALERT-001."}
        ]

        risposta_con_tool = {
            "prompt_eval_count": 10,
            "eval_count": 5,
            "message": {
                "content": "",
                "tool_calls": [
                    {
                        "function": {
                            "name": "recupera_segnalazione_sicurezza",
                            "arguments": {
                                "codice_segnalazione": "ALERT-001"
                            }
                        }
                    }
                ]
            }
        }

        risposta_finale = {
            "prompt_eval_count": 10,
            "eval_count": 5,
            "message": {
                "content": "Non è stato possibile recuperare la segnalazione."
            }
        }

        provider = MagicMock()
        provider.chat.side_effect = [
            risposta_con_tool,
            risposta_finale,
            risposta_finale,
            risposta_finale,
            risposta_finale
        ]

        sessione = MagicMock()
        sessione.call_tool = AsyncMock(
            side_effect=RuntimeError("Connessione MCP non disponibile")
        )

        strumenti = [
            {
                "type": "function",
                "function": {
                    "name": "recupera_segnalazione_sicurezza"
                }
            }
        ]

        with (
            patch("agente.harness.prepara_messaggi", return_value=messaggi),
            patch("agente.harness.registra_evento") as logger
        ):
            asyncio.run(
                esegui_agente(
                    sessione=sessione,
                    provider=provider,
                    strumenti_ollama=strumenti
                )
            )

        errori = [
            chiamata
            for chiamata in logger.call_args_list
            if chiamata.args[0] == "errore_strumento"
        ]

        self.assertTrue(errori)

        self.assertIn(
            "Connessione MCP non disponibile",
            errori[0].args[1]["errore"]
        )

        sessione.call_tool.assert_awaited_once()

    def test_risultato_mcp_con_errore_viene_registrato(self):
        """Verifica la gestione di un errore restituito dallo strumento MCP."""

        messaggi = [
            {"role": "system", "content": "Istruzioni di prova."},
            {"role": "user", "content": "Recupera la segnalazione ALERT-001."}
        ]

        risposta_con_tool = {
            "prompt_eval_count": 10,
            "eval_count": 5,
            "message": {
                "content": "",
                "tool_calls": [
                    {
                        "function": {
                            "name": "recupera_segnalazione_sicurezza",
                            "arguments": {
                                "codice_segnalazione": "ALERT-001"
                            }
                        }
                    }
                ]
            }
        }

        risposta_finale = {
            "prompt_eval_count": 10,
            "eval_count": 5,
            "message": {
                "content": "Non è stato possibile recuperare la segnalazione."
            }
        }

        provider = MagicMock()
        provider.chat.side_effect = [
            risposta_con_tool,
            risposta_finale,
            risposta_finale,
            risposta_finale,
            risposta_finale
        ]

        sessione = MagicMock()
        sessione.call_tool = AsyncMock(
            return_value=MagicMock(
                content=[
                    MagicMock(text="Segnalazione non trovata.")
                ],
                is_error=True
            )
        )

        strumenti = [
            {
                "type": "function",
                "function": {
                    "name": "recupera_segnalazione_sicurezza"
                }
            }
        ]

        with (
            patch("agente.harness.prepara_messaggi", return_value=messaggi),
            patch("agente.harness.registra_evento") as logger
        ):
            asyncio.run(
                esegui_agente(
                    sessione=sessione,
                    provider=provider,
                    strumenti_ollama=strumenti
                )
            )

        risultati = [
            chiamata
            for chiamata in logger.call_args_list
            if chiamata.args[0] == "risultato_strumento"
        ]

        self.assertTrue(risultati)
        self.assertTrue(risultati[0].args[1]["errore"])
        self.assertIn(
            "Segnalazione non trovata.",
            risultati[0].args[1]["risultato"]
        )
        self.assertIn(
            "Errore durante l'esecuzione dello strumento",
            risultati[0].args[1]["risultato"]
        )

        sessione.call_tool.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()