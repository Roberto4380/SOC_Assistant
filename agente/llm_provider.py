
from abc import ABC, abstractmethod

import httpx


class LLMProvider(ABC):
    """Interfaccia comune per i provider di modelli linguistici."""

    @abstractmethod
    def chat(self, messaggi: list[dict], strumenti: list[dict] | None = None) -> dict:
        pass


class OllamaProvider(LLMProvider):
    """Gestisce le richieste al modello locale tramite Ollama."""

    def __init__(
        self,
        modello: str = "qwen2.5:3b",
        indirizzo: str = "http://localhost:11434",
        timeout: float = 300.0
    ):
        self.modello = modello
        self.client = httpx.Client(
            base_url=indirizzo,
            timeout=httpx.Timeout(
                timeout=timeout,
                connect=10.0
            )
        )

    def chat(self, messaggi: list[dict], strumenti: list[dict] | None = None) -> dict:
        richiesta = {
            "model": self.modello,
            "messages": messaggi,
            "stream": False
        }

        if strumenti is not None:
            richiesta["tools"] = strumenti

        try:
            risposta = self.client.post("/api/chat", json=richiesta)
            risposta.raise_for_status()

            risultato = risposta.json()

            return {
                "message": risultato.get("message", {}),
                "prompt_eval_count": risultato.get("prompt_eval_count", 0),
                "eval_count": risultato.get("eval_count", 0)
            }

        except httpx.TimeoutException as errore:
            raise RuntimeError(
                f"Timeout durante la comunicazione con Ollama "
                f"dopo {self.client.timeout.read} secondi."
            ) from errore

        except httpx.HTTPError as errore:
            raise RuntimeError(
                f"Errore durante la comunicazione con Ollama: {errore}"
            ) from errore

    def close(self):
        self.client.close()
