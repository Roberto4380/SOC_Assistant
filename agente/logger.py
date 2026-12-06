
import json
from datetime import datetime
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
LOG_PATH = BASE_DIR / "logs" / "attivita_agente.jsonl"


def registra_evento(tipo_evento: str, dettagli: dict):
    """Registra un evento dell'agente in formato JSONL."""

    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

    evento = {
        "timestamp": datetime.now().astimezone().isoformat(),
        "tipo_evento": tipo_evento,
        "dettagli": dettagli
    }

    with LOG_PATH.open("a", encoding="utf-8") as file:
        file.write(
            json.dumps(evento, ensure_ascii=False, default=str) + "\n"
        )
