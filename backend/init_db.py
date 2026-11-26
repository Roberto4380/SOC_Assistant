
from pathlib import Path
import sqlite3


# Percorso del progetto
BASE_DIR = Path(__file__).resolve().parent.parent

# Percorsi dei file
SCHEMA_PATH = BASE_DIR / "backend" / "schema.sql"
DATABASE_PATH = BASE_DIR / "data" / "soc_assistant.db"


def inizializza_database():
    """Crea e inizializza il database di SOC Assistant."""

    # Verifica che il file SQL esista
    if not SCHEMA_PATH.exists():
        raise FileNotFoundError(
            f"Schema SQL non trovato: {SCHEMA_PATH}"
        )

    # Crea la cartella data se non esiste
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    # Legge lo schema SQL
    schema = SCHEMA_PATH.read_text(encoding="utf-8")

    # Connessione al database SQLite
    with sqlite3.connect(DATABASE_PATH) as connection:

        # Abilita il controllo delle chiavi esterne
        connection.execute("PRAGMA foreign_keys = ON")

        # Crea le tabelle definite nello schema
        connection.executescript(schema)

        # Recupera l'elenco delle tabelle
        cursor = connection.execute("""
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
              AND name NOT LIKE 'sqlite_%'
            ORDER BY name
        """)

        tabelle = [row[0] for row in cursor.fetchall()]

    # Mostra il risultato dell'inizializzazione database
    print("\nDatabase inizializzato correttamente.")
    print(f"Percorso: {DATABASE_PATH}")

    print("\nTabelle create:")
    for tabella in tabelle:
        print(f"- {tabella}")

    print(f"\nTotale tabelle: {len(tabelle)}")


if __name__ == "__main__":
    inizializza_database()