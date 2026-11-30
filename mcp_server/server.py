
from mcp.server.mcpserver import MCPServer

from backend.database import (
    recupera_segnalazione_sicurezza as recupera_segnalazione_sicurezza_backend,
    cerca_ioc as cerca_ioc_backend,
    recupera_informazioni_risorsa as recupera_informazioni_risorsa_backend,
    analizza_eventi_sicurezza as analizza_eventi_sicurezza_backend
)


mcp = MCPServer("SOC Assistant")


@mcp.tool()
def recupera_segnalazione_sicurezza(codice_segnalazione: str) -> dict | None:
    """Recupera una segnalazione di sicurezza tramite il suo codice."""

    return recupera_segnalazione_sicurezza_backend(codice_segnalazione)


@mcp.tool()
def cerca_ioc(valore_ioc: str) -> dict | None:
    """Cerca un indicatore di compromissione nel database."""

    return cerca_ioc_backend(valore_ioc)


@mcp.tool()
def recupera_informazioni_risorsa(hostname: str) -> dict | None:
    """Recupera le informazioni di una risorsa aziendale."""

    return recupera_informazioni_risorsa_backend(hostname)


@mcp.tool()
def analizza_eventi_sicurezza(codice_segnalazione: str) -> list[dict]:
    """Recupera gli eventi di sicurezza collegati a una segnalazione."""

    return analizza_eventi_sicurezza_backend(codice_segnalazione)
