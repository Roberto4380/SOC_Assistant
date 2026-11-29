from mcp.server.mcpserver import MCPServer

from backend.database import (
    recupera_segnalazione_sicurezza as recupera_segnalazione_sicurezza_backend,
    cerca_ioc as cerca_ioc_backend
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