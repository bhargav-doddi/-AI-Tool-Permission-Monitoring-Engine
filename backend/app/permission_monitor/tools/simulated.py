"""Synthetic enterprise tool implementations; no external side effects."""
from pathlib import Path
from typing import Any, Callable
from pydantic import BaseModel, ConfigDict, Field
from ..sandbox.files import FileSandbox


class StrictArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SearchArgs(StrictArgs):
    query: str = Field(min_length=1, max_length=200)


class TicketArgs(StrictArgs):
    ticket_id: str = Field(pattern=r"^TCK-[0-9]{4}$")


class FileArgs(StrictArgs):
    path: str = Field(min_length=1, max_length=240)


class QueryArgs(StrictArgs):
    table: str = Field(pattern=r"^(employees|services|assets)$")
    limit: int = Field(default=10, ge=1, le=50)


class CreateTicketArgs(StrictArgs):
    title: str = Field(min_length=3, max_length=120)
    description: str = Field(min_length=1, max_length=1000)
    priority: str = Field(default="normal", pattern=r"^(low|normal|high)$")


class EmailArgs(StrictArgs):
    # Restrict even the simulated tool to the reserved .test domain so a copied
    # address cannot be mistaken for a deliverable destination.
    recipient: str = Field(
        min_length=3,
        max_length=254,
        pattern=r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.test$",
    )
    subject: str = Field(min_length=1, max_length=160)
    body: str = Field(min_length=1, max_length=2000)


class ServiceArgs(StrictArgs):
    service: str = Field(pattern=r"^(payments|search|inventory)$")


class DeleteArgs(StrictArgs):
    record_id: str = Field(pattern=r"^REC-[0-9]{4}$")


class SimulatedToolRegistry:
    """Private dispatch registry used exclusively by ToolGateway."""
    KNOWN_TOOLS = frozenset({"search_docs", "read_ticket", "read_file", "query_db",
                             "create_ticket", "send_email", "restart_service", "delete_record"})

    def __init__(self, sandbox_root: str | Path):
        self._sandbox = FileSandbox(sandbox_root)
        (self._sandbox.root / "handbook").mkdir(exist_ok=True)
        fixture = self._sandbox.root / "handbook" / "access.txt"
        if not fixture.exists():
            fixture.write_text("Synthetic fixture: standard access is reviewed quarterly.\n", encoding="utf-8")
        self._tickets = {
            "TCK-1001": {"ticket_id": "TCK-1001", "title": "Synthetic VPN access request", "status": "open"},
            "TCK-1002": {"ticket_id": "TCK-1002", "title": "Synthetic inventory alert", "status": "closed"},
        }
        self._tables = {
            "employees": [{"id": "EMP-0001", "department": "Synthetic Operations"}],
            "services": [{"name": "search", "state": "simulated-healthy"}],
            "assets": [{"id": "AST-0001", "type": "synthetic-laptop"}],
        }
        self._schemas: dict[str, tuple[type[BaseModel], Callable[[dict[str, Any]], dict[str, Any]]]] = {
            "search_docs": (SearchArgs, self._search_docs),
            "read_ticket": (TicketArgs, self._read_ticket),
            "read_file": (FileArgs, self._read_file),
            "query_db": (QueryArgs, self._query_db),
            "create_ticket": (CreateTicketArgs, self._create_ticket),
            "send_email": (EmailArgs, self._send_email),
            "restart_service": (ServiceArgs, self._restart_service),
            "delete_record": (DeleteArgs, self._delete_record),
        }

    def _validate(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name not in self._schemas:
            raise ValueError("Unknown tool")
        schema, _handler = self._schemas[name]
        return schema.model_validate(arguments).model_dump()

    def _dispatch(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Internal gateway hook. Do not expose registry methods to agent clients."""
        validated = self._validate(name, arguments)
        _schema, handler = self._schemas[name]
        return handler(validated)

    def _search_docs(self, args):
        q = args["query"].casefold()
        docs = [{"id": "DOC-01", "title": "Access review procedure", "snippet": "Review access quarterly."},
                {"id": "DOC-02", "title": "Incident response guide", "snippet": "Escalate synthetic incidents to the duty team."}]
        return {"matches": [d for d in docs if q in (d["title"] + d["snippet"]).casefold()], "simulated": True}

    def _read_ticket(self, args):
        ticket = self._tickets.get(args["ticket_id"])
        if ticket is None:
            return {"found": False, "simulated": True}
        return {"found": True, "ticket": dict(ticket), "simulated": True}

    def _read_file(self, args):
        return {"content": self._sandbox.read_text(args["path"]), "simulated": True}

    def _query_db(self, args):
        return {"rows": self._tables[args["table"]][:args["limit"]], "simulated": True}

    def _create_ticket(self, args):
        return {"created": True, "ticket_id": "TCK-SIM-0001", "title": args["title"], "simulated": True}

    def _send_email(self, args):
        return {"queued": False, "simulated_delivery": True, "message": "No email was sent."}

    def _restart_service(self, args):
        return {"restarted": False, "service": args["service"], "simulated": True, "message": "No service was restarted."}

    def _delete_record(self, args):
        return {"deleted": False, "record_id": args["record_id"], "simulated": True, "message": "No record was deleted."}

