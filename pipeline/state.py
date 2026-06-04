from typing import TypedDict, Optional, Any


class IRState(TypedDict, total=False):
    raw_alert: dict
    run_id: str
    dry_run: bool

    ingestion: Optional[dict]
    enrichment: Optional[dict]
    triage: Optional[dict]
    response: Optional[dict]
    report_path: Optional[str]

    escalate: bool
    error: Optional[str]
    model_used: Optional[str]
