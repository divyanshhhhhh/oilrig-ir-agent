import os
import sys
import time
import uuid
import asyncio
import logging
import warnings
from datetime import datetime
from pathlib import Path

import yaml
from rich.console import Console
from rich.logging import RichHandler
from dotenv import load_dotenv

from telemetry import setup_telemetry
from dashboard.run_dashboard import start_dashboard_thread

warnings.filterwarnings("ignore", message="Unverified HTTPS request")

PROJECT_ROOT = Path(__file__).resolve().parent

load_dotenv(PROJECT_ROOT / "config" / ".env")
setup_telemetry(project_name="ir-agent")
start_dashboard_thread()

from pipeline import ir_pipeline
from tools.wazuh_api import WazuhAPI

console = Console()

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
DRY_RUN = os.getenv("DRY_RUN", "true").lower() == "true"
POLL_INTERVAL = int(os.getenv("POLL_INTERVAL_SECONDS", "15"))
LAST_SEEN_FILE = "/tmp/ir_agent_last_seen.txt"
HUNTING_RULES_FILE = str(PROJECT_ROOT / "config" / "hunting_rules.yaml")
LOGS_DIR = str(PROJECT_ROOT / "logs")

logging.basicConfig(
    level=LOG_LEVEL,
    format="%(message)s",
    datefmt="[%X]",
    handlers=[RichHandler(console=console,rich_tracebacks=True)],
)
logger = logging.getLogger("ir_agent.main")


def load_hunting_rules() -> set[int]:
    rule_ids = set()
    try:
        with open(HUNTING_RULES_FILE, "r") as f:
            data = yaml.safe_load(f) or {}
            for rule in data.get("hunting_rules", []):
                rule_ids.add(int(rule["id"]))
        logger.info(f"[Config] Loaded {len(rule_ids)} hunting rule IDs")
    except Exception as e:
        logger.error(f"[Config] Failed to load hunting rules: {e}")
    return rule_ids


def get_last_seen_id() -> str | None:
    try:
        with open(LAST_SEEN_FILE, "r") as f:
            return f.read().strip()
    except FileNotFoundError:
        return None


def set_last_seen_id(alert_id: str):
    try:
        with open(LAST_SEEN_FILE, "w") as f:
            f.write(alert_id)
    except Exception as e:
        logger.warning(f"[Config] Could not write last_seen_id: {e}")


async def process_alert(alert: dict, dry_run: bool, run_id: str) -> bool:
    from telemetry import trace_run

    rule = alert.get("rule", {})
    rule_id = int(rule.get("id", 0))
    agent = alert.get("agent", {})
    alert_id = alert.get("id", "")
    severity = int(rule.get("level", 0))

    console.print(
        f"[yellow]Alert[/yellow] rule={rule_id} host={agent.get('name','?')} "
        f"severity={severity} id={alert_id[:30]}..."
    )

    state = {
        "raw_alert": alert,
        "run_id": run_id,
        "dry_run": dry_run,
        "escalate": False,
        "run_start_time": time.time(),
    }

    try:
        # Wrap the entire pipeline invocation in a Langfuse trace
        with trace_run(run_id, metadata={"rule_id": rule_id, "host": agent.get("name")}):
            result = await ir_pipeline.ainvoke(state)
        
        report_path = result.get("report_path")
        if report_path:
            console.print(f"[green]Report written:[/green] {report_path}")
        return True
    except Exception as e:
        logger.error(f"[{run_id}] Pipeline error: {e}")
        return False


async def poll_loop():
    hunting_rules = load_hunting_rules()
    wazuh_api = WazuhAPI()
    last_seen = get_last_seen_id()

    console.print(f"\n[bold cyan]IR Agent Started[/bold cyan]")
    console.print(f"  DRY_RUN: {DRY_RUN}")
    console.print(f"  Poll interval: {POLL_INTERVAL}s")
    console.print(f"  Hunting rules: {len(hunting_rules)}")
    console.print(f"  Last seen alert: {last_seen or 'none'}\n")

    os.makedirs(LOGS_DIR, exist_ok=True)
    cycle = 0

    while True:
        try:
            cycle += 1
            alerts = wazuh_api.get_alerts(limit=100)
            processed = 0
            matched = 0
            stopped_at_last_seen = False

            if not alerts:
                logger.info(f"Poll cycle {cycle}: fetched=0 matched=0 processed=0 last_seen_hit=False")
                await asyncio.sleep(POLL_INTERVAL)
                continue

            # On first start, prime last_seen with the newest alert ID so we don't backfill old logs.
            if not last_seen:
                last_seen = alerts[0].get("id", "")
                if last_seen:
                    set_last_seen_id(last_seen)
                logger.info(
                    f"Poll cycle {cycle}: primed last_seen={last_seen[:16] if last_seen else 'none'}; "
                    "skipping historical alerts"
                )
                await asyncio.sleep(POLL_INTERVAL)
                continue

            # Build list of only NEW alerts since last_seen.
            # Wazuh indexer returns newest->oldest, so stop at last_seen boundary.
            new_alerts = []
            for alert in alerts:
                alert_id = alert.get("id", "")
                if alert_id == last_seen:
                    stopped_at_last_seen = True
                    break
                new_alerts.append(alert)

            # Process in chronological order for readability/auditability.
            for alert in reversed(new_alerts):
                alert_id = alert.get("id", "")
                rule = alert.get("rule", {})
                rule_id = int(rule.get("id", 0))

                if rule_id not in hunting_rules:
                    continue

                matched += 1

                run_id = str(uuid.uuid4())[:8]
                success = await process_alert(alert, DRY_RUN, run_id)
                if success:
                    processed += 1

            # Advance checkpoint to newest alert seen this cycle (even if no rule matched).
            newest_id = alerts[0].get("id", "")
            if newest_id:
                last_seen = newest_id
                set_last_seen_id(last_seen)

            if processed > 0:
                logger.info(f"Processed {processed} new alerts")
            else:
                logger.info(
                    f"Poll cycle {cycle}: fetched={len(alerts)} new={len(new_alerts)} matched={matched} "
                    f"processed=0 last_seen_hit={stopped_at_last_seen}"
                )

        except Exception as e:
            logger.error(f"Poll error: {e}")

        await asyncio.sleep(POLL_INTERVAL)


def main():
    try:
        asyncio.run(poll_loop())
    except KeyboardInterrupt:
        console.print("\n[yellow]Shutting down...[/yellow]")
        sys.exit(0)


if __name__ == "__main__":
    main()
