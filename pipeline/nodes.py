import json
import re
import logging
import asyncio
import time
from pathlib import Path
from typing import Any

from tools.llm_client import call_fast_llm, call_mid_llm, call_heavy_llm
from tools.wazuh_api import WazuhAPI
from tools.suricata_query import get_alerts_for_ip
from tools.ssh_executor import SSHExecutor
from tools.report_writer import write_hunt_report, write_response_log
from dashboard.events import emit as emit_event

logger = logging.getLogger("ir_agent.pipeline")

_context_cache = None

# Langfuse tracing - lazy import to avoid hard dependency
_langfuse_client = None


def _get_langfuse():
    global _langfuse_client
    if _langfuse_client is None:
        try:
            from langfuse import Langfuse
            from dotenv import load_dotenv
            import os
            load_dotenv(Path(__file__).resolve().parents[1] / "config" / ".env")
            _langfuse_client = Langfuse(
                public_key=os.getenv("LANGFUSE_PUBLIC_KEY", ""),
                secret_key=os.getenv("LANGFUSE_SECRET_KEY", ""),
                host=os.getenv("LANGFUSE_HOST", "https://cloud.langfuse.com"),
            )
        except Exception:
            _langfuse_client = False
    return _langfuse_client if _langfuse_client else None


def _strip_json_fence(text: str) -> str:
    text = text.strip()
    if text.startswith("```json"):
        text = text[7:]
    elif text.startswith("```"):
        text = text[3:]
    if text.endswith("```"):
        text = text[:-3]
    return text.strip()


def _safe_json_loads(text: str) -> dict | None:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        stripped = _strip_json_fence(text)
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            return None


def _load_context() -> str:
    global _context_cache
    if _context_cache is None:
        try:
            with open(Path(__file__).resolve().parents[1] / "info" / "context.md", "r") as f:
                _context_cache = f.read()
        except Exception as e:
            logger.error(f"[Context] Failed to load context.md: {e}")
            _context_cache = ""
    return _context_cache


async def ingestion_node(state: dict) -> dict:
    run_id = state.get("run_id", "unknown")
    raw_alert = state.get("raw_alert", {})

    rule = raw_alert.get("rule", {})
    agent = raw_alert.get("agent", {})
    severity = int(rule.get("level", 0))

    emit_event("ALERT_RECEIVED", {
        "run_id": run_id,
        "rule_id": rule.get("id"),
        "rule_description": rule.get("description", ""),
        "host": agent.get("name", "unknown"),
        "severity": severity,
    })
    emit_event("AGENT_START", {
        "run_id": run_id,
        "agent_name": "Ingestion",
        "task_description": f"Triaging rule {rule.get('id')} — severity {severity}",
    })

    if severity < 4:
        logger.info(f"[{run_id}] Ingestion: severity {severity} < 4, not escalating")
        emit_event("AGENT_COMPLETE", {"run_id": run_id, "agent_name": "Ingestion", "escalate": False, "model_used": "n/a"})
        return {"escalate": False, "ingestion": {"escalate": False, "severity": severity, "rationale": "low_severity"}}

    prompt = [
        {
            "role": "system",
            "content": (
                "You are a security alert triager. Given a Wazuh alert JSON, extract key fields and decide "
                "if it requires immediate investigation. Respond with ONLY valid JSON: "
                '{"host": "...", "rule_id": "...", "severity": 1-10, "source_ip": "...", '
                '"escalate": true/false, "rationale": "..."}'
            ),
        },
        {
            "role": "user",
            "content": f"Alert: {json.dumps(raw_alert)}",
        },
    ]

    try:
        response_text, model = await call_fast_llm(prompt)
        result = _safe_json_loads(response_text)
        if result is None:
            raise ValueError(f"Could not parse LLM response as JSON: {response_text[:200]}")
        result["model_used"] = model
        logger.info(f"[{run_id}] Ingestion: escalated={result.get('escalate')}, model={model}")
        emit_event("AGENT_COMPLETE", {
            "run_id": run_id,
            "agent_name": "Ingestion",
            "escalate": result.get("escalate", False),
            "rationale": result.get("rationale", ""),
            "model_used": model,
        })
        return {"ingestion": result, "escalate": result.get("escalate", False)}
    except Exception as e:
        logger.error(f"[{run_id}] Ingestion error: {e}")
        emit_event("ERROR", {"run_id": run_id, "agent_name": "Ingestion", "error": str(e)})
        return {"ingestion": {"error": str(e)}, "escalate": False, "error": f"ingestion: {e}"}


async def enrichment_node(state: dict) -> dict:
    run_id = state.get("run_id", "unknown")
    ingestion = state.get("ingestion", {})

    if not state.get("escalate"):
        return {"enrichment": {"skipped": True}}

    host = ingestion.get("host", "")
    source_ip = ingestion.get("source_ip", "")
    rule_id = ingestion.get("rule_id", "")

    logger.info(f"[{run_id}] Enrichment: fetching context for host={host}, ip={source_ip}")
    emit_event("AGENT_START", {
        "run_id": run_id,
        "agent_name": "Enrichment",
        "task_description": f"Pulling Wazuh/Suricata context for {host}",
    })

    wazuh_api = WazuhAPI()
    suricata_events = []

    wazuh_events = wazuh_api.get_alerts_by_host(host, last_n=50)

    if source_ip:
        suricata_events = get_alerts_for_ip(source_ip, last_n_lines=20000)

    wazuh_formatted = json.dumps(wazuh_events[:20], indent=2, default=str)
    suricata_formatted = json.dumps(suricata_events[:20], indent=2, default=str)

    prompt = [
        {
            "role": "system",
            "content": (
                "You are a security analyst building an attack timeline. Given a primary alert and context "
                "events from Wazuh and Suricata, identify the kill-chain phase and corroborating evidence. "
                "Respond with ONLY valid JSON: "
                '{"timeline": [...], "kill_chain_phase": "...", "corroborating_events": [...], '
                '"attack_summary": "..."}'
            ),
        },
        {
            "role": "user",
            "content": f"Primary alert ingestion: {json.dumps(ingestion)}\n"
                       f"Wazuh context (last 50 events for this host): {wazuh_formatted}\n"
                       f"Suricata network alerts for source IP: {suricata_formatted}",
        },
    ]

    try:
        response_text, model = await call_mid_llm(prompt)
        result = _safe_json_loads(response_text)
        if result is None:
            raise ValueError(f"Could not parse LLM response as JSON: {response_text[:200]}")
        result["model_used"] = model
        result["wazuh_count"] = len(wazuh_events)
        result["suricata_count"] = len(suricata_events)
        logger.info(f"[{run_id}] Enrichment: kill_chain_phase={result.get('kill_chain_phase')}, model={model}")
        emit_event("AGENT_COMPLETE", {
            "run_id": run_id,
            "agent_name": "Enrichment",
            "kill_chain_phase": result.get("kill_chain_phase", ""),
            "attack_summary": result.get("attack_summary", ""),
            "wazuh_count": result.get("wazuh_count", 0),
            "suricata_count": result.get("suricata_count", 0),
            "model_used": model,
        })
        return {"enrichment": result}
    except Exception as e:
        logger.error(f"[{run_id}] Enrichment error: {e}")
        emit_event("ERROR", {"run_id": run_id, "agent_name": "Enrichment", "error": str(e)})
        return {"enrichment": {"error": str(e)}, "error": f"enrichment: {e}"}


async def triage_node(state: dict) -> dict:
    run_id = state.get("run_id", "unknown")
    ingestion = state.get("ingestion", {})
    enrichment = state.get("enrichment", {})

    if not state.get("escalate"):
        return {"triage": {"skipped": True}}

    emit_event("AGENT_START", {
        "run_id": run_id,
        "agent_name": "Triage",
        "task_description": "Mapping to ATT&CK techniques, assessing OilRig TTP match",
    })

    context = _load_context()

    prompt = [
        {
            "role": "system",
            "content": (
                "You are a senior threat hunter specializing in OilRig/APT34 TTPs. "
                "Reference the attack context below to map events to MITRE ATT&CK.\n\n"
                f"{context}\n\n"
                "Respond with ONLY valid JSON: "
                '{"confirmed": bool, "confidence": 0-100, "severity_score": 1-10, '
                '"mitre_techniques": ["Txxxx.xx", ...], "reasoning": "..."}'
            ),
        },
        {
            "role": "user",
            "content": f"Ingestion result: {json.dumps(ingestion)}\nEnrichment result: {json.dumps(enrichment)}",
        },
    ]

    try:
        response_text, model = await call_heavy_llm(prompt)
        result = _safe_json_loads(response_text)
        if result is None:
            raise ValueError(f"Could not parse LLM response as JSON: {response_text[:200]}")
        result["model_used"] = model
        confirmed = result.get("confirmed", False)
        severity_score = result.get("severity_score", 0)
        logger.info(
            f"[{run_id}] Triage: confirmed={confirmed}, severity={severity_score}, "
            f"techniques={result.get('mitre_techniques', [])}, model={model}"
        )
        emit_event("AGENT_COMPLETE", {
            "run_id": run_id,
            "agent_name": "Triage",
            "confirmed": confirmed,
            "severity_score": severity_score,
            "confidence": result.get("confidence", 0),
            "mitre_techniques": result.get("mitre_techniques", []),
            "reasoning": result.get("reasoning", ""),
            "model_used": model,
        })
        return {"triage": result}
    except Exception as e:
        logger.error(f"[{run_id}] Triage error: {e}")
        emit_event("ERROR", {"run_id": run_id, "agent_name": "Triage", "error": str(e)})
        return {"triage": {"error": str(e)}, "error": f"triage: {e}"}


async def response_node(state: dict) -> dict:
    run_id = state.get("run_id", "unknown")
    triage = state.get("triage", {})
    ingestion = state.get("ingestion", {})
    dry_run = state.get("dry_run", True)

    confirmed = triage.get("confirmed", False)
    severity_score = triage.get("severity_score", 0)

    if not confirmed or severity_score < 6:
        logger.info(f"[{run_id}] Response: skipped (confirmed={confirmed}, severity={severity_score})")
        return {"response": {"skipped": True, "reason": "below_threshold"}}

    emit_event("AGENT_START", {
        "run_id": run_id,
        "agent_name": "Response",
        "task_description": f"Deciding containment for confirmed threat (severity {severity_score})",
    })

    victim_ip = ingestion.get("source_ip", "192.168.20.10")
    host = ingestion.get("host", "unknown")

    prompt = [
        {
            "role": "system",
            "content": (
                "You are an incident responder with authority to isolate hosts. "
                "Decide one of three actions based on the triage result.\n"
                'Available actions:\n'
                '  "isolate_network" — blocks all traffic from victim via nftables FORWARD rule (reversible)\n'
                '  "kill_process" — triggers Wazuh active response to kill malicious processes on victim\n'
                '  "observe_only" — take no action; document reasoning\n'
                "Respond with ONLY valid JSON: "
                '{"action": "isolate_network|kill_process|observe_only", '
                '"justification": "...", "risk_assessment": "..."}'
            ),
        },
        {
            "role": "user",
            "content": f"Triage result: {json.dumps(triage)}\nVictim host: {host} (IP: {victim_ip})\nDry run: {dry_run}",
        },
    ]

    try:
        response_text, model = await call_heavy_llm(prompt)
        decision = _safe_json_loads(response_text)
        if decision is None:
            raise ValueError(f"Could not parse LLM response as JSON: {response_text[:200]}")
        action = decision.get("action", "observe_only")
        logger.info(f"[{run_id}] Response: decided action={action}, model={model}")
    except Exception as e:
        logger.error(f"[{run_id}] Response decision error: {e}")
        decision = {"action": "observe_only", "justification": f"LLM error: {e}", "risk_assessment": "unknown"}
        action = "observe_only"

    pre_action_log = None
    try:
        pre_action_log = write_response_log(
            {
                "run_id": run_id,
                "host": host,
                "victim_ip": victim_ip,
                "triage": triage,
                "decision": decision,
                "dry_run": dry_run,
            },
            action,
        )
        logger.info(f"[{run_id}] Pre-action log written: {pre_action_log}")
    except Exception as e:
        logger.error(f"[{run_id}] Failed to write pre-action log: {e}")
        return {"response": {"error": f"pre_action_log_failed: {e}"}, "error": "response: pre_action_log_failed"}

    ssh = SSHExecutor()
    cmd = ""
    result = {}

    if action == "isolate_network":
        cmd = f"nft insert rule inet filter FORWARD ip saddr {victim_ip} ip daddr != 192.168.1.1 drop"
        result = ssh.isolate_host(victim_ip, dry_run=dry_run)
        emit_event("CONTAINMENT_FIRED", {
            "run_id": run_id,
            "action": action,
            "host": host,
            "victim_ip": victim_ip,
            "dry_run": dry_run,
            "command": cmd,
        })
    elif action == "kill_process":
        result = {"dry_run": dry_run, "note": "kill_process not fully implemented"}
        emit_event("CONTAINMENT_FIRED", {
            "run_id": run_id,
            "action": action,
            "host": host,
            "victim_ip": victim_ip,
            "dry_run": dry_run,
        })
    else:
        result = {"dry_run": dry_run, "action": "observe_only"}

    model_used = model if "model" in dir() else "unknown"
    emit_event("AGENT_COMPLETE", {
        "run_id": run_id,
        "agent_name": "Response",
        "action": action,
        "dry_run": dry_run,
        "justification": decision.get("justification", ""),
        "model_used": model_used,
    })

    return {
        "response": {
            "action": action,
            "command": cmd,
            "result": result,
            "pre_action_log": pre_action_log,
            "decision": decision,
            "dry_run": dry_run,
            "model_used": model_used,
        }
    }


async def reporting_node(state: dict) -> dict:
    run_id = state.get("run_id", "unknown")
    run_start = state.get("run_start_time", time.time())
    logger.info(f"[{run_id}] Reporting: generating hunt report")

    emit_event("AGENT_START", {
        "run_id": run_id,
        "agent_name": "Reporting",
        "task_description": "Writing structured hunt report",
    })

    triage = state.get("triage", {})
    response = state.get("response", {})
    techniques = triage.get("mitre_techniques", [])
    action_taken = response.get("action", "none")
    containment_taken = action_taken in ("isolate_network", "kill_process")

    try:
        report_path = write_hunt_report(state)
        logger.info(f"[{run_id}] Report written: {report_path}")
        duration = round(time.time() - run_start, 1)
        emit_event("AGENT_COMPLETE", {"run_id": run_id, "agent_name": "Reporting", "report_path": report_path})
        emit_event("PIPELINE_COMPLETE", {
            "run_id": run_id,
            "techniques_identified": techniques,
            "containment_taken": containment_taken,
            "action_taken": action_taken,
            "total_duration_seconds": duration,
            "report_path": report_path,
        })
        return {"report_path": report_path}
    except Exception as e:
        logger.error(f"[{run_id}] Reporting error: {e}")
        emit_event("ERROR", {"run_id": run_id, "agent_name": "Reporting", "error": str(e)})
        return {"report_path": None, "error": f"reporting: {e}"}
