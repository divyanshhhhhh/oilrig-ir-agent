"""
telemetry.py — Langfuse tracing for the IR Agent.

Langfuse provides:
  - Native LangGraph trace visualization
  - Per-trace cost tracking (important for paid models)
  - Persistent audit trail across restarts
  - Score/feedback API for HITL workflows
"""

import os
import logging
from contextlib import contextmanager

logger = logging.getLogger("ir_agent.telemetry")

_telemetry_initialized = False
_langfuse_client = None


def setup_telemetry(
    project_name: str = "ir-agent",
    environment: str = "production"
) -> bool:
    """
    Initialize Langfuse tracing for the IR Agent.
    """
    global _telemetry_initialized, _langfuse_client

    if _telemetry_initialized:
        return True

    try:
        from langfuse import Langfuse

        host = os.getenv("LANGFUSE_HOST") or os.getenv("LANGFUSE_BASE_URL") or "https://cloud.langfuse.com"
        public_key = os.getenv("LANGFUSE_PUBLIC_KEY", "")
        secret_key = os.getenv("LANGFUSE_SECRET_KEY", "")

        _langfuse_client = Langfuse(
            public_key=public_key,
            secret_key=secret_key,
            host=host,
            environment=environment,
        )

        # Validate credentials early to avoid silent non-tracing runs.
        auth_ok = _langfuse_client.auth_check()
        if not auth_ok:
            logger.warning("[Langfuse] Auth check failed. Verify LANGFUSE_PUBLIC_KEY/SECRET_KEY and host.")
        else:
            logger.info("[Langfuse] Auth check succeeded")

        print(f"[Langfuse] Tracing initialized for project '{project_name}'")
        print(f"[Langfuse] Dashboard available at {host}")

        _telemetry_initialized = True
        return True

    except Exception as e:
        logger.warning(f"[Langfuse] Failed to initialize Langfuse: {e}")
        logger.warning("[Langfuse] Continuing without tracing — agent still runs normally")
        return False


def get_langfuse_client():
    """Returns the global Langfuse client."""
    return _langfuse_client


@contextmanager
def trace_run(run_id: str, metadata: dict = None):
    """
    Context manager to wrap a full pipeline run in a Langfuse trace.
    """
    if not _langfuse_client:
        yield None
        return

    trace = None
    try:
        # Create a top-level observation for this run (Langfuse will create a trace automatically)
        trace = _langfuse_client.start_observation(
            name=f"ir-run-{run_id[:8]}",
            as_type="span",
            input=metadata,
            metadata={"run_id": run_id},
        )
        yield trace
    except Exception as e:
        logger.warning(f"[Langfuse] Trace creation error: {e}")
        yield None
    finally:
        try:
            if trace is not None:
                trace.end()
            _langfuse_client.flush()
        except Exception:
            pass


def log_score(trace_id: str = None, name: str = None, value: float = None, comment: str = ""):
    """Attach a score to a trace (for HITL approval)."""
    if not _langfuse_client:
        return

    try:
        if trace_id:
            _langfuse_client.score(
                trace_id=trace_id,
                name=name,
                value=value,
                comment=comment
            )
        else:
            _langfuse_client.score_current_trace(
                name=name,
                value=value,
                comment=comment
            )
    except Exception as e:
        logger.debug(f"[Langfuse] Failed to log score: {e}")


def log_generation(
    name: str,
    model: str,
    input_text: str,
    output_text: str,
    cost_usd: float = None,
    latency_ms: float = None,
    metadata: dict = None
):
    """Log a specific LLM generation to Langfuse."""
    if not _langfuse_client:
        return

    try:
        _langfuse_client.generation(
            name=name,
            model=model,
            input=input_text,
            output=output_text,
            cost=cost_usd,
            latency=latency_ms,
            metadata=metadata or {}
        )
    except Exception as e:
        logger.debug(f"[Langfuse] Failed to log generation: {e}")
