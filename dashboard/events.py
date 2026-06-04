"""
Thread-safe event bus for the IR Agent Dashboard.
Pipeline callbacks write to this, Flask SSE endpoint reads from it.
"""
import json
import threading
import time
from collections import deque
from datetime import datetime, date
from typing import Dict, List, Any, Optional, Generator


class EventBus:
    """Thread-safe singleton event bus for dashboard events."""

    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return

        self._initialized = True
        self._events = deque(maxlen=200)  # Ring buffer for events
        self._completed_runs = deque(maxlen=50)  # Ring buffer for completed runs
        self._run_data: Dict[str, Dict] = {}  # Run ID -> full run data
        self._subscribers: List[threading.Event] = []
        self._subscribers_lock = threading.Lock()
        self._stats_lock = threading.Lock()
        self._models_used: Dict[str, int] = {}
        self._techniques_count: Dict[str, int] = {}
        self._containments_today = 0
        self._runs_today = 0
        self._today = date.today()

    def _check_day_reset(self):
        """Reset daily counters if date changed."""
        current_date = date.today()
        if current_date != self._today:
            with self._stats_lock:
                self._today = current_date
                self._containments_today = 0
                self._runs_today = 0
                self._techniques_count.clear()

    def emit(self, event_type: str, data: Dict[str, Any]) -> None:
        """
        Emit a new event to the bus.

        Args:
            event_type: One of ALERT_RECEIVED, AGENT_START, AGENT_THINKING,
                       TOOL_CALL, TOOL_RESULT, AGENT_COMPLETE, PIPELINE_COMPLETE,
                       CONTAINMENT_FIRED, ERROR
            data: Event-specific data dictionary
        """
        self._check_day_reset()

        event = {
            "event_type": event_type,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "data": data
        }

        # Store event
        with self._lock:
            self._events.append(event)

            # Store run-specific data
            run_id = data.get("run_id")
            if run_id:
                if run_id not in self._run_data:
                    self._run_data[run_id] = {"events": [], "start_time": None, "end_time": None,
                                              "host": None, "rule_id": None, "severity": None}
                self._run_data[run_id]["events"].append(event)
                # Capture alert metadata from the first ALERT_RECEIVED event
                if event_type == "ALERT_RECEIVED":
                    self._run_data[run_id]["host"] = data.get("host")
                    self._run_data[run_id]["rule_id"] = data.get("rule_id")
                    self._run_data[run_id]["severity"] = data.get("severity")

            # Update stats
            if event_type == "PIPELINE_COMPLETE":
                self._runs_today += 1
                run_meta = self._run_data.get(run_id, {})
                self._completed_runs.append({
                    "run_id": run_id,
                    "timestamp": event["timestamp"],
                    "host": run_meta.get("host"),
                    "rule_id": run_meta.get("rule_id"),
                    "severity": run_meta.get("severity"),
                    "data": data
                })
                if run_id in self._run_data:
                    self._run_data[run_id]["end_time"] = datetime.utcnow()

                # Update technique counts
                techniques = data.get("techniques_identified", [])
                for tech in techniques:
                    self._techniques_count[tech] = self._techniques_count.get(tech, 0) + 1

            elif event_type == "CONTAINMENT_FIRED":
                self._containments_today += 1

            elif event_type == "AGENT_START" and data.get("model_used"):
                model = data["model_used"]
                self._models_used[model] = self._models_used.get(model, 0) + 1

        # Notify subscribers
        with self._subscribers_lock:
            for subscriber_event in self._subscribers:
                subscriber_event.set()

    def subscribe(self) -> Generator[str, None, None]:
        """
        Subscribe to new events. Returns a generator that yields SSE-formatted strings.
        Uses threading.Event for efficient blocking (no busy-loop).
        """
        subscriber_event = threading.Event()

        with self._subscribers_lock:
            self._subscribers.append(subscriber_event)

        last_event_index = len(self._events)
        last_ping = time.time()

        try:
            while True:
                # Check for new events
                with self._lock:
                    current_events = list(self._events)

                if last_event_index < len(current_events):
                    # Yield new events
                    for i in range(last_event_index, len(current_events)):
                        event = current_events[i]
                        yield f"data: {json.dumps(event)}\n\n"
                    last_event_index = len(current_events)
                    subscriber_event.clear()

                # Send ping every 15 seconds to keep connection alive
                if time.time() - last_ping >= 15:
                    yield ": ping\n\n"
                    last_ping = time.time()

                # Wait for new events or timeout
                subscriber_event.wait(timeout=1.0)
                subscriber_event.clear()

        finally:
            with self._subscribers_lock:
                if subscriber_event in self._subscribers:
                    self._subscribers.remove(subscriber_event)

    def get_recent_runs(self, n: int = 20) -> List[Dict[str, Any]]:
        """Return the last n completed pipeline runs."""
        with self._lock:
            runs = list(self._completed_runs)[-n:]
            return [
                {
                    "run_id": r["run_id"],
                    "timestamp": r["timestamp"],
                    "host": r.get("host"),
                    "rule_id": r.get("rule_id"),
                    "severity": r.get("severity"),
                    "techniques": r["data"].get("techniques_identified", []),
                    "containment_taken": r["data"].get("containment_taken", False),
                    "action_taken": r["data"].get("action_taken", "none"),
                    "duration_seconds": r["data"].get("total_duration_seconds", 0)
                }
                for r in reversed(runs)
            ]

    def get_stats(self) -> Dict[str, Any]:
        """Return dashboard statistics."""
        self._check_day_reset()

        with self._stats_lock:
            # Calculate average duration
            durations = []
            for run in self._completed_runs:
                dur = run["data"].get("total_duration_seconds")
                if dur:
                    durations.append(dur)

            avg_duration = sum(durations) / len(durations) if durations else 0

            return {
                "total_runs_today": self._runs_today,
                "containments_fired_today": self._containments_today,
                "avg_pipeline_duration_seconds": round(avg_duration, 2),
                "alerts_by_technique": dict(sorted(
                    self._techniques_count.items(),
                    key=lambda x: x[1],
                    reverse=True
                )),
                "models_used": dict(self._models_used)
            }

    def get_run_events(self, run_id: str) -> Optional[List[Dict]]:
        """Get full event history for a specific run."""
        with self._lock:
            run_data = self._run_data.get(run_id)
            if run_data:
                return run_data["events"]
            return None


# Module-level singleton instance
event_bus = EventBus()


# Convenience functions for direct import
def emit(event_type: str, data: Dict[str, Any]) -> None:
    """Emit an event to the global event bus."""
    event_bus.emit(event_type, data)


def subscribe() -> Generator[str, None, None]:
    """Subscribe to events from the global event bus."""
    return event_bus.subscribe()


def get_recent_runs(n: int = 20) -> List[Dict[str, Any]]:
    """Get recent runs from the global event bus."""
    return event_bus.get_recent_runs(n)


def get_stats() -> Dict[str, Any]:
    """Get stats from the global event bus."""
    return event_bus.get_stats()


def get_run_events(run_id: str) -> Optional[List[Dict]]:
    """Get events for a specific run from the global event bus."""
    return event_bus.get_run_events(run_id)
