"""
IR Agent Dashboard module.
Real-time visualization of pipeline execution.
"""
from dashboard.events import event_bus, emit, subscribe, get_recent_runs, get_stats, get_run_events

__all__ = [
    'event_bus',
    'emit',
    'subscribe',
    'get_recent_runs',
    'get_stats',
    'get_run_events',
]
