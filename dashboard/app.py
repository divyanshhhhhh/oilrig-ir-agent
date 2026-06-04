"""
Flask dashboard app for IR Agent.
Provides SSE endpoint and API endpoints for the real-time dashboard.
"""
import os
import sys
import logging
from flask import Flask, render_template, jsonify, request, Response
from flask_cors import CORS

# Suppress Flask's per-request access log lines
logging.getLogger("werkzeug").setLevel(logging.ERROR)

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dashboard import events

app = Flask(__name__, template_folder='templates', static_folder='static')
CORS(app)


@app.route('/')
def index():
    """Serve the main dashboard page."""
    return render_template('index.html')


@app.route('/stream')
def stream():
    """SSE endpoint for real-time events."""
    def generate():
        for event in events.subscribe():
            yield event

    return Response(
        generate(),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no'
        }
    )


@app.route('/api/runs')
def api_runs():
    """Return recent pipeline runs."""
    return jsonify(events.get_recent_runs(20))


@app.route('/api/stats')
def api_stats():
    """Return dashboard statistics."""
    return jsonify(events.get_stats())


@app.route('/api/run/<run_id>')
def api_run(run_id):
    """Return full event history for a specific run."""
    run_events = events.get_run_events(run_id)
    if run_events is None:
        return jsonify({"error": "Run not found"}), 404
    return jsonify({"run_id": run_id, "events": run_events})


@app.route('/api/test-event', methods=['POST'])
def api_test_event():
    """Accept test events (localhost only)."""
    if request.remote_addr != '127.0.0.1':
        return jsonify({"error": "Only localhost allowed"}), 403

    data = request.get_json()
    if not data:
        return jsonify({"error": "No JSON body"}), 400

    event_type = data.get('event_type')
    event_data = data.get('data', {})

    if not event_type:
        return jsonify({"error": "event_type required"}), 400

    events.emit(event_type, event_data)
    return jsonify({"status": "emitted", "event_type": event_type})


def run_app(host='0.0.0.0', port=5000, debug=False, threaded=True):
    """Run the Flask application."""
    app.run(host=host, port=port, debug=debug, threaded=threaded)


if __name__ == '__main__':
    print("Starting IR Agent Dashboard...")
    print("Dashboard available at http://0.0.0.0:5000")
    run_app()
