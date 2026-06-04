"""
Dashboard launcher for IR Agent.
Can be run standalone or imported to start in a background thread.
"""
import os
import sys
import threading
import socket

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dashboard.app import run_app


def get_ip_address():
    """Get the primary IP address of the machine."""
    try:
        # Connect to a remote address to determine local IP
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0)
        try:
            s.connect(('10.254.254.254', 1))
            ip = s.getsockname()[0]
        except Exception:
            ip = '127.0.0.1'
        finally:
            s.close()
        return ip
    except Exception:
        return '127.0.0.1'


def start_dashboard(host='0.0.0.0', port=5000, debug=False, threaded=True):
    """
    Start the Flask dashboard in the current thread.

    Args:
        host: Host to bind to (default: 0.0.0.0)
        port: Port to bind to (default: 5000)
        debug: Enable Flask debug mode
        threaded: Enable threading (required for SSE)
    """
    ip = get_ip_address()
    print(f"Starting IR Agent Dashboard...")
    print(f"Dashboard available at http://{ip}:{port}")
    print(f"Local access: http://127.0.0.1:{port}")
    run_app(host=host, port=port, debug=debug, threaded=threaded)


def start_dashboard_thread(host='0.0.0.0', port=5000):
    """
    Start the Flask dashboard in a background daemon thread.
    Use this when importing from main.py.

    Args:
        host: Host to bind to
        port: Port to bind to

    Returns:
        The started thread
    """
    ip = get_ip_address()

    def run():
        print(f"Dashboard thread started on http://{ip}:{port}")
        run_app(host=host, port=port, debug=False, threaded=True)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


if __name__ == '__main__':
    # Standalone execution
    start_dashboard()
