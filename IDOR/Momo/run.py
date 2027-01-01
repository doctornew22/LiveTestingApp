"""
Run the lab's main SaaS app on a free dynamic port. Never hardcode a port.
Usage: python run.py
"""
import socket
from app import create_app  # EDIT: change only this import to match your app.py


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("0.0.0.0", 0))
    port = s.getsockname()[1]
    s.close()
    return port


if __name__ == "__main__":
    app = create_app()
    port = free_port()
    print(f"[lab] main app listening on http://127.0.0.1:{port}")
    app.run(host="0.0.0.0", port=port, debug=False)
