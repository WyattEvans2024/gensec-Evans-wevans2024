"""Start the code integrity monitor: the engine, the watcher, the agent and the browser interface.

Run it from the project folder with the virtual environment's Python:

    .venv\\Scripts\\python app.py

The interface opens in your browser at http://127.0.0.1:8080 and is served to
this computer only. The watcher starts with it; press Build baseline on the
dashboard the first time.
"""

from __future__ import annotations

import argparse

import gui
from monitor import Monitor


def parse_arguments() -> argparse.Namespace:
    """Read the command-line options."""
    parser = argparse.ArgumentParser(description="Code integrity monitor with a Claude investigating agent.")
    parser.add_argument("--port", type=int, default=gui.DEFAULT_PORT, help="port for the local web page")
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser tab")
    return parser.parse_args()


def main() -> None:
    """Create the monitor and serve the interface until the window or console is closed."""
    options = parse_arguments()
    gui.serve(Monitor(), port=options.port, show=not options.no_browser)


if __name__ == "__main__":
    main()
