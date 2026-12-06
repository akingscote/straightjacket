import argparse
from pathlib import Path

import uvicorn

from .app import create_app
from .engine import DIRECTORY, Engine, Settings


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Local processing companion for one verified engine."
    )
    parser.add_argument("--connection-file", type=Path, default=DIRECTORY / ".data/connection.json")
    parser.add_argument("--port", type=int, default=8001)
    arguments = parser.parse_args()
    if not 1024 <= arguments.port <= 65535:
        parser.error("Use a non-privileged local port from 1024 to 65535.")
    try:
        settings = Settings.load(arguments.connection_file)
    except (OSError, ValueError):
        parser.error(
            "Configure a valid engine connection first (see companions/processing/README.md). "
            "Credentials belong in the isolated kubeconfig, not connection.json."
        )
    uvicorn.run(create_app(Engine(settings)), host="127.0.0.1", port=arguments.port)


if __name__ == "__main__":
    main()
