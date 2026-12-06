import argparse

import uvicorn

from straightjacket_companion.app import create_app


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the loopback-only Straightjacket companion.")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    app = create_app()
    uvicorn.run(app, host="127.0.0.1", port=args.port, limit_concurrency=64)


if __name__ == "__main__":
    main()
