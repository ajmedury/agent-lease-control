"""Disposable OrbStack entry point. Mount this file only in the test pod."""

import argparse
import os
import time
from pathlib import Path
from threading import Lock


class RecordingSearch:
    def __init__(self, counter, outcome):
        self.counter = Path(counter)
        self.outcome = outcome
        self.calls = 0
        self.lock = Lock()
        self.write_count()

    def write_count(self):
        staging = self.counter.with_suffix(".tmp")
        staging.write_text(f"{self.calls}\n", encoding="ascii")
        staging.replace(self.counter)

    def __call__(self, *, query, domains, max_results, timeout):
        with self.lock:
            self.calls += 1
            self.write_count()
        if self.outcome == "timeout":
            time.sleep(2.1)
            raise TimeoutError("Synthetic provider timeout")
        return {"results": [{
            "title": "Synthetic AgentCore overview",
            "text": "Synthetic reference for the Meeting HUD search fixture.",
            "url": "https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/",
        }]}


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--counter", type=Path, required=True)
    args.add_argument("--outcome", choices=("success", "timeout"), default="success")
    settings = args.parse_args()

    if os.environ.get("MEETING_HUD_DISPOSABLE_FIXTURE") != "1":
        args.error("Recording search requires explicit disposable fixture opt-in")

    from broker import app, mode, search_catalog, search_live_adapter
    from serve import run

    if mode != "lifecycle-chat" or not search_catalog or search_live_adapter is not None:
        args.error("Recording search requires an enabled lifecycle-chat catalog and AgentCore disabled")
    app.state.web_search_adapter = RecordingSearch(settings.counter, settings.outcome)
    run()


if __name__ == "__main__":
    main()
