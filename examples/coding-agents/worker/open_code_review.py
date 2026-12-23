"""Run Open Code Review on REVIEW_BASE..REVIEW_HEAD and print findings the worker understands.

Arguments are passed on to `ocr review`, for example `--max-tokens-budget 700000`.
Low-severity comments become advice. The rest are sent back to the agent.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def findings(report):
    """Return the comments of a complete review. A partial one must not count as an approval."""
    manifest = report.get("manifest") or {}
    coverage = manifest.get("coverage") or {}
    # An over-budget review skips work but still calls itself complete.
    if (report.get("summary") or {}).get("budget_exceeded"):
        raise ValueError("Incomplete review: it ran out of its token budget")
    if report.get("status") != "complete" or manifest.get("terminal_state") != "complete" or coverage.get("failed"):
        failed = ", ".join(str(item.get("path")) for item in coverage.get("failed") or [])
        raise ValueError(f"Incomplete review: {failed or report.get('message') or report.get('status')}")
    found = [{"file": item["path"], "line": item.get("start_line"), "message": item["content"],
              "severity": "advice" if item.get("severity") == "low" else "blocking"} for item in report["comments"]]
    found = [item for index, item in enumerate(found) if item not in found[:index]]
    # File types it does not support are left for the person who merges.
    found += [{"file": item["path"], "message": f"Not reviewed: {item.get('exclude_reason', 'excluded')}",
               "severity": "advice"} for item in coverage.get("excluded") or []]
    return found


def main():
    model = os.environ["REVIEW_MODEL"]
    if not model:
        raise ValueError("No review model. Set REVIEW_MODEL_ORIGIN and REVIEW_MODEL before `factory.py up`.")
    with tempfile.TemporaryDirectory() as home:
        settings = Path(home) / ".opencodereview/config.json"
        settings.parent.mkdir()
        settings.write_text(json.dumps({"provider": "review", "custom_providers": {"review": {
            "url": os.environ["REVIEW_MODEL_URL"], "protocol": "openai", "model": model,
            "api_key": os.environ["REVIEW_MODEL_KEY"]}}}))
        output = Path(home) / "review.json"
        subprocess.run(["ocr", "review", "--from", os.environ["REVIEW_BASE"], "--to", os.environ["REVIEW_HEAD"],
                        "--audience", "agent", "--format", "json", "--output", str(output), *sys.argv[1:]],
                       check=True, stdout=sys.stderr, env={**os.environ, "HOME": home})
        report = json.loads(output.read_text())
        print(json.dumps({"findings": findings(report), "report": report}))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"{type(error).__name__}: {error}")
