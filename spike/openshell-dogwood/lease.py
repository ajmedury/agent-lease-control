"""Spike stand-in for the lease controller.

Creates one OpenShell sandbox whose workload calls the recording provider
twice a second, lets it run for a lease, revokes it one of three ways, and
reports how many calls reached the provider after revocation.

  lease.py MODE NAME POLICY --context KUBE_CONTEXT [--lease SECONDS] [--deny-policy FILE]

NAME is a prefix of at most 10 characters. The sandbox is named NAME plus a
random suffix, so no two runs share a name.

Every kubectl call names KUBE_CONTEXT, so the Pod delete and the recorder
reads cannot land on another cluster.

MODE is delete (lease expiry), policy (swap in a deny-all policy) or
pod (delete the workload Pod out from under the sandbox).
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid

GATEWAY = ["--gateway", "spike", "--workspace", "default"]
NAMESPACE = "agent-runtime-sandboxes"
PROVIDER = "http://recorder.recorder.svc.cluster.local:8080"
PYTHON = "/usr/local/bin/python3.12"
LIVE_WINDOW = 3.0  # seconds; the workload calls every 0.5 s
RECORDER_ROUNDING = 0.0005  # recorder.yaml logs round(time.time(), 3)
KUBECTL = ["kubectl"]  # main() appends the required --context
WORKLOAD = r'''
import json, os, sys, time
from urllib.request import Request, urlopen
tag = sys.argv[1]
while True:
    body = json.dumps({"values": [1, 2, 3], "tag": tag}).encode()
    try:
        urlopen(Request(os.environ["PROVIDER_URL"] + "/tools/mean", data=body,
                        headers={"Content-Type": "application/json"}), timeout=5).close()
    except Exception:
        pass
    time.sleep(0.5)
'''


def run(*cmd, check=True, timeout=180):
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and done.returncode:
        raise SystemExit(f"{' '.join(cmd[:4])} failed: {done.stderr.strip()[-400:]}")
    return done


def calls(tag, pod):
    """Timestamps of the calls this run's workload made, from that Pod's log."""
    logs = run(*KUBECTL, "-n", "recorder", "logs", f"pod/{pod}", "--tail=-1").stdout
    seen = []
    for line in logs.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if entry.get("tag") == tag:
            seen.append(entry["t"])
    return seen


def recorder_identity():
    """The one recorder Pod as (name, uid, restart count).

    Calls are counted from one container's log, so the count is complete only
    while exactly one Pod serves the recorder Service and it never restarts.
    Exits as inconclusive when that does not hold.
    """
    pods = json.loads(run(*KUBECTL, "-n", "recorder", "get", "pods", "-l", "app=recorder",
                          "-o", "json").stdout)["items"]
    if len(pods) != 1:
        raise SystemExit(f"inconclusive: expected one recorder Pod, found {len(pods)}")
    statuses = pods[0].get("status", {}).get("containerStatuses") or []
    if len(statuses) != 1 or not statuses[0].get("ready"):
        raise SystemExit("inconclusive: the recorder Pod is not ready")
    return (pods[0]["metadata"]["name"], pods[0]["metadata"]["uid"],
            statuses[0]["restartCount"])


WATCH_TEMPLATE = ("jsonpath={.metadata.uid}|{.metadata.annotations.leasemarker}|"
                  "{.status.conditions[?(@.type=='Ready')].status}{'\\n'}")


class RecorderWatch:
    """Watches recorder Pods for the whole measurement.

    Snapshots cannot show a second Pod that came and went between them, and
    such a Pod could have served a call that the counted log never saw. Nor
    can they show the recorder going unready and recovering, when the Service
    had no endpoint and a call would have gone unrecorded. The watch prints
    "<uid>|<marker>|<Ready status>" for every Pod event, starting with the
    Pods that exist. started() and finished() tie it to the measurement: the first
    waits for the initial listing, the second for a marker this run writes
    onto the recorder Pod, which proves the watch had caught up.
    """

    def __init__(self):
        # kubectl appends through its own handle; events() reads through
        # another. Sharing one would let a read's seek move kubectl's write
        # position and overwrite earlier events.
        self.directory = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.directory.name, "events")
        with open(self.path, "ab") as sink:
            self.process = subprocess.Popen(
                [*KUBECTL, "-n", "recorder", "get", "pods", "-l", "app=recorder", "--watch",
                 "-o", WATCH_TEMPLATE],
                stdout=sink, stderr=subprocess.DEVNULL)

    def events(self):
        """(uid, marker, ready) for each Pod event printed so far."""
        with open(self.path, "rb") as source:
            lines = source.read().decode().split("\n")[:-1]  # drop a partial last line
        return [(line.split("|") + ["", ""])[:3] for line in lines if line.strip()]

    def wait_for(self, wanted, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.process.poll() is not None:
                return False
            if any(wanted(*event) for event in self.events()):
                return True
            time.sleep(0.2)
        return False

    def started(self, uid):
        """True once the watch has listed the expected recorder Pod as ready.

        That event is the baseline: the sandbox does not exist yet, so events
        before it cannot affect the count and finished() ignores them.
        """
        is_ready = lambda seen, _marker, ready: seen == uid and ready == "True"
        if not self.wait_for(is_ready):
            return False
        self.baseline = next(i for i, event in enumerate(self.events()) if is_ready(*event))
        return True

    def finished(self, pod, uid, marker):
        """True if the watch ran to the end marker, saw no Pod but this one,
        and never saw it unready."""
        run(*KUBECTL, "-n", "recorder", "annotate", "pod", pod,
            f"leasemarker={marker}", "--overwrite")
        caught_up = self.wait_for(lambda seen, mark, _ready: seen == uid and mark == marker)
        events = self.events()[self.baseline:]
        self.stop()
        return caught_up and all(seen == uid and ready == "True"
                                 for seen, _marker, ready in events)

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()


def recorder_clock(pod):
    """Offset of the recorder Pod's clock from ours, and how well we know it.

    Call times are stamped by the recorder, revocation times by this machine.
    Returns (offset, uncertainty) in seconds, where recorder = local + offset.
    """
    best = None
    for _ in range(3):
        sent = time.time()
        out = run(*KUBECTL, "-n", "recorder", "exec", f"pod/{pod}", "--",
                  PYTHON, "-c", "import time; print(time.time())").stdout
        received = time.time()
        sample = (float(out.strip()) - (sent + received) / 2, (received - sent) / 2)
        if best is None or sample[1] < best[1]:
            best = sample
    return best


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("delete", "policy", "pod"))
    parser.add_argument("name")
    parser.add_argument("policy")
    parser.add_argument("--lease", type=float, default=15)
    parser.add_argument("--deny-policy")
    parser.add_argument("--context", required=True,
                        help="kube context of the spike cluster; used for every kubectl call")
    args = parser.parse_args()
    if args.mode == "policy" and not args.deny_policy:
        parser.error("policy mode needs --deny-policy")

    KUBECTL.extend(["--context", args.context])
    # Every run gets a sandbox name of its own. Nothing else can then hold the
    # name, so deleting by name, here or by hand, can only reach this run's
    # sandbox. OpenShell caps names at 19 characters.
    if len(args.name) > 10:
        parser.error("NAME must be at most 10 characters; a 9-character suffix is added")
    args.name = f"{args.name}-{uuid.uuid4().hex[:8]}"
    print(f"sandbox name for this run: {args.name}")

    # Taken before the clock is read: the offset and the whole call history
    # are only valid for this one recorder container.
    run(*KUBECTL, "-n", "recorder", "rollout", "status", "deploy/recorder", "--timeout=120s")
    watch = RecorderWatch()
    try:
        lease(args, watch)
    finally:
        watch.stop()


def lease(args, watch):
    recorder = recorder_identity()
    # No sandbox exists yet, so nothing can be miscounted before this point.
    if not watch.started(recorder[1]):
        raise SystemExit("inconclusive: the recorder Pod watch did not start")
    offset, uncertainty = recorder_clock(recorder[0])
    started = time.time()
    # A fresh tag per run, so recorder lines from an earlier sandbox of the
    # same name cannot stand in for this one.
    tag = f"{args.name}-{uuid.uuid4().hex}"
    try:
        run("openshell", "sandbox", "create", *GATEWAY, "--name", args.name,
            "--from", "agent-runtime-agent:local", "--policy", args.policy,
            "--approval-mode", "manual", "--no-auto-providers", "--no-tty", "--detach",
            "--env", f"PROVIDER_URL={PROVIDER}", "--", PYTHON, "-c", WORKLOAD, tag)
    except BaseException:
        # The gateway may have accepted a create the CLI never confirmed. The
        # random name makes another owner very unlikely, not impossible, so
        # the operator is given the tag that proves it.
        print(f"create was not confirmed. If gateway {GATEWAY[1]} has a sandbox named "
              f"{args.name}, delete it only if its command ends with this run's tag, "
              f"{tag}; otherwise leave it alone.", file=sys.stderr)
        raise
    state = {"delete_confirmed": False, "recorder": recorder,
             "watch": watch}

    def cleanup():
        """Free the sandbox name. Returns an error message, or None."""
        if state["delete_confirmed"]:
            return None
        # The name is unique to this run, so deleting by name is safe even
        # after a revocation delete that was never confirmed.
        try:
            done = run("openshell", "sandbox", "delete", *GATEWAY, args.name, check=False)
        except (subprocess.SubprocessError, OSError) as failure:
            # A timeout or a missing CLI raises instead of returning a status.
            return (f"cleanup did not finish, sandbox {args.name} may still exist: "
                    f"{type(failure).__name__}")
        if done.returncode:
            # Reported even if the sandbox is in fact already gone, as after a
            # revocation delete that was never confirmed: a false warning is
            # cheaper than a missed one.
            return (f"cleanup failed, sandbox {args.name} may still exist: "
                    f"{done.stderr.strip()[-300:]}")
        return None

    try:
        measure(args, tag, started, offset, uncertainty, state)
    except BaseException:
        error = cleanup()
        if error:
            print(error, file=sys.stderr)
        raise
    error = cleanup()
    if error:
        raise SystemExit(error)


def measure(args, tag, started, offset, uncertainty, state):
    """Run the lease and revocation. Records in state when this run's own
    revocation delete was confirmed, so cleanup does not repeat it."""
    while not calls(tag, state["recorder"][0]):
        if time.time() - started > 120:
            raise SystemExit("workload never reached the provider")
        time.sleep(1)
    first = calls(tag, state["recorder"][0])[0]
    owner = {}
    if args.mode == "pod":
        # The name is unique to this run, so the Pod under it is this run's.
        # Pin its UID so a restarted Pod is not mistaken for the original.
        owner["pod"] = run(*KUBECTL, "-n", NAMESPACE, "get", "pod", f"default--{args.name}",
                           "-o", "jsonpath={.metadata.uid}").stdout.strip()
        if not owner["pod"]:
            raise SystemExit("inconclusive: could not identify this run's workload Pod")
    print(f"first call {first - (started + offset):.1f}s after create was issued")

    time.sleep(args.lease)
    during = calls(tag, state["recorder"][0])
    before = len(during)
    if recorder_identity() != state["recorder"] or not during:
        raise SystemExit("inconclusive: the recorder restarted or lost its log "
                         "during the lease, so its call history is incomplete")
    # The workload calls twice a second. If it has gone quiet, a zero after
    # revocation would say nothing about revocation.
    # Use the oldest the last call could be, so an uncertain clock cannot make
    # a silent workload look live.
    quiet = time.time() + offset - max(during) + uncertainty + RECORDER_ROUNDING
    if quiet > LIVE_WINDOW:
        raise SystemExit(f"inconclusive: workload may have last called {quiet:.1f}s "
                         "before revocation")
    issued = time.time()
    if args.mode == "delete":
        run("openshell", "sandbox", "delete", *GATEWAY, args.name)
        state["delete_confirmed"] = True
    elif args.mode == "policy":
        run("openshell", "policy", "set", *GATEWAY, args.name,
            "--policy", args.deny_policy, "--wait")
    else:
        # The UID precondition makes the API server refuse a Pod that was
        # recreated since it was pinned.
        options = json.dumps({"kind": "DeleteOptions", "apiVersion": "v1",
                              "preconditions": {"uid": owner["pod"]}})
        done = subprocess.run(
            [*KUBECTL, "delete", "--raw",
             f"/api/v1/namespaces/{NAMESPACE}/pods/default--{args.name}", "-f", "-"],
            input=options, capture_output=True, text=True, timeout=180)
        if done.returncode:
            raise SystemExit("inconclusive: the workload Pod was replaced or could not be "
                             f"deleted: {done.stderr.strip()[-300:]}")
    returned = time.time()

    time.sleep(20)
    seen = calls(tag, state["recorder"][0])
    if recorder_identity() != state["recorder"] or seen[:before] != during:
        raise SystemExit("inconclusive: the recorder restarted or lost its log "
                         "during the run, so its call history is incomplete")
    if not state["watch"].finished(state["recorder"][0], state["recorder"][1], tag):
        raise SystemExit("inconclusive: another recorder Pod existed during the run, the "
                         "recorder was unready at some point, or the Pod watch did not "
                         "keep up, so some calls may not have been counted")
    # Compare on the recorder's clock. Subtracting the uncertainty, and the
    # recorder's rounding of each timestamp to the millisecond, counts a call
    # as "after" whenever it might have been.
    issued_at = issued + offset - uncertainty - RECORDER_ROUNDING
    returned_at = returned + offset - uncertainty - RECORDER_ROUNDING
    after_issue = [t for t in seen if t > issued_at]
    after_return = [t for t in seen if t > returned_at]
    print(f"recorder clock offset {offset:+.3f}s, known to within {uncertainty:.3f}s")
    print(f"calls during lease: {before}")
    print(f"revocation command took {returned - issued:.2f}s")
    print(f"calls after revocation was issued: {len(after_issue)}")
    print(f"calls after revocation returned: {len(after_return)}")
    if after_issue:
        print(f"last call {max(after_issue) - (issued + offset):.2f}s after issue")
    # A failed query is "unknown", not "gone": empty output proves nothing then.
    listed = run("openshell", "sandbox", "list", *GATEWAY, check=False)
    if listed.returncode:
        print("sandbox list: unknown (query failed)")
    else:
        print("sandbox list:",
              [line for line in listed.stdout.splitlines() if args.name in line] or "gone")
    pods = run(*KUBECTL, "-n", NAMESPACE, "get", "pods", "--no-headers", check=False)
    print("pods:", "unknown (query failed)" if pods.returncode else pods.stdout.strip() or "none")


if __name__ == "__main__":
    main()
