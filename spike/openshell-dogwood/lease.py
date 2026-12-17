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
CLOCK_STEP_TOLERANCE = 0.05  # seconds the wall clock may move against the monotonic clock
RECORDER_ROUNDING = 0.0005  # recorder.yaml logs round(time.time(), 3)
RECORDER_PODS = "/api/v1/namespaces/recorder/pods?labelSelector=app%3Drecorder"
KUBECTL = ["kubectl"]  # main() appends the required --context
WORKLOAD = r'''
import json, os, sys, time, uuid
from urllib.request import Request, urlopen
# The run's tag plus an ID made once per process: a restarted or replaced
# workload shows up in the recorder's log as a second ID.
tag = sys.argv[1] + "/" + uuid.uuid4().hex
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
    """This run's calls from that Pod's log, as (timestamp, workload process)."""
    return read_log(tag, pod)[0]


def read_log(tag, pod):
    """This run's calls, and the times of requests nobody can be blamed for.

    Each workload process tags its calls with an ID of its own, so a
    restarted or replaced workload is told apart from the original. The
    recorder logs a request whose tag it could not read as unidentified; one
    of those may be this run's, so their times are returned too.
    """
    logs = run(*KUBECTL, "-n", "recorder", "logs", f"pod/{pod}", "--tail=-1").stdout
    seen, unidentified, pending = [], [], {}
    for line in logs.splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            # The count depends on every line. One that cannot be read may be
            # a call of this run's, so it is not skipped.
            raise SystemExit("inconclusive: the recorder's log has a line that is not "
                             "one JSON entry, so a call may be missing from the count")
        if not isinstance(entry, dict):
            raise SystemExit("inconclusive: the recorder's log has a line that is not "
                             "one JSON entry, so a call may be missing from the count")
        if entry.get("arrived"):
            # Resolved by a later entry with the same request number.
            pending[entry.get("request")] = entry["t"]
            continue
        logged = entry.get("tag")
        # A request is timed by its arrival, not by when its body had been
        # read: it reached the provider then. Entries from the older recorder
        # have no arrival and carry their own time.
        at = entry["t"]
        if "tag" in entry or entry.get("unidentified"):
            at = pending.pop(entry.get("request"), at)
        if isinstance(logged, str) and logged.startswith(tag + "/"):
            seen.append((at, logged))
        elif entry.get("unidentified") or ("tag" in entry and not logged):
            # An empty or missing tag is nobody's, whichever recorder version
            # wrote the entry.
            unidentified.append(at)
    # A request that arrived and was never resolved is still being read, or
    # failed before its tag was known.
    return seen, unidentified + list(pending.values())


class LocalClock:
    """This machine's time for the whole run.

    Read from the monotonic clock, anchored once to the wall clock, so a step
    in the wall clock cannot move the revocation boundary. A step that moved
    this machine's clock and the recorder's together, as can happen when both
    run on one host, then shows up as a change in the measured offset. check()
    also samples how far the wall clock has moved against this one; the worst
    movement seen is added to the uncertainty used to classify calls.
    """

    def __init__(self):
        self.wall, self.monotonic = time.time(), time.monotonic()
        self.worst = 0.0

    def now(self):
        return self.wall + (time.monotonic() - self.monotonic)

    def check(self):
        moved = time.time() - self.now()
        self.worst = max(self.worst, abs(moved))
        if abs(moved) > CLOCK_STEP_TOLERANCE:
            raise SystemExit(f"inconclusive: this machine's clock stepped by {moved:+.3f}s "
                             "during the run")


CLOCK = LocalClock()


def recorder_list():
    """One list of recorder Pods: ((name, uid, restart count), resource version).

    Calls are counted from one container's log, so the count is complete only
    while exactly one ready Pod serves the recorder Service and it never
    restarts. Exits as inconclusive when that does not hold.
    """
    # The raw API list, because `kubectl get -o json` builds its own list with
    # an empty resource version.
    listing = json.loads(run(*KUBECTL, "get", "--raw", RECORDER_PODS).stdout)
    pods = listing["items"]
    if not listing["metadata"].get("resourceVersion"):
        raise SystemExit("inconclusive: the recorder Pod list has no resource version")
    if len(pods) != 1:
        raise SystemExit(f"inconclusive: expected one recorder Pod, found {len(pods)}")
    statuses = pods[0].get("status", {}).get("containerStatuses") or []
    terminating = pods[0]["metadata"].get("deletionTimestamp")
    # The Pod's own Ready condition, as the watch checks it afterwards: a
    # ready container is not enough while a readiness gate is pending.
    pod_ready = any(c.get("type") == "Ready" and c.get("status") == "True"
                    for c in pods[0].get("status", {}).get("conditions") or [])
    if (terminating or not pod_ready or len(statuses) != 1
            or not statuses[0].get("ready")):
        raise SystemExit("inconclusive: the recorder Pod is not ready, or is being deleted")
    identity = (pods[0]["metadata"]["name"], pods[0]["metadata"]["uid"],
                statuses[0]["restartCount"])
    return identity, listing["metadata"]["resourceVersion"]


def recorder_identity():
    return recorder_list()[0]


class RecorderWatch:
    """Watches recorder Pods for the whole measurement.

    Snapshots cannot show a second Pod that came and went between them, and
    such a Pod could have served a call that the counted log never saw. Nor
    can they show the recorder going unready and recovering, when the Service
    had no endpoint and a call would have gone unrecorded.

    The watch starts at the resource version of the one list that established
    a single ready recorder Pod, so every later change is in it and nothing
    earlier is. started() and finished() tie it to the measurement by writing
    a marker onto the recorder Pod and waiting for the watch to report it,
    which proves the watch was live and had caught up.
    """

    def __init__(self, resource_version):
        # kubectl appends through its own handle; events() reads through
        # another. Sharing one would let a read's seek move kubectl's write
        # position and overwrite earlier events.
        self.directory = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.directory.name, "events")
        self.token = uuid.uuid4().hex
        with open(self.path, "ab") as sink:
            self.process = subprocess.Popen(
                [*KUBECTL, "get", "--raw",
                 f"{RECORDER_PODS}&watch=1&resourceVersion={resource_version}"],
                stdout=sink, stderr=subprocess.DEVNULL)

    def events(self):
        """(uid, marker, ready) for each Pod event since the list. An event
        that is not about one ready Pod, such as an error, has ready False."""
        with open(self.path, "rb") as source:
            # Split bytes first: a partly written last record may end inside a
            # multibyte character, and only complete records are decoded.
            lines = source.read().split(b"\n")[:-1]
        seen = []
        for line in lines:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if event["type"] == "BOOKMARK":
                    continue
                pod = event["object"]
                # A Pod being deleted can stay Ready while its Service endpoint
                # has already stopped taking connections.
                ready = (event["type"] != "DELETED"
                         and not pod["metadata"].get("deletionTimestamp")) and any(
                    c["type"] == "Ready" and c["status"] == "True"
                    for c in pod["status"].get("conditions", []))
                seen.append((pod["metadata"]["uid"],
                             pod["metadata"].get("annotations", {}).get("leasemarker", ""),
                             ready))
            except (ValueError, KeyError, TypeError, AttributeError):
                seen.append(("", "", False))  # includes the API's ERROR events
        return seen

    def wait_for(self, wanted, timeout=30):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                return False
            if any(wanted(*event) for event in self.events()):
                return True
            time.sleep(0.2)
        return False

    def mark(self, pod, uid, label):
        """Write a marker onto the recorder Pod and wait for the watch to show it."""
        marker = f"{label}-{self.token}"
        run(*KUBECTL, "-n", "recorder", "annotate", "pod", pod,
            f"leasemarker={marker}", "--overwrite")
        return self.wait_for(lambda seen, mark, _ready: seen == uid and mark == marker)

    def started(self, pod, uid):
        """True once the watch is live. No sandbox exists yet."""
        return self.mark(pod, uid, "start")

    def finished(self, pod, uid):
        """True if the watch ran to the end marker and every event since the
        list was about this one Pod, ready."""
        caught_up = self.mark(pod, uid, "end")
        events = self.events()
        self.stop()
        return caught_up and all(seen == uid and ready for seen, _marker, ready in events)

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
    Returns one batch of probes, each (offset, uncertainty) in seconds, where
    recorder = local + offset. clock_bound() turns batches into one bound.
    """
    probes = []
    for _ in range(3):
        sent = CLOCK.now()
        out = run(*KUBECTL, "-n", "recorder", "exec", f"pod/{pod}", "--",
                  PYTHON, "-c", "import time; print(time.time())").stdout
        received = CLOCK.now()
        probes.append((float(out.strip()) - (sent + received) / 2, (received - sent) / 2))
    CLOCK.check()
    return probes


def clock_bound(batches):
    """One (offset, uncertainty) for the run, or None if the clock moved.

    Every probe of every batch is evidence: if their intervals cannot all be
    true at once, a clock stepped between them. The bound itself is taken
    from the best probe of each batch, and spans all of those, so it is never
    tighter than the worst batch justifies.
    """
    probes = [probe for batch in batches for probe in batch]
    if (max(offset - uncertainty for offset, uncertainty in probes)
            > min(offset + uncertainty for offset, uncertainty in probes)):
        return None
    best = [min(batch, key=lambda probe: probe[1]) for batch in batches]
    lowest = min(offset - uncertainty for offset, uncertainty in best)
    highest = max(offset + uncertainty for offset, uncertainty in best)
    return (lowest + highest) / 2, (highest - lowest) / 2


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
    # One list establishes the single ready recorder Pod; the watch starts at
    # that list's resource version, so it misses nothing after it.
    recorder, resource_version = recorder_list()
    watch = RecorderWatch(resource_version)
    try:
        lease(args, watch, recorder)
    finally:
        watch.stop()


def lease(args, watch, recorder):
    # No sandbox exists yet, so nothing can be miscounted before this point.
    if not watch.started(recorder[0], recorder[1]):
        raise SystemExit("inconclusive: the recorder Pod watch did not start")
    clocks = [recorder_clock(recorder[0])]
    if clock_bound(clocks) is None:
        raise SystemExit("inconclusive: the recorder's clock offset changed while it "
                         "was being measured")
    started = CLOCK.now()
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
        measure(args, tag, started, clocks, state)
    except BaseException:
        error = cleanup()
        if error:
            print(error, file=sys.stderr)
        raise
    error = cleanup()
    if error:
        raise SystemExit(error)


def measure(args, tag, started, clocks, state):
    """Run the lease and revocation. Records in state when this run's own
    revocation delete was confirmed, so cleanup does not repeat it."""
    offset, uncertainty = clock_bound(clocks)
    owner = {}
    if args.mode == "pod":
        # The name is unique to this run, so the Pod under it is this run's.
        # Its UID is pinned before any call is accepted as the baseline, and
        # the delete below carries it as a precondition. Calls before
        # revocation must also come from one workload process, so the calls
        # counted and the Pod deleted belong to one workload.
        while True:
            found = run(*KUBECTL, "-n", NAMESPACE, "get", "pod", f"default--{args.name}",
                        "-o", "jsonpath={.metadata.uid}", check=False)
            owner["pod"] = found.stdout.strip() if found.returncode == 0 else ""
            if owner["pod"]:
                break
            # The deadline is tested only after a failed lookup, so a slow but
            # successful create still gets its one try.
            if CLOCK.now() - started > 120:
                raise SystemExit("inconclusive: could not identify this run's workload Pod")
            time.sleep(1)
    # The first non-empty read is kept as the baseline, not read again: it
    # holds the earliest calls this run ever saw.
    initial = calls(tag, state["recorder"][0])
    while not initial:
        if CLOCK.now() - started > 120:
            raise SystemExit("workload never reached the provider")
        time.sleep(1)
        initial = calls(tag, state["recorder"][0])
    process = initial[0][1]
    print(f"first call {initial[0][0] - (started + offset):.1f}s after create was issued")

    time.sleep(args.lease)
    # The offset is measured again here and after the observation window. A
    # clock that stepped in between would move calls across the revocation
    # boundary, so samples that disagree make the run inconclusive.
    clocks.append(recorder_clock(state["recorder"][0]))
    if clock_bound(clocks) is None:
        raise SystemExit("inconclusive: the recorder's clock offset changed during the lease")
    offset, uncertainty = clock_bound(clocks)
    during = calls(tag, state["recorder"][0])
    before = len(during)
    # The first calls must still head the log: a rotated log keeps the Pod's
    # identity but drops its oldest lines, and the lease count with them.
    if (recorder_identity() != state["recorder"] or not during
            or during[:len(initial)] != initial):
        raise SystemExit("inconclusive: the recorder restarted or lost its log "
                         "during the lease, so its call history is incomplete")
    if any(caller != process for _, caller in during):
        raise SystemExit("inconclusive: more than one workload process called during the "
                         "lease, so the sandbox's Pod was restarted or replaced")
    # The workload calls twice a second. If it has gone quiet, a zero after
    # revocation would say nothing about revocation.
    # Use the oldest the last call could be, so an uncertain clock cannot make
    # a silent workload look live.
    last_before = max(t for t, _ in during)
    quiet = CLOCK.now() + offset - last_before + uncertainty + RECORDER_ROUNDING
    if quiet > LIVE_WINDOW:
        raise SystemExit(f"inconclusive: workload may have last called {quiet:.1f}s "
                         "before revocation")
    # The wall clock is sampled against the local clock at both revocation
    # boundaries, not only at the ends of the run.
    CLOCK.check()
    issued = CLOCK.now()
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
    returned = CLOCK.now()
    CLOCK.check()

    time.sleep(20)
    seen, unidentified = read_log(tag, state["recorder"][0])
    if recorder_identity() != state["recorder"] or seen[:before] != during:
        raise SystemExit("inconclusive: the recorder restarted or lost its log "
                         "during the run, so its call history is incomplete")
    if not state["watch"].finished(state["recorder"][0], state["recorder"][1]):
        raise SystemExit("inconclusive: another recorder Pod existed during the run, the "
                         "recorder was unready at some point, or the Pod watch did not "
                         "keep up, so some calls may not have been counted")
    clocks.append(recorder_clock(state["recorder"][0]))
    if clock_bound(clocks) is None:
        raise SystemExit("inconclusive: the recorder's clock offset changed during the "
                         "run, so calls cannot be placed before or after revocation")
    offset, uncertainty = clock_bound(clocks)
    # Wall-clock movement small enough to be tolerated still widens the bound.
    uncertainty += CLOCK.worst
    # A request the recorder could not attribute, at any time this run's
    # sandbox may have existed, could be one of this run's calls.
    if any(t >= started + offset - uncertainty - RECORDER_ROUNDING for t in unidentified):
        raise SystemExit("inconclusive: a request reached the recorder during the run "
                         "without a readable tag, so it may be an uncounted call")
    # Compare on the recorder's clock. Subtracting the uncertainty, and the
    # recorder's rounding of each timestamp to the millisecond, counts a call
    # as "after" whenever it might have been.
    issued_at = issued + offset - uncertainty - RECORDER_ROUNDING
    returned_at = returned + offset - uncertainty - RECORDER_ROUNDING
    # Only calls that arrived after the pre-revocation read are candidates:
    # that read was taken before the issue, so its calls precede it whatever
    # the clocks say. Calls by any other workload process are kept apart: a
    # replacement that still reaches the provider is a result, not noise.
    later = [t for t, caller in seen[before:] if caller == process]
    replacement = [t for t, caller in seen[before:] if caller != process]
    # A replacement call counts as a result only if it is certainly after the
    # issue: issued_at is the earliest the issue can have been, so the test
    # here uses the latest. Anything earlier may be a second process that was
    # already running during the lease.
    issued_latest = issued + offset + uncertainty + RECORDER_ROUNDING
    if any(t <= issued_latest for t in replacement):
        raise SystemExit("inconclusive: a second workload process called before "
                         "revocation is known to have been issued")
    # The liveness check above used the bound known then. The final bound can
    # be wider, so the check is repeated with it, as of the moment of issue.
    # It uses the latest call known to precede the issue: the last one read
    # before it, or a later one the final bound still places before it.
    last_before = max([last_before] + [t for t in later if t <= issued_at])
    quiet = issued + offset - last_before + uncertainty + RECORDER_ROUNDING
    if quiet > LIVE_WINDOW:
        raise SystemExit(f"inconclusive: under the final clock bound the workload may "
                         f"have last called {quiet:.1f}s before revocation")
    after_issue = [t for t in later if t > issued_at]
    after_return = [t for t in later if t > returned_at]
    print(f"recorder clock offset {offset:+.3f}s, known to within {uncertainty:.3f}s")
    # Counted from the final log, up to the revocation boundary: calls made
    # between the pre-revocation read and the revocation itself belong here.
    print(f"calls during lease: {before + len(later) - len(after_issue)}")
    print(f"revocation command took {returned - issued:.2f}s")
    # KNOWN LIMIT: there is no control workload. Calls also stop if the path
    # to the recorder fails for another reason while revocation is in flight,
    # for instance the Dogwood middleware going down, which the workload
    # swallows as errors. A zero here shows that no call arrived, not why.
    # Totals cover every workload process; the replacement's share is given
    # with each, so a zero means no call from anything this run started.
    replaced_return = [t for t in replacement if t > returned_at]
    print(f"calls after revocation was issued: {len(after_issue) + len(replacement)} "
          f"({len(replacement)} of them by a replacement workload)")
    print(f"calls after revocation returned: {len(after_return) + len(replaced_return)} "
          f"({len(replaced_return)} of them by a replacement workload)")
    if after_issue or replacement:
        print(f"last call {max(after_issue + replacement) - (issued + offset):.2f}s after issue")
    # What is left, stated no more strongly than each query supports. The
    # CLI's list is paged, so a name missing from its output is "not listed",
    # not proof the sandbox is gone. The Pod is asked for by its exact name,
    # where the API server's NotFound is a definite answer.
    listed = run("openshell", "sandbox", "list", *GATEWAY, check=False)
    if listed.returncode:
        print("sandbox list: unknown (query failed)")
    else:
        print("sandbox list:",
              [line for line in listed.stdout.splitlines() if args.name in line]
              or "not listed (the list may be paged; this does not prove it is gone)")
    pod = run(*KUBECTL, "-n", NAMESPACE, "get", "pod", f"default--{args.name}",
              "-o", "jsonpath={.metadata.uid} {.status.phase}", check=False)
    if pod.returncode == 0:
        print("workload Pod: present,", pod.stdout.strip())
    elif "NotFound" in pod.stderr:
        print("workload Pod: gone (not found by name)")
    else:
        print("workload Pod: unknown (query failed)")


if __name__ == "__main__":
    main()
