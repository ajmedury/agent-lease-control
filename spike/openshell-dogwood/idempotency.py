"""Spike check: CreateSandbox replay with a caller-chosen request_id.

Sends the same request twice, then the same request_id with a different
payload, and prints what the gateway does each time. The sandbox it creates
is left running; delete it by the printed name afterwards.
"""
import sys
import uuid

import grpc

import datamodel_pb2 as dm
import openshell_pb2 as api
import openshell_pb2_grpc as api_grpc

target, certs = sys.argv[1], sys.argv[2]
read = lambda name: open(f"{certs}/{name}", "rb").read()
channel = grpc.secure_channel(
    target,
    grpc.ssl_channel_credentials(read("ca.crt"), read("tls.key"), read("tls.crt")),
    options=[("grpc.ssl_target_name_override", "localhost")],
)
stub = api_grpc.OpenShellStub(channel)
request_id = str(uuid.uuid4())
# A fresh name per invocation, so a sandbox left by an earlier run cannot turn
# the first create into a name conflict or be counted as this run's.
name = "idem-" + request_id[:8]
# Printed first, so the name is known even if a later call or the
# port-forward fails. It is only a candidate until the first create succeeds:
# the sandbox's command ends with the request ID, which is how to tell this
# run's sandbox from another that happens to hold the name.
print("candidate sandbox name:", name, flush=True)
print("request ID, the last argument of this run's sandbox command:", request_id, flush=True)


def request(seconds):
    return api.CreateSandboxRequest(
        workspace_scope=dm.WorkspaceSelector(workspace="default"),
        name=name,
        request_id=request_id,
        spec=api.SandboxSpec(
            template=api.SandboxTemplate(image="agent-runtime-agent:local"),
            command=["/usr/local/bin/python3.12", "-c", f"import time; time.sleep({seconds})",
                     request_id],
        ),
    )


outcomes = []  # ("OK", sandbox id) or (status code name, "")
for label, body in (("first", request(60)), ("identical retry", request(60)),
                    ("same id, different payload", request(61))):
    try:
        sandbox = stub.CreateSandbox(body, timeout=60).sandbox
        print(label, "-> OK id", sandbox.metadata.id)
        outcomes.append(("OK", sandbox.metadata.id))
    except grpc.RpcError as error:
        print(label, "->", error.code().name, error.details()[:160])
        outcomes.append((error.code().name, ""))
    if len(outcomes) == 1:
        if outcomes[0][0] == "OK" and outcomes[0][1]:
            print(f"created sandbox {name}; it is left running, delete it afterwards", flush=True)
        else:
            # Nothing was confirmed as created, so nothing is named for
            # deletion: a sandbox under this name may be someone else's.
            sys.exit(f"replay check failed: the first create was not confirmed. If a sandbox "
                     f"named {name} exists, delete it only if its command ends with the "
                     f"request ID above; otherwise leave it alone.")
# The list is paged, 100 at a time by default; every page is counted, or a
# duplicate on a later page would be missed.
count, page_token = 0, ""
while True:
    page = stub.ListSandboxes(api.ListSandboxesRequest(
        workspace_scope=dm.WorkspaceSelector(workspace="default"),
        page_token=page_token), timeout=30)
    count += sum(s.metadata.name == name for s in page.sandboxes)
    page_token = page.next_page_token
    if not page_token:
        break
print(f"sandboxes named {name}:", count)

# The behaviour the spike measured. Anything else exits non-zero, so a rerun
# shows a regression without anyone reading the lines above.
first, retry, changed = outcomes
problems = []
if retry != first:
    problems.append("the identical retry did not return the first sandbox's ID")
if changed[0] != "FAILED_PRECONDITION":
    problems.append("the changed payload was not refused with FAILED_PRECONDITION")
if count != 1:
    problems.append(f"{count} sandboxes carry this run's name, expected 1")
if problems:
    sys.exit("replay check failed: " + "; ".join(problems))
print("replay check passed")
