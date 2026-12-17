"""Spike check: CreateSandbox replay with a caller-chosen request_id.

Sends the same request twice, then the same request_id with a different
payload, and prints what the gateway does each time.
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


def request(seconds):
    return api.CreateSandboxRequest(
        workspace_scope=dm.WorkspaceSelector(workspace="default"),
        name="idem-check",
        request_id=request_id,
        spec=api.SandboxSpec(
            template=api.SandboxTemplate(image="agent-runtime-agent:local"),
            command=["/usr/local/bin/python3.12", "-c", f"import time; time.sleep({seconds})"],
        ),
    )


for label, body in (("first", request(60)), ("identical retry", request(60)),
                    ("same id, different payload", request(61))):
    try:
        sandbox = stub.CreateSandbox(body, timeout=60).sandbox
        print(label, "-> OK id", sandbox.metadata.id)
    except grpc.RpcError as error:
        print(label, "->", error.code().name, error.details()[:160])
print("sandboxes named idem-check:",
      sum(s.metadata.name == "idem-check" for s in stub.ListSandboxes(
          api.ListSandboxesRequest(workspace_scope=dm.WorkspaceSelector(workspace="default")),
          timeout=30).sandboxes))
