"""Spike workload: one LiteLLM call wrapped in an OpenTelemetry span.

The exporter takes its endpoint from the environment OpenShell sets when the
agent trace relay is on. The key in LITELLM_API_KEY is OpenShell's placeholder.
"""
import json
import os
from urllib.request import Request, urlopen

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor

# Stop before any request if the key is not OpenShell's placeholder: a real
# key here would mean credential isolation failed, and a trace made with it
# would say nothing about the supervisor's substitution.
if not os.environ.get("LITELLM_API_KEY", "").startswith("openshell:resolve:env:"):
    raise SystemExit("LITELLM_API_KEY is not an OpenShell placeholder")

MOCK_REPLY = "The mean is 4.0."  # the mock_response in litellm.yaml

print("OTEL endpoint from env:", os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"))
provider = TracerProvider(resource=Resource.create({
    "service.name": "spike-worker",
    "openshell.sandbox.id": "spoofed-by-agent",
}))
provider.add_span_processor(SimpleSpanProcessor(OTLPSpanExporter()))
trace.set_tracer_provider(provider)
tracer = trace.get_tracer("spike")

with tracer.start_as_current_span("chat local-mock") as span:
    span.set_attribute("gen_ai.operation.name", "chat")
    span.set_attribute("gen_ai.request.model", "local-mock")
    request = Request(
        "http://litellm.litellm.svc.cluster.local:4000/v1/chat/completions",
        data=json.dumps({"model": "local-mock", "messages": [
            {"role": "user", "content": "mean of 2, 4, 6?"}]}).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + os.environ["LITELLM_API_KEY"]})
    with urlopen(request, timeout=20) as response:
        body = json.load(response)
    usage = body.get("usage") or {}
    # Only what the reply reports: a missing count must not look like zero.
    for attribute, field in (("gen_ai.usage.input_tokens", "prompt_tokens"),
                             ("gen_ai.usage.output_tokens", "completion_tokens")):
        if type(usage.get(field)) is int:  # not bool
            span.set_attribute(attribute, usage[field])
    # The reply text is not printed: it comes from a service that has seen
    # the real key, and only whether it is the mock reply matters here.
    reply = body["choices"][0]["message"]["content"]
    print("RESULT", response.status, "mock reply" if reply == MOCK_REPLY else "other reply")
    print("TRACE", format(span.get_span_context().trace_id, "032x"))
provider.shutdown()
