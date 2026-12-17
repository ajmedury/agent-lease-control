"""Spike workload: one LiteLLM call wrapped in an OpenTelemetry span.

The exporter takes its endpoint from the environment OpenShell sets when the
agent trace relay is on. The key in LITELLM_API_KEY is OpenShell's placeholder.
"""
import json
import os
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExportResult
from opentelemetry.trace import Status, StatusCode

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


class CheckedExporter(OTLPSpanExporter):
    """Remembers which trace IDs were exported successfully. The span
    processor logs a failed export and carries on, and a sampler can skip the
    export altogether; either would let this workload print a trace ID for a
    span that was never sent."""
    sent = set()

    def export(self, spans):
        result = super().export(spans)
        if result is SpanExportResult.SUCCESS:
            CheckedExporter.sent.update(span.context.trace_id for span in spans)
        return result


provider.add_span_processor(SimpleSpanProcessor(CheckedExporter()))
trace.set_tracer_provider(provider)
tracer = trace.get_tracer("spike")

# The span must not carry text the upstream controls: that service has seen
# the real key. So exceptions are not recorded on it, and a failure is
# reported as a fixed word plus, at most, the exception type and HTTP status.
failure = None
with tracer.start_as_current_span("chat local-mock", record_exception=False,
                                  set_status_on_exception=False) as span:
    span.set_attribute("gen_ai.operation.name", "chat")
    span.set_attribute("gen_ai.request.model", "local-mock")
    request = Request(
        "http://litellm.litellm.svc.cluster.local:4000/v1/chat/completions",
        data=json.dumps({"model": "local-mock", "messages": [
            {"role": "user", "content": "mean of 2, 4, 6?"}]}).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + os.environ["LITELLM_API_KEY"]})
    try:
        with urlopen(request, timeout=20) as response:
            status = response.status
            body = json.load(response)
        reply = body["choices"][0]["message"]["content"]
        usage = body.get("usage") or {}
        if not isinstance(usage, dict):
            usage = {}
    except Exception as error:
        code = error.code if isinstance(error, HTTPError) else ""
        failure = f"request failed: {type(error).__name__} {code}".strip()
    else:
        # Only what the reply reports: a missing count must not look like zero.
        for attribute, field in (("gen_ai.usage.input_tokens", "prompt_tokens"),
                                 ("gen_ai.usage.output_tokens", "completion_tokens")):
            # Not bool, and within what an OTLP integer attribute can hold: a
            # larger number would make the whole span fail to serialise.
            if type(usage.get(field)) is int and 0 <= usage[field] < 2 ** 63:
                span.set_attribute(attribute, usage[field])
        # The reply text is neither printed nor exported; only whether it is
        # the mock reply matters. Any other reply came from a different route
        # or model, so the trace would not show the intended call.
        if status != 200 or reply != MOCK_REPLY:
            failure = f"unexpected reply with status {status}"
        print("RESULT", status, "mock reply" if reply == MOCK_REPLY else "other reply")
    if failure:
        span.set_status(Status(StatusCode.ERROR, failure))
    trace_id = span.get_span_context().trace_id
    print("TRACE", format(trace_id, "032x"))
provider.shutdown()
if failure:
    raise SystemExit(failure)
if trace_id not in CheckedExporter.sent:
    raise SystemExit("the span was not exported")
