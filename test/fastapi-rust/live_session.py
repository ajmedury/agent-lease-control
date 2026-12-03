


def ingress_diagnostics(kubectl, namespace, pod, status):
    print(f"First ingress failed for {namespace}/{pod}: HTTP {status}", flush=True)
    queries = {
        "agentrun": "{.metadata.uid} {.spec.active} {.status.phase} {.status.podUid}",
        "pod": "{.metadata.uid} {.status.podIP} {.status.conditions[?(@.type=='Ready')].status}",
        "service": "{.metadata.ownerReferences[*].uid} {.spec.clusterIP} {.spec.ports[*].port}",
        "endpoints": "{.subsets[*].addresses[*].targetRef.uid}",
    }
    for kind, fields in queries.items():
        try:
            print(kind, kubectl("-n", namespace, "get", f"{kind}/{pod}", "-o", f"jsonpath={fields}"), flush=True)
        except Exception as exc:
            print(kind, type(exc).__name__, flush=True)
    try:
        print("events", kubectl("-n", namespace, "get", "events", "--field-selector", f"involvedObject.name={pod}",
                                "-o", "jsonpath={.items[*].reason}"), flush=True)
    except Exception as exc:
        print("events", type(exc).__name__, flush=True)
