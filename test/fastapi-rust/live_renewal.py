import json
from pathlib import Path
from config import DOMAIN, NAMESPACE, PROFILE, SANDBOX, TENANT
from renewal_slice import configure as configure_keys


def configure(directory, lifecycle, gateway, kube):
    configure_keys(directory, lifecycle, gateway, runtime_directory=Path("/etc/pilot"))
    lifecycle["renewal"].update(ttl_seconds=180, renew_before_seconds=160)
    kube("patch", "deployment/acp-rust-pilot", "--type=json", "-p", json.dumps([{
        "op": "add", "path": "/spec/template/spec/volumes/1/secret/items/-",
        "value": {"key": "renewal.der", "path": "renewal.der"},
    }]))
    kube("apply", "-f", "-", payload=json.dumps({"apiVersion":"v1","kind":"List","items":[
        {"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"renewal-fixture"},
         "rules":[
             {"apiGroups":[""],"resources":["serviceaccounts/token"],"resourceNames":["leased-worker"],"verbs":["create"]},
             {"apiGroups":[""],"resources":["secrets"],"verbs":["patch"]},
         ]},
        {"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"renewal-fixture"},
         "subjects":[{"kind":"ServiceAccount","name":"acp-rust-pilot","namespace":NAMESPACE}],
         "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"renewal-fixture"}},
    ]}))
