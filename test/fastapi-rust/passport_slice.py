from config import NAMESPACE, TENANT


POLICY_BROKERS = {
    "standalone-broker": (TENANT, "broker", True),
    "wrong-tenant-broker": ("another", "broker", True),
    "wrong-audience-broker": (TENANT, "broker", False),
    "wrong-role-broker": (TENANT, "launcher", True),
}


def configure_standalone(lifecycle, gateway, root):
    lifecycle["standalone"] = {"bundles": {"approved": {"broker_key": "tools", "broker_version": 1,
                                                        "sandbox_key": "standalone", "sandbox_version": 1}}}
    lifecycle["policy_validators"]["openshell"] = str(root / "validate-policy")
    gateway["standalone_enabled"] = True
    for name, (tenant, role, matching_audience) in POLICY_BROKERS.items():
        gateway["identities"].append({
            "name": name, "tenants": [tenant], "roles": [role], "token_file": str(root / name),
            "grant_audience": gateway["audience"] if matching_audience else "urn:fixture:wrong"
        })
    for identity in gateway["identities"]:
        if identity["name"] == "fixture-manager":
            identity["roles"] += ["launcher", "operator", "broker"]
            identity["grant_audience"] = gateway["audience"]
        elif identity["name"] == "other":
            identity["roles"] += ["launcher"]
