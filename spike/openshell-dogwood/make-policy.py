"""Write a sandbox policy that attaches the Dogwood middleware for one agent."""
import sys, yaml
base, source, agent, out = sys.argv[1:5]
policy = {"version": 1, **yaml.safe_load(open(base))}
host = policy["network_policies"]["tool_broker"]["endpoints"][0]["host"]
policy["network_middlewares"] = {"dogwood": {
    "middleware": "dogwood",
    "endpoints": {"include": [host]},
    "config": {"agent": agent, "source": open(source).read(), "chat_max_tokens": 128},
}}
yaml.safe_dump(policy, open(out, "w"), sort_keys=False)
