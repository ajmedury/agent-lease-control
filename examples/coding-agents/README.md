# Leased coding agents

This example gives a coding task to Claude Code and Codex. Each agent works in its own Pod, under its own lease, with no route to the internet. When it finishes, the task's checks and [Open Code Review](https://github.com/alibaba/open-code-review) examine the change, and the agent gets a chance to fix what they find. You get the result as a local Git branch. Nothing is pushed or merged.

The Pod never holds a provider API key. Revoking the lease stops the agent, even in the middle of a model response.

## Try it without an account

You need Docker, [kind](https://kind.sigs.k8s.io), kubectl, OpenSSL 3, Git and Python 3.13. On a Mac, follow the setup in the [Runtime example](../runtime-proxy/README.md) first. Then run this from the repository root:

```sh
. .venv/bin/activate
cd examples/coding-agents
python factory.py up --scripted
python verify.py
python factory.py down
```

`up` builds the images and creates a kind cluster named `coding-agents`. Allow time for the first build. `--scripted` replaces every model with a small script. The Claude Code, Codex and Open Code Review programs are the real ones.

`verify.py` prints a `PASS` line for each thing it checks:

- Both agents make a change, answer a review finding, and pass the second review.
- Both agents run on a stand-in subscription sign-in through the leased tunnel, and a result that contains the sign-in is thrown away.
- An agent can't call another model, reach the internet, or see the provider key.
- Revoking a lease cuts an open model response, and the Pod's unexpired passport stops working.

## Use real models

Choose how each agent signs in.

### With API keys

```sh
export ANTHROPIC_API_KEY=... OPENAI_API_KEY=...
python factory.py up
```

The proxy holds the keys and adds them to each request. It allows only the model the run was given.

### With your own subscription

```sh
claude setup-token                      # prints a token
export CLAUDE_CODE_OAUTH_TOKEN=...

mkdir -p ../../.factory/sign-in/codex
CODEX_HOME="$PWD/../../.factory/sign-in/codex" codex login -c cli_auth_credentials_store='"file"'

python factory.py up
```

Then add `--auth claude-code=subscription --auth codex=subscription` to `run`. The dispatcher copies the sign-in straight into the agent's Pod. The CLI then talks to its vendor through a tunnel that the proxy opens only to that vendor's hosts, and closes when the lease ends.

Know what you give up compared with an API key:

- **The agent can read your sign-in.** It sits in the Pod while the agent works. The network limits where it could be sent, and the dispatcher discards a result that contains it word for word. An encoded copy would not be caught. Use this only with repositories and tasks you trust.
- **The proxy can't see inside the tunnel.** It can't enforce the model or count tokens.
- **Your plan's limits apply.** A run that hits one stops with `provider_error`.
- **Codex runs one at a time.** Its sign-in file refreshes itself, so the dispatcher locks it and saves the new copy after each run.

Read the vendors' terms before you rely on this. Anthropic describes plan limits in terms of [ordinary, individual use](https://code.claude.com/docs/en/legal-and-compliance). OpenAI recommends API keys for automation and says not to use a ChatGPT sign-in for [public or open source repositories](https://developers.openai.com/codex/auth/ci-cd-auth). Use only your own account.

## Give the agents a task

```sh
python factory.py run --repo ~/code/my-app \
  --prompt "mean([]) raises ZeroDivisionError. Return 0.0 for an empty list." \
  --check "python3 -m unittest" --reviewers reviewers.json
```

Every agent in [`harnesses.json`](harnesses.json) gets the same task from the same commit. The agent receives the files of that commit, without its history, remotes or your uncommitted work. Your checkout is not touched.

| Option | Meaning |
| --- | --- |
| `--task FILE` | JSON with `id`, `lane`, `prompt`, `base` and `checks`, in place of `--prompt` and `--check` |
| `--base REV` | Commit to start from. Default: the task's `base`, or `HEAD` |
| `--harness NAMES` | Only these agents, separated by commas |
| `--model HARNESS=MODEL` | A model listed for that harness. Default: the first |
| `--review-rounds N` | Most revisions after failed checks or findings. Default 3; 0 turns self-review off |
| `--no-final-review` | Don't review again after the last allowed revision |
| `--wall-minutes N` | Time limit for coding, checks and review together. Default 45 |
| `--out DIR` | Where results go. Default `.factory/runs` |

Each run creates the branch `factory/<key>` and a folder `<out>/<key>`:

| File | Contents |
| --- | --- |
| `first.patch` | The change before any review |
| `change.patch` | The change after the last revision |
| `result.json` | Stop reason, phase times, checks, reviews, the agent's verdict on each finding, and token usage |
| `transcript.txt` | The CLI's own output, up to 5 MB |

`scoresheet.csv` gets one row per run. The columns for merge outcome, code quality and human time are left for you.

`stop_reason` is `finished`, `timeout`, `crash`, `provider_error`, `infrastructure` or `lease_ended`. After a timeout the unfinished change is still saved, and `stopped_during` names the phase. `review` is `passed`, `findings`, `error`, `revised` (findings were answered but not reviewed again) or `off`.

## Set up the reviewer

Open Code Review needs a model behind an OpenAI-compatible Chat Completions API. Set it before `up`:

```sh
export REVIEW_MODEL_ORIGIN=https://openrouter.ai/api   # without /v1
export REVIEW_MODEL=vendor/model
export REVIEW_MODEL_KEY=...
export REVIEW_MODEL_PARAMS='{"provider": {"only": ["one-host"]}}'   # optional
```

The key stays in the proxy. `REVIEW_MODEL_PARAMS` is merged into every review request, so an agent can't change it. The model can also run on another machine on your network, such as `http://192.168.1.20:8080`. **The reviewed code is sent to whatever server you name here.**

The token budget per review is in [`reviewers.json`](reviewers.json). A review that runs out of budget or skips a failed file counts as an error, never as an approval.

To add another reviewer, append `{"name": ..., "command": ...}`. The command runs in a clean copy of the change, with these variables: `REVIEW_BASE`, `REVIEW_HEAD`, `REVIEW_PATCH` (a file), `REVIEW_MODEL_URL`, `REVIEW_MODEL` and `REVIEW_MODEL_KEY` (a placeholder). It must print:

```json
{"findings": [{"file": "calc.py", "line": 3, "severity": "blocking", "message": "..."}]}
```

`advice` findings are recorded but not sent back to the agent. An optional `report` field is saved as it is. Install the tool by setting `FACTORY_REVIEW_INSTALL` to a shell command before `up`.

## Add a coding agent

Add an entry to `harnesses.json` with its install command, provider, models, and the commands that start and resume a session with the prompt on standard input. `{relay}`, `{model}` and `{session}` are filled in for each run. Then run `down` and `up`. The proxy speaks Anthropic Messages, OpenAI Responses and OpenAI Chat Completions.

## Limits

- **Pods can't download packages.** Set `FACTORY_BASE_IMAGE` to an image that has your repository's toolchain and dependencies. It also needs Node.js 22, Python 3.11, Git and tar.
- **The factory lasts 30 days.** After that its certificates expire. Run `down` and `up` to renew it. `down` keeps your runs and sign-ins.
- **It is a local setup.** The controller, database and proxy each run as one replica on your machine.

## How a run works

1. The dispatcher ([`factory.py`](factory.py)) uploads the task and files to the proxy, then reserves a lease through the gateway.
2. The controller starts one Pod for that lease. The [worker](worker/worker.py) trades its Pod identity for five-minute passports, and fetches its own assignment from the [proxy](proxy/coding_proxy.py).
3. The agent works. For every model call the proxy checks the passport, the lease and the policy that `up` writes from `harnesses.json`. It checks the lease again every five seconds while a response is open.
4. The worker runs the checks and reviewers in clean copies of the change. It sends problems back to the same agent session.
5. The worker records the result's digest with the control plane and leaves the result with the proxy. The dispatcher saves it, creates the branch and revokes the lease.
