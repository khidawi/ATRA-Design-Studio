# astra-runtime

Report what an AI agent does while it runs to an ASTRA platform, so every tool call, handoff, MCP connection and data access is compared
with the agent's ratified contract as it happens. Anything outside the contract becomes a finding and a runtime drift item for compliance.

Standard library only. Python 3.8+.

```bash
pip install ./sdk/python          # from the repository; add [openai-agents] or [langchain] for those adapters' dependencies
```

## 1. Get a key

An administrator opens **Users → API keys** and creates a key with the **Collector** role (one per agent or team). A collector can
only send events and read the contract summary of the agent it reports for: it cannot read anything else and cannot sign anything off.
The key is shown once.

## 2. Report

```python
import os
import astra_runtime as astra

astra.init(url="https://astra.example.com", api_key=os.environ["ASTRA_KEY"], agent="refund-agent")
print(astra.check())                       # {'ok': True, 'key': 'API key: ...', 'role': 'collector'}

astra.tool_call("stripe.refunds.create", write=True)
astra.delegation("notification-agent")
astra.mcp_connect("mcp://orders", signed=True)
astra.data_access("order-store")
astra.memory_write("long_term")

@astra.tool("lookup_order")               # report every call of a function (sync or async)
def lookup_order(order_id): ...
```

Configuration can come from the environment: `ASTRA_URL`, `ASTRA_KEY`, `ASTRA_AGENT`.
The first time an agent the platform has never heard of reports, it is registered **unowned, origin "discovered"** (it counts against
ASI10 until someone owns it). Pass `discover=False` to turn that off.

### Frameworks

```python
# OpenAI Agents SDK: tool calls, handoffs and MCP connections from its own tracing (tested against openai-agents 0.23)
from astra_runtime.adapters.openai_agents import install
install()                                  # add_trace_processor; install(replace=True) sends traces only to ASTRA

# LangChain / LangGraph: tool calls and retrievers through callbacks
from astra_runtime.adapters.langchain import handler
graph.invoke(inputs, config={"callbacks": [handler()]})
```

For an agent framework with no adapter, call `astra.tool_call(...)` where it runs a tool, or use the `@astra.tool` decorator. A process that
hosts several agents can report for each with `with client.as_agent("name"):`.

## What it sends, and what it never does

* **Names only.** The kind of event and one name (a tool, a server, an agent, a store), a timestamp and, where you give it, `write`/`signed`/`scope`.
  Never arguments, results, prompts or data.
* **Never raises into your agent and never blocks it.** Events go on a bounded in-memory queue (5,000; the oldest are dropped and counted in
  `client.dropped`) and a background thread sends batches of up to 50, retrying with back-off, honouring `Retry-After`. A refused key
  disables reporting with one warning. A heartbeat every 30 s keeps a quiet agent showing as live.
* **No dependencies.** `urllib` and `threading`, nothing to conflict with your agent's own packages.
* **Flushes at exit.** `astra.flush()` forces it; `client.close()` flushes and stops the thread.

## Enforcement (optional, off by default)

```python
astra.init(url=..., api_key=..., agent="refund-agent", enforce=True)

@astra.tool("shell.exec")
def shell(cmd): ...                        # raises astra_runtime.AstraBlocked if the active contract does not allow it
```

An enforcing client fetches a summary of what the contract allows (cached 60 s) and refuses a decorated tool call before it runs. With a signed
contract it also refuses a value outside the tool's limits, a limited value that is missing or not a number, a tool that must not come right after
the previous one, a call over the tool's rate limit (counted within this process), a tool that may only suggest, and every tool when the signed contract is revoked or expired.

```python
@astra.tool("refunds.create", write=True, values={"amount": "value_gbp"})   # values: only when the argument's name differs from the limit's
def refund(order_id, value_gbp): ...

with astra.client().run():          # one task: order rules look only at the calls inside it
    ...
```

If the agent has no contract, or the platform cannot be reached and nothing is cached, tools declared `write=True` are **refused** and the others
allowed; pass `strict=True` to refuse all of them. A contract already fetched keeps being used while the platform is away.
Enforcement only covers calls you wrap; the OpenAI Agents SDK adapter observes and cannot stop a call already in progress, so wrap the tool function too.

## What you see in ASTRA

**Live runtime**: which agents are live, silent or never seen; events and divergences in the last hour; a live feed with a verdict on each event;
and, for agents with a contract, the tools the contract allows but that were never used in 30 days (a least-privilege hint).
A divergence is a **finding** (the same open finding is not raised again within ten minutes), and a new capability (a tool, MCP server, delegation, data
store or long-term memory) is also a **runtime drift item**: the ratified design plus what was observed, for compliance to approve (a new contract that includes
it) or decline (it keeps raising findings; a declined observation never opens another item).

## Not included yet

Other languages (a TypeScript and a Java SDK would follow the same wire format: `POST /api/runtime/events`), an OpenTelemetry exporter, blocking at the
network level, and an adapter for CrewAI. The wire format is plain JSON, so any language can report today:

```bash
curl -X POST "$ASTRA/api/runtime/events" -H "Authorization: Bearer $ASTRA_KEY" -H "Content-Type: application/json" \
  -d '{"agent": "refund-agent", "events": [{"type": "tool_call", "name": "stripe.refunds.create", "write": true}]}'
```

Event types: `tool_call`, `delegation`, `mcp_connect`, `memory_write`, `data_access`, `heartbeat`; up to 200 events per call, 1,200 events a minute per key.

## Tests

`python -m unittest discover -s tests` runs the SDK against a local server that behaves like the platform (delivery, retry order, 401/429 handling,
bounded queue, enforcement, async decorator, multi-agent batching, the OpenAI adapter's span handling).

## Try it

`examples/refund-agent.yaml` is an agent definition and `examples/demo_agent.py` is a pretend agent that reports to ASTRA (no model, no real payments):

1. In ASTRA, **Add agent → Register an existing agent**, load `refund-agent.yaml`, and create the design. Open it, sign off the DPIA in the compliance panel as a compliance user, and **Ratify**.
2. On **Users → API keys**, create a **Collector** key.
3. Run it:
   ```bash
   export ASTRA_URL=http://localhost:5173 ASTRA_KEY=astra_...
   python sdk/python/examples/demo_agent.py              # reports everything
   python sdk/python/examples/demo_agent.py --enforce    # also refuses the shell call
   ```
4. Open **Live runtime** (the agent goes live, with a feed of nine events), **Findings** (four: a shell tool, an unsigned MCP server, an undeclared handoff and a long-term memory write)
   and **Drift review** (one runtime item listing those four capabilities, for compliance to approve or decline).

With `--enforce`, the wrapped shell tool is refused before it runs, and the attempt is still reported. Only `@astra.tool` functions are refused: delegations, server connections and memory writes are reported, not blocked.

## Watching a model in production

For an AI model (not an agent) use `ModelMonitor`: it sends what the model was given and what it answered to a production monitor created on the model's **Runtime** page in ASTRA.

```python
from astra_runtime import ModelMonitor

mon = ModelMonitor("credit-model")           # ASTRA_URL and ASTRA_KEY (a collector key) from the environment

mon.log(inputs={"age": 41, "plan": "gold"}, output="approve", confidence=0.82, latency_ms=41, segments={"gender": "F"})

@mon.track(inputs=lambda applicant: {"age": applicant.age}, output=lambda r: r.decision, confidence=lambda r: r.score)
def predict(applicant): ...                   # logs every call with its latency; an exception is logged as an error, then re-raised
```

It behaves like the runtime client: it never raises into your code, never blocks it (a bounded queue and a background thread, batches of 200, Retry-After honoured) and uses only the standard library. Pass `sample=0.1` to send a random tenth of very high traffic: drift shows up in a sample just as well. `label=` is the true answer when you already know it (accuracy is then judged); `flags={"refusal": True}` counts events your code defines. ASTRA keeps statistics, never the records: send only the fields the monitor's schema declares.

### Try it: two demo models

`examples/demo_models.py` is a credit-approval model and a simulated third-party LLM that you can plug into a monitor and watch drift, a fairness breach, a provider swapping the model, personal data going out and staff rubber-stamping. Read the header of the file for the four commands (`credit --phase normal`, `credit --phase drift`, `llm --phase normal`, `llm --phase drift`); `--show-record` prints the example record to paste into *Connect production data*.

`examples/demo_lamad.py` is the same exercise for a metering company (Lamad LLC): a virtual multiphase flow meter that estimates a well's oil rate for allocation, and a metering-system health classifier. Its `drift` phase has a failing pressure transducer, water breakthrough and allocation analysts who stop checking. It is illustrative, built from what the company says publicly, not from its real models.

`examples/demo_helix.py` runs the same exercise for the Helix Logistics example (`examples/company-helix-logistics.json`): an agent with a ratified contract (default `customs-agent`) that first behaves inside its contract and then steps outside it, and the `demand-forecast-model` that first behaves normally and then drifts. It reads what the agent's contract allows, so it works with whatever contract was ratified. Read the header of the file for the commands.


## Reaching ASTRA safely

The SDK sends the API key and the events only over `https` (plain `http` is accepted to this machine only, for development; anywhere else it switches itself off and says why, unless `ASTRA_ALLOW_INSECURE=1`). It always verifies the server's certificate and host name, with TLS 1.2 or later. Set `ASTRA_CA_BUNDLE` to a certificate file to trust a private authority, and `ASTRA_CLIENT_CERT` and `ASTRA_CLIENT_KEY` to present a client certificate when ASTRA requires one for data sent in (mutual TLS).
