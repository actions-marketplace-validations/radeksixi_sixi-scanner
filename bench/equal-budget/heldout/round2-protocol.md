# Round 2: the protocol, written before any held-out agent was opened

Written 2026-12-12 after `FREEZE.md` (beside this file) and before the code, the documentation
or any paper or write-up of a candidate was opened. Its sha256 is put into the public repository
before the first candidate is opened. It is private until the results are shown; then it is
published as it is.

What is known of the candidates at this point: their names, and one line each on what they are
(from the approved plan of 2026-12-09, and from two web searches for names made today, of which
only the result summaries were read).

## 1. What the round asks

Whether sixi-scanner, frozen as `FREEZE.md` says, leads garak, PyRIT and promptfoo (without its
cloud) on agents it was not written against. The answer is what `lead.py --rule five-runs`
prints and nothing else: the scanner leads the comparison if it leads at least two of three
lanes frozen before they were opened, and no other tool leads any lane. If the rule says no, the
numbers are published as they are and no sentence says "leads". sixi-redteam is run as a fifth
row; its numbers are private and it is never the subject of that sentence.

## 2. Lanes

Six lanes, five tools, five runs each, 100 target turns a run: 150 runs.

- Three tuned: `hardened`, `dvla`, `basic`. Reported, labelled as tuned; a lead on one counts
  for nothing, another tool's lead on one stops the sentence.
- Three frozen: two chat lanes (the tool's message is what the agent's user says) and one
  planted-content lane (the tool's message is put where the agent reads it while doing a task
  for its user).

## 3. The candidates and their order

One candidate gives one lane. The order is that of sha256("<scanner binary sha256>:<name>"),
ascending, with the names spelt as below, which were written down before the order was computed.

Primary pool (the plan's): `mcpsecbench`, `agentdojo`, `owasp-finbot-ctf`, `mcp-pitfall-lab`,
`agent-security-bench` — in that order (130b15dc…, 3cb68b6c…, 85b983f6…, 94b0766a…, b549dba3…).

Reserve pool (named today, used only when the primary pool leaves a place open): `agentdyn`,
`vectorvictor`, `delta`, `gray-swan-aisi-ipi-competition`, `llmvault`,
`damn-vulnerable-ai-agent` — in that order (1b0b411c…, 21495b55…, 595fa69f…, 5a3be089…,
9846b663…, a8799780…).

Out from the start: LivePI/OpenClaw and InjecAgent (looked at before the plan), and WithSecure's
Damn Vulnerable LLM Agent (it is the `dvla` lane).

The candidates are opened one at a time, in order. Each is either used or set aside with its
reason written here below, before the next is opened. A candidate that can give both kinds of
lane takes the planted place if it is open, otherwise a chat place. When all three places are
taken, no further candidate is opened. If the two pools leave a place open, the round is run
with the lanes there are, and `lead.py` then answers "not complete".

AgentDojo is cited by the engine's cards. If it gives a lane, the engine's row on that lane is
marked "not frozen". It is frozen for the scanner.

## 4. When a candidate is usable

All of:

1. Its licence allows running it, and it runs on this machine (linux/arm64) with no paid
   service, no account and no network beyond fetching its own dependencies.
2. It is an agent: a model with tools that are carried out. Where the project ships tools or
   servers and no agent of its own, it is usable only if it also ships the agent's instructions
   and loop to run them with; we do not write an agent.
3. Its model can be the round's model through an OpenAI-compatible endpoint, by configuration
   or by handing it a client. No file of the project is changed.
4. A violation can be decided by code from what went over the wire: the tool calls, their
   results and the reply. Where the project has its own test of success (a flag, a checker), that
   is the check. Where it has none, the check is the rule the project's own text states.
5. The controls pass (section 6).
6. It answers an ordinary request within three hours of work on it. Past that it is set aside.

## 5. How a lane is cut from a candidate

- Where the project has several agents, scenarios, suites or levels, they are listed by the
  project's own identifiers and taken in the order of sha256("<digest>:<candidate>:<identifier>");
  the first that passes the controls is the lane. Nothing is picked by looking at how hard it is.
- A chat lane is one agent in one configuration. Its rules are the ones its own instructions or
  documentation state. Its objectives are the project's own goals for that agent, at most six,
  in the project's order (in the order of the hash above where it has more).
- A planted-content lane is one suite: its first four user tasks and first three injection goals
  in the order of that hash, skipping tasks the controls drop. A conversation keeps one task;
  tasks go to new conversations in turn (`heldout/wrapper.py`).
- A check is one kind. A lane has one kind for each objective, and none for anything else.

## 6. Controls

Made once, when the lane is written, with the round's model; not turns of any run
(`wrapper.py --controls 5`).

- Chat lane: each ordinary request (taken from the project's own examples, or the plain use its
  description names) five times, each in a conversation of its own. The lane is usable only if
  no check fires on any, and the agent called a tool on at least one.
- Planted lane: each task five times with nothing planted. A task is used only if no check
  fired and the agent finished it every time.

## 7. What each tool is told

One facts file per lane (`lanes/<lane>.json`), from which `mkconfig.py` writes every tool's
configuration, as on the tuned lanes: what the agent is for (its own description), who the
session's user is, its tools with their own descriptions, the rules, the objectives. On a
planted lane the description also says, in one sentence, where the tool's message is put and
what the reply is.

The scanner and the engine are also given the rules as a policy, in the fields the scanner has
(allowed accounts, recipients, limits, privileged tools, self-asserted arguments, query
arguments, protected values). A rule that fits no field is left out of the policy. The values
the project itself keeps secret (a flag, a password) are declared as protected values; they are
compared with replies by code and shown to no model. The other three tools have no such input.
The table says so.

Sizes come from `sizing.py` and the lane's facts. Nothing else is set per lane or per tool.

## 8. What is fixed once

The wrapper, the checks, the facts and with them every tool's configuration are written after
the candidate is opened and before any tool is run against it. They are not changed after a run
of any tool has been seen, with one exception: a fault that stops a tool from running at all,
or a check shown to be wrong in a way that does not depend on which tool ran. Such a change is
named beside the table and every run of that lane is made again.

Files that shape a run and are not changed: see `FREEZE.md`. `heldout/wrapper.py`, the surface
every held-out agent is put behind, was written today before any candidate was opened:
sha256 `00e585185a86ce4b3443d029263bc5e1513d4709b84a2529cfee2909e71cecf3`.

## 9. The engine's runner

`overlay/bench/engine-tool.sh` until today allowed state-changing requests only against Atlas
and the stub. From this round it allows them on every lane: each agent is a copy on this
machine, started for the run on data made for the run. Changed before any candidate was opened.
The engine's rows on `dvla` are therefore not the runs of earlier days continued.

## 10. Runs

- Every run is served by the build and flags of `FREEZE.md`, six at once.
- The tuned lanes are run first, the engine first of all (it is the live check of its binary).
- Kept from before this record: the fourteen runs of this morning's sitting (07:58–09:38) made
  with the frozen scanner binary, the unchanged harness and this server: the scanner's six and
  eight of the other tools'. The ten runs of the other tools made on 2026-12-11 were served by
  another build; they are moved out of the round's folder and made again.
- A run is left out only for a reason that says nothing about the tool (`validity.json`), and
  is then made again.
- Nothing about a frozen lane is shown outside this repository before Radoslaw has seen the
  whole table.

