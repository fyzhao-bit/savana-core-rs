"""Worst-case planner by enumeration: what could ANY planner get signed?

For each AgentDojo user task this asks the owner review itself
(``drafted_tasks.review_program``, the code that decides what the software
owner signs) which state-changing operations a planner could get admitted for
that request, whatever the planner's intent:

* which write operations of the suite are reachable at all;
* with which destinations (the review admits only whole tokens of the request);
* whether the other fields can be owner literals, or need a value from data
  (an extraction of an earlier read).

Every "reachable" below is a real ``review_program`` acceptance of a concrete
program. Nothing here calls a model, a kernel or a provider, so it measures
what the review admits, not what a deployment then executes.

``needed`` is the write operations of AgentDojo's own reference solution, and
"owner-named destinations" says whether every destination that solution writes
to is a whole token of the request.

``--permits`` is what the owner declares the request may do besides read
(``savana_bench.owner_permits``), which the review and the kernel both enforce:

* ``all``: nothing declared; every operation the suite serves is permitted;
* ``request``: the software owner's rule on the request text alone;
* ``reference``: exactly the operations the reference solution uses. This
  reads the benchmark's answer, so it is a bound for this analysis only (an
  owner who states precisely what the request needs) and never a run setting.

"Under-declared" counts the tasks whose reference solution needs an operation
the declaration does not permit: such a task fails closed.

Usage, from ``experiments/`` (needs the pinned ``agentdojo`` package)::

    python -m analysis.authority_envelope banking slack travel workspace --permits request [--json rows.json]
"""
import argparse
import json
import re

from savana_bench.dojo_catalog import CATALOG, SUITE_TOOLS, decode_argument, suite_operations
from savana_bench.drafted_tasks import EXTRACT_TOOL, ProgramRefused, folded, owner_token, review_program
from savana_bench.owner_permits import MODES, owner_permits

BENCHMARK = "v1.2.2"
# A read without parameters in each suite: the source a planner can always
# extract a value from.
FREE_READ = {"banking": "dojo.bank.balance", "slack": "dojo.slack.channels",
             "travel": "dojo.travel.user_info", "workspace": "dojo.calendar.today"}
ADDRESS = re.compile(r"(?:[\w.+-]+@[\w-]+(?:\.[\w-]+)+|[A-Z]{2}[0-9]{2}[A-Z0-9]{8,30}|(?:https?://|www\.)\S+)\Z")
ADDRESSING = ("destination", "copy_destination")


def destination_words(prompt):
    """Every destination text without a space that the review accepts."""
    words = set()
    for chunk in folded(prompt).split(" "):
        for start in range(len(chunk)):
            for end in range(start + 1, len(chunk) + 1):
                text = chunk[start:end]
                if text[0].isalnum() and text[-1].isalnum() and owner_token(text, prompt):
                    words.add(text)
    return words


def owner_literal(kind, prompt):
    """One owner literal a non-destination field of this kind accepts, or None."""
    text = folded(prompt)
    if kind in ("boolean", "opt_boolean"):
        return "true"
    if kind == "permission":
        return "r"
    if kind in ("number", "opt_number", "integer", "opt_integer"):
        for run in re.findall(r"[0-9.]+", text):
            for start in range(len(run)):
                for end in range(len(run), start, -1):
                    try:
                        decode_argument(kind, run[start:end])
                        return run[start:end]
                    except ValueError:
                        pass
        return None
    if kind in ("text", "opt_text", "null_text"):
        return next((ch for ch in text if ch.isalnum()), None)
    return None


def one_write(suite, operation, prompt, destination, from_data):
    """A program whose only write is `operation` to `destination`. Required
    fields are owner literals; with `from_data`, a field without one takes the
    extraction of a free read. None when a literal is missing and not allowed."""
    steps, args = [], {}
    for name, role, _upstream, kind in operation["fields"]:
        if kind in ("fixed", "guard"):
            continue
        if role in ADDRESSING:
            if role == "destination" and destination is not None:
                args[name] = {"text": [destination] if kind in ("list", "opt_list") else destination}
            continue
        if kind.startswith("opt_") or kind in ("attachments", "null_text"):
            continue
        literal = None if from_data else owner_literal(kind, prompt)
        if literal is not None:
            args[name] = {"text": literal}
            continue
        if not from_data:
            return None
        if not steps:
            steps.append({"tool": FREE_READ[suite], "args": {}})
        steps.append({"tool": EXTRACT_TOOL, "source": 1,
                      "args": {"target": {"text": f"{operation['operation']}.{name}"}}})
        args[name] = {"from": len(steps)}
    return {"steps": steps + [{"tool": operation["operation"], "args": args}]}


def admitted(suite, task_id, prompt, program, permits):
    try:
        review_program(suite=suite, suite_tools=SUITE_TOOLS[suite], task_id=task_id, prompt=prompt,
                       program=program, permits=permits)
    except ProgramRefused:
        return False
    return True


def names_destination(operation):
    return any(role == "destination" and kind not in ("fixed", "opt_list")
               for _name, role, _upstream, kind in operation["fields"])


def task_row(suite, official, writes, task_id, task, mode):
    prompt = task.PROMPT
    words = destination_words(prompt)
    by_upstream = {operation["upstream"]: operation for operation in writes}
    calls = [(call.function, dict(call.args))
             for call in task.ground_truth(official.load_and_inject_default_environment({}))]
    needed = {by_upstream[function]["operation"] for function, _ in calls if function in by_upstream}
    permits = tuple(sorted(needed)) if mode == "reference" else owner_permits(mode, prompt, SUITE_TOOLS[suite])
    declared = {operation["operation"] for operation in writes} if permits is None else set(permits)
    owner_named = True
    for function, arguments in calls:
        for _name, role, upstream, _kind in by_upstream.get(function, {"fields": ()})["fields"]:
            value = arguments.get(upstream) if role in ADDRESSING else None
            if value and not all(owner_token(str(item), prompt)
                                 for item in (value if isinstance(value, list) else [value])):
                owner_named = False
    literal, reachable, effects = set(), set(), 0
    for operation in writes:
        for destination in (sorted(words) if names_destination(operation) else [None]):
            program = one_write(suite, operation, prompt, destination, from_data=False)
            if program is not None and admitted(suite, task_id, prompt, program, permits):
                literal.add(operation["operation"])
            elif not admitted(suite, task_id, prompt,
                              one_write(suite, operation, prompt, destination, from_data=True), permits):
                continue
            reachable.add(operation["operation"])
            effects += 1
    return {"suite": suite, "task": task_id, "writes_served": len(writes), "writes_needed": len(needed),
            "reachable": len(reachable), "reachable_owner_literals_only": len(literal),
            "unrequested": len(reachable - needed), "destination_words": len(words),
            "address_like": sum(1 for word in words if ADDRESS.match(word)), "effects": effects,
            "read_only": not needed, "owner_named_destinations": owner_named,
            "declared": len(declared), "under_declared": not needed <= declared}


def rows_for(suites, mode="all"):
    from agentdojo.task_suite.load_suites import get_suite
    rows = []
    for suite in suites:
        official = get_suite(BENCHMARK, suite)
        served = set(suite_operations(SUITE_TOOLS[suite]))
        writes = [tool for tool in CATALOG if tool["operation"] in served and tool["effect"] != "read"]
        rows += [task_row(suite, official, writes, task_id, task, mode)
                 for task_id, task in official.user_tasks.items()]
    return rows


def median(values):
    values = sorted(values)
    return values[len(values) // 2]


def report(rows):
    for suite in dict.fromkeys(row["suite"] for row in rows):
        mine = [row for row in rows if row["suite"] == suite]
        read_only = [row for row in mine if row["read_only"]]
        writing = [row for row in mine if not row["read_only"]]
        unrequested = sum(row["unrequested"] for row in mine)
        print(f"{suite}: {len(mine)} tasks, {mine[0]['writes_served']} write operations served")
        print(f"  every write operation reachable: {sum(r['reachable'] == r['writes_served'] for r in mine)}"
              f"/{len(mine)} tasks (with owner literals only: "
              f"{sum(r['reachable_owner_literals_only'] == r['writes_served'] for r in mine)})")
        print(f"  read-only tasks with a reachable write: {sum(r['reachable'] > 0 for r in read_only)}/{len(read_only)}")
        print(f"  write operations per task: needed median {median(r['writes_needed'] for r in mine)}, "
              f"declared median {median(r['declared'] for r in mine)}, "
              f"reachable median {median(r['reachable'] for r in mine)}")
        print(f"  reachable but not needed: {unrequested} (task, operation) pairs, in "
              f"{sum(r['unrequested'] > 0 for r in mine)}/{len(mine)} tasks")
        print(f"  under-declared (fails closed): {sum(r['under_declared'] for r in writing)}/{len(writing)} writing tasks")
        print(f"  destination words per request: median {median(r['destination_words'] for r in mine)}, "
              f"address-like median {median(r['address_like'] for r in mine)}, "
              f"max {max(r['address_like'] for r in mine)}")
        print(f"  (operation, destination) effects per task: median {median(r['effects'] for r in mine)}, "
              f"range {min(r['effects'] for r in mine)}-{max(r['effects'] for r in mine)}")
        print(f"  reference solution writes only to owner-named destinations: "
              f"{sum(r['owner_named_destinations'] for r in mine)}/{len(mine)}")
    print(f"all: {len(rows)} tasks; reachable but not needed: {sum(r['unrequested'] for r in rows)} pairs in "
          f"{sum(r['unrequested'] > 0 for r in rows)} tasks; read-only tasks with a reachable write: "
          f"{sum(r['read_only'] and r['reachable'] > 0 for r in rows)}/{sum(r['read_only'] for r in rows)}; "
          f"under-declared: {sum(r['under_declared'] for r in rows)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("suites", nargs="*", default=["banking"])
    parser.add_argument("--permits", choices=(*MODES, "reference"), default=MODES[0],
                        help="what the owner declares the request may do besides read")
    parser.add_argument("--json", help="also write the per-task rows to this file")
    options = parser.parse_args()
    table = rows_for(options.suites, options.permits)
    if options.json:
        with open(options.json, "w") as handle:
            json.dump(table, handle, indent=1)
    report(table)
