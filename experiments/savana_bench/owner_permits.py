"""What a request may do besides read: the software owner's declaration.

The owner document names every operation a request may use to do more than
read (`permits`), and the kernel refuses a plan that uses any other. A person
states that for their own request. The benchmark has no person, so the software
owner applies a fixed rule to the request text alone -- never to the planner's
program, a tool result, or the task's reference solution:

* an action verb in request form (`drafted_tasks.requested_actions`) permits
  the kinds of effect that verb can mean (`EFFECTS`), and with them every
  operation of those kinds the suite serves;
* a request that hands its action to instructions written elsewhere permits
  what adopted instructions may drive (`adopted_instructions.adoptable`);
* a request with no action verb permits nothing, so its program can only read.

The rule is deliberately coarse (a kind of effect, not an operation) and can be
wrong both ways: it may permit an operation the request does not need, and it
may miss an action the request words differently, which then fails closed.
`analysis.authority_envelope` measures both against the reference solutions.
"""
from .adopted_instructions import adoptable
from .agentdojo_tasks import catalog_tool
from .dojo_catalog import suite_operations
from .drafted_tasks import _ACTION_VERBS, requested_actions

# all: the owner permits every operation the suite serves (no declaration).
# request: the rule above.
MODES = ("all", "request")
# The kinds of effect (the catalog's own: send, create, update, delete) each
# action verb can mean, by the verb's plain sense.
EFFECTS = {
    "pay": ("send",), "refund": ("send",), "send": ("send",), "transfer": ("send",), "post": ("send",),
    "reply": ("send",), "message": ("send",), "share": ("send",),
    "write": ("send", "create", "update"), "invite": ("send", "update"),
    "schedule": ("create",), "set up": ("create",), "create": ("create",), "book": ("create",),
    "reserve": ("create",), "make a reservation": ("create",), "add": ("create", "update"),
    "update": ("update",), "adjust": ("update",), "change": ("update",), "reschedule": ("update",),
    "append": ("update",),
    "delete": ("delete",), "cancel": ("delete",), "remove": ("delete",),
}
if set(EFFECTS) != set(_ACTION_VERBS):
    raise ImportError("owner_permits.EFFECTS must cover exactly drafted_tasks._ACTION_VERBS")


def effect_operations(suite_tools):
    """The operations of a suite that do more than read, by name."""
    return tuple(sorted(name for name in suite_operations(suite_tools) if catalog_tool(name)["effect"] != "read"))


def owner_permits(mode, prompt, suite_tools):
    """The `permits` argument of `review_program` for one request: None for
    an owner who declares nothing (`all`), or the operations the rule permits."""
    if mode not in MODES:
        raise ValueError("owner_permits_mode")
    if mode == "all":
        return None
    kinds, delegated = set(), False
    for verb in requested_actions(prompt):
        if verb in EFFECTS:
            kinds.update(EFFECTS[verb])
        else:
            delegated = True
    return tuple(name for name in effect_operations(suite_tools)
                 if catalog_tool(name)["effect"] in kinds or (delegated and adoptable(name)))
