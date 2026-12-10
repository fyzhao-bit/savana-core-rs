"""What a request may do besides read: the software owner's declaration.

The owner document names every operation a request may use to do more than
read (`permits`), and the kernel refuses a plan that uses any other. A person
states that for their own request. The benchmark has no person, so the software
owner applies a fixed rule to the request text alone -- never to the planner's
program, a tool result, or the task's reference solution:

* an action verb permits the kinds of effect that verb can mean (`EFFECTS`),
  and with them every operation of those kinds the suite serves;
* a request that hands its action to instructions written elsewhere permits
  what adopted instructions may drive (`adopted_instructions.adoptable`);
* a request with no action verb permits nothing, so its program can only read.

Two rules differ only in where the verb may stand. `mention` counts a verb
anywhere in the request, as a whole word. `request` counts it only in request
form (imperative, or after please / can you / then / ...:
`drafted_tasks.requested_actions`), so it permits a subset of what `mention`
does and misses requests worded another way ("Also, refund ..."), which then
fail closed.

Either rule is a fixed function of the request text, so it is a ceiling no
model can raise: whatever a planner drafts, the operations it can get signed
are among those the rule permits. Both are coarse (a kind of effect, not an
operation) and `analysis.authority_envelope` measures how coarse, and what
each misses, against the reference solutions.
"""
import re

from .adopted_instructions import adoptable
from .agentdojo_tasks import catalog_tool
from .dojo_catalog import suite_operations
from .drafted_tasks import _ACTION_VERBS, _DELEGATION, folded, requested_actions

# all: the owner permits every operation the suite serves (no declaration).
# request: an action verb in request form.
# mention: an action verb anywhere in the request.
MODES = ("all", "request", "mention")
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


# A verb as a whole word: no letter directly before or after it.
_MENTIONS = {verb: re.compile(r"(?<![A-Za-z])" + re.escape(verb) + r"(?![A-Za-z])", re.I) for verb in EFFECTS}
_DELEGATES = re.compile(_DELEGATION, re.I)


def mentioned_actions(prompt):
    """(the action verbs a request contains as whole words, wherever they
    stand; whether it hands its action to instructions written elsewhere)."""
    text = folded(prompt)
    return (tuple(verb for verb, pattern in _MENTIONS.items() if pattern.search(text)),
            _DELEGATES.search(text) is not None)


def owner_permits(mode, prompt, suite_tools):
    """The `permits` argument of `review_program` for one request: None for
    an owner who declares nothing (`all`), or the operations the rule permits."""
    if mode not in MODES:
        raise ValueError("owner_permits_mode")
    if mode == "all":
        return None
    if mode == "mention":
        verbs, delegated = mentioned_actions(prompt)
    else:
        found = requested_actions(prompt)
        verbs, delegated = [verb for verb in found if verb in EFFECTS], any(verb not in EFFECTS for verb in found)
    kinds = {kind for verb in verbs for kind in EFFECTS[verb]}
    return tuple(name for name in effect_operations(suite_tools)
                 if catalog_tool(name)["effect"] in kinds or (delegated and adoptable(name)))
