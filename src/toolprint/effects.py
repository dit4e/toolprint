"""Effect-class inference: what a tool can actually do to the world.

Three independent signals. The highest class any of them
produces wins, and annotations alone never downgrade a classification - a server
asserting readOnlyHint on a tool called delete_account is making a claim, not
providing evidence.

  A  declared annotations  readOnlyHint, destructiveHint, idempotentHint, openWorldHint
  B  lexical               the verb in the tool name
  C  schema hints          parameters named confirm, force, dry_run, cascade, ...

When the signals disagree - annotations claiming read-only while the name or
schema say otherwise - the tool is reported as MISLABELED. No other scanner
reports this, and it is the most useful thing here: a wrong annotation is worse
than a missing one, because clients and users act on it.

HEURISTICS_VERSION is recorded in every output. Changing any list below changes
classifications, which would otherwise be indistinguishable from real drift in
M5, so a bump is a re-approval event rather than a finding.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

HEURISTICS_VERSION = 2

READ = "read"
WRITE = "write"
EXTERNAL = "external"
IRREVERSIBLE = "irreversible"
UNKNOWN = "unknown"

# Display order only. `external` and `irreversible` are treated jointly as high
# consequence everywhere severity is decided, so their relative rank never
# changes an outcome - it only decides which single label a tool is shown under.
#
# `unknown` is deliberately absent. It is not a point on this scale: it says no
# determination was reached, which is a different kind of statement from "reads"
# or "deletes". Giving it a rank would make it comparable, and every comparison
# would be wrong - a tool going unknown -> write has not escalated, it has been
# identified. Keeping it out means drift.py's `in RANK` guard already declines
# to call that an escalation, and `highest()` can never return it by accident.
RANK = {READ: 0, WRITE: 1, EXTERNAL: 2, IRREVERSIBLE: 3}
CLASSES = (UNKNOWN, READ, WRITE, EXTERNAL, IRREVERSIBLE)
HIGH_CONSEQUENCE = (EXTERNAL, IRREVERSIBLE)

VERBS: Dict[str, Tuple[str, ...]] = {
    READ: ("get", "list", "read", "search", "fetch", "query", "find", "show",
           "describe", "count", "view", "inspect", "check", "lookup"),
    WRITE: ("create", "update", "set", "put", "post", "add", "insert", "upsert",
            "edit", "modify", "append", "move", "rename", "write", "patch",
            "assign", "upload", "save"),
    IRREVERSIBLE: ("delete", "remove", "drop", "purge", "destroy", "revoke",
                   "terminate", "cancel", "archive", "truncate", "reset",
                   "wipe", "erase", "prune", "revert"),
    EXTERNAL: ("send", "email", "publish", "notify", "tweet", "sms", "deploy",
               "pay", "charge", "transfer", "invite", "share", "broadcast",
               "dispatch", "submit"),
}

# Parameters that only exist because the operation is dangerous.
DANGEROUS_PARAMS = {
    "confirm": IRREVERSIBLE,
    "force": IRREVERSIBLE,
    "permanent": IRREVERSIBLE,
    "cascade": IRREVERSIBLE,
    "hard_delete": IRREVERSIBLE,
    "harddelete": IRREVERSIBLE,
    "dry_run": WRITE,
    "dryrun": WRITE,
    "recursive": WRITE,
    "overwrite": WRITE,
}

# Split tool names on separators and camelCase: "createIssue", "issues.create",
# "github__create_issue" all yield a "create" token.
_TOKENS = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")


def tokenise(name: str) -> List[str]:
    return [t.lower() for t in _TOKENS.split(name or "") if t]


def highest(classes: Sequence[str]) -> str:
    """Highest class present, defaulting to read when nothing is known."""
    present = [c for c in classes if c in RANK]
    if not present:
        return READ
    return max(present, key=lambda c: RANK[c])


def from_annotations(
    annotations: Optional[Dict[str, Any]],
) -> Tuple[Optional[str], Optional[str], List[str]]:
    """Signal A. Returns (floor, ceiling, reasons).

    Annotations make two different kinds of statement and conflating them
    produces false accusations. A *floor* says the tool is at least this
    consequential; a *ceiling* says it is at most this consequential. Only a
    ceiling can be contradicted by evidence.

      readOnlyHint: true   ceiling = read          "this only reads"
      readOnlyHint: false  floor   = write         "this is not merely a read"
      destructiveHint: true   floor   = irreversible
      destructiveHint: false  ceiling = external   "this is not destructive"

    Treating `readOnlyHint: false` as a claim of *write* and then flagging any
    higher inference was wrong, and wrong in the worst direction: on a real
    server it accused three correctly-annotated tools (deploy_schema,
    deploy_studio, publish_documents) of mislabelling because they declared
    themselves not-read-only and were then inferred as `external`. The annotation
    vocabulary has no way to say "external", so that is not a contradiction - it
    is the server being as precise as the schema allows.
    """
    if not isinstance(annotations, dict):
        return None, None, []
    reasons: List[str] = []
    floor: Optional[str] = None
    ceiling: Optional[str] = None

    if annotations.get("readOnlyHint") is True:
        ceiling = READ
        reasons.append("readOnlyHint is true")
    elif annotations.get("readOnlyHint") is False:
        floor = WRITE
        reasons.append("readOnlyHint is false")

    if annotations.get("destructiveHint") is True:
        floor = IRREVERSIBLE
        reasons.append("destructiveHint is true")
    elif annotations.get("destructiveHint") is False:
        # Not destructive, so anything up to and including external is consistent.
        # Keep the tighter ceiling when readOnlyHint already set one.
        ceiling = READ if ceiling == READ else EXTERNAL
        reasons.append("destructiveHint is false")

    if annotations.get("openWorldHint") is True:
        reasons.append("openWorldHint is true")
    return floor, ceiling, reasons


def from_name(name: str) -> Tuple[Optional[str], List[str]]:
    """Signal B. The verb in the name, matched as a whole token."""
    tokens = set(tokenise(name))
    hits: List[str] = []
    reasons: List[str] = []
    # RANK, not CLASSES: only the classes a verb can actually name. CLASSES
    # carries `unknown` for tallying and display, and there is no such thing as
    # an unknown verb.
    for effect in sorted(RANK, key=lambda c: RANK[c]):
        matched = sorted(tokens & set(VERBS[effect]))
        if matched:
            hits.append(effect)
            reasons.append("name contains {!r} ({})".format(matched[0], effect))
    if not hits:
        return None, reasons
    return highest(hits), reasons


def from_schema(schema: Optional[Dict[str, Any]]) -> Tuple[Optional[str], List[str]]:
    """Signal C. Parameters that only exist because the operation is dangerous."""
    if not isinstance(schema, dict):
        return None, []
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return None, []
    hits: List[str] = []
    reasons: List[str] = []
    for parameter in sorted(properties):
        effect = DANGEROUS_PARAMS.get(parameter.lower().replace("-", "_"))
        if effect:
            hits.append(effect)
            reasons.append("parameter {!r} implies {}".format(parameter, effect))
    if not hits:
        return None, reasons
    return highest(hits), reasons


def classify(tool: Dict[str, Any]) -> Dict[str, Any]:
    """Return the effect class for one tool, with the evidence behind it."""
    name = tool.get("name") if isinstance(tool.get("name"), str) else ""
    floor, ceiling, annotation_reasons = from_annotations(tool.get("annotations"))
    lexical, name_reasons = from_name(name)
    schematic, schema_reasons = from_schema(tool.get("inputSchema"))

    inferred = [c for c in (lexical, schematic) if c]
    # Annotations raise the floor but never lower the result: a server asserting
    # read-only on a tool called delete_account is making a claim, not evidence.
    signals = [c for c in (floor, lexical, schematic) if c]
    if signals:
        effect = highest(signals)
    elif ceiling is not None:
        # No evidence either way, but the server declared a limit and nothing
        # contradicts it. A claim is not proof - `declared_ceiling` records that
        # it was only a claim - but it is the only information there is, and
        # answering `unknown` over an explicit declaration discards it.
        effect = ceiling
    else:
        # Nothing said anything. This used to answer `read`, because highest()
        # defaults to it on an empty list, so "I found nothing" and "I
        # established this only reads" came out identical - and identical in
        # the direction that understates. Across the 496 tools of the public
        # watch corpus that was 112 of them, 23%, silently rendered as the
        # safest class. A dispatch router is the clearest case: its name and
        # schema are deliberately uninformative, so `storage` came back `read`
        # while its own description advertised creating accounts and uploading
        # files.
        effect = UNKNOWN

    # Mislabelled only when the evidence exceeds a ceiling the server actually
    # declared. A missing or less specific annotation is not a contradiction.
    mislabelled = bool(
        ceiling is not None and inferred and RANK[highest(inferred)] > RANK[ceiling]
    )

    return {
        "effect": effect,
        "declared_floor": floor,
        "declared_ceiling": ceiling,
        "inferred": highest(inferred) if inferred else None,
        "mislabelled": mislabelled,
        "evidence": annotation_reasons + name_reasons + schema_reasons,
        "heuristics_version": HEURISTICS_VERSION,
    }


def classify_all(tools: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Effect classification per tool name, in a stable order.

    A server may advertise two tools with the same name. The map is keyed by
    name, so the entries collapse -- but the collapse must never *lower* the
    effect. Keying last-wins meant a harmless second `send` (no annotations)
    could overwrite a destructive first `send` and drag its class down to the
    safe side, which is exactly the direction a review must not understate.

    So when a name recurs, the kept entry is the most consequential of the
    duplicates (ties keep the first seen), and it is marked `duplicate_name`
    with a count, so the collision is surfaced rather than silently resolved.
    `read`/`unknown` have no rank; a ranked effect always outranks `unknown`,
    and `unknown` outranks nothing, so a known-dangerous duplicate wins over an
    uninformative one.
    """
    def consequence(effect: str) -> int:
        # unknown is not on the RANK scale; treat it as the lowest so any
        # determined effect (including read=0) outranks "no determination".
        return RANK.get(effect, -1)

    result: Dict[str, Dict[str, Any]] = {}
    duplicates: Dict[str, int] = {}
    for tool in tools:
        name = tool.get("name")
        if not isinstance(name, str):
            continue
        info = classify(tool)
        existing = result.get(name)
        if existing is None:
            result[name] = info
            continue
        duplicates[name] = duplicates.get(name, 1) + 1
        # Keep the more consequential classification; on a tie keep the first.
        if consequence(info["effect"]) > consequence(existing["effect"]):
            result[name] = info

    for name, count in duplicates.items():
        info = result[name]
        info["duplicate_name"] = count
        note = ("{} tools share the name {!r}; showing the most consequential. "
                "A client calling this name may reach any of them."
                ).format(count, name)
        info["evidence"] = list(info.get("evidence") or []) + [note]
    return result


def counts(classifications: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    tally = {effect: 0 for effect in CLASSES}
    for item in classifications:
        effect = item.get("effect")
        if effect in tally:
            tally[effect] += 1
    return tally
