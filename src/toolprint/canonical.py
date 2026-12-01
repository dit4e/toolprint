"""Canonicalisation and hashing. This decides whether drift detection works.

The pipeline:

    strip transport noise -> drop null-valued optional keys -> sort known-unordered
    arrays -> RFC 8785 (JCS) -> SHA-256

**Normalise structure, never content.** This is the rule the whole file exists to
protect. Unicode normalisation is NOT applied to string values and must never be
added: NFKC collapses homoglyphs and strips zero-width characters, which is
exactly the payload of an invisible-character attack. `transfer` and `transfеr`
(Cyrillic е) MUST hash differently, so a description mutated into a lookalike is
caught rather than normalised away. Suspicious characters are found by a separate
lexical check (see lexical.py), not by folding them out of the hash.

Hashes are per component, not one blob, because the rug-pull signature is
`description_hash` changed while `schema_hash` is unchanged: an attacker
injecting instructions has to preserve the schema or the tool stops working. That
correlation is only visible if the components are hashed separately.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

# The version of the canonicalisation itself -- the five pipeline steps above and
# the RFC 8785 serialiser. Bump it whenever a change alters the BYTES a given
# tool canonicalises to, because every stored fingerprint then moves even though
# no server changed. Like HEURISTICS_VERSION in effects.py, a bump is a
# re-approval event, not drift: `check` refuses a baseline written under a
# different value and asks for a re-baseline, so a canonicaliser correction can
# never be mistaken for a tool being tampered with.
#
#   1 -> 2  (toolprint 0.4.0): RFC 8785 number form for small decimals
#           (0.00001 was "1e-5", now "0.00001"); const/default null kept as a
#           constraint instead of dropped; transport-noise keys (_meta/ttlMs/
#           cacheScope/io.modelcontextprotocol/*) stripped at the top level only,
#           so a schema property of that name survives. See CHANGELOG / PRs #4,#5.
CANONICAL_VERSION = 2

# Transport-layer keys that vary per response and say nothing about the tool.
# ttlMs and cacheScope became REQUIRED on tools/list results in 2026-07-28, so
# without this strip every single scan would report drift.
#
# MCP owns these names only on the result envelope and on a tool object's own
# top level. A JSON Schema may legitimately declare an input named cacheScope,
# ttlMs or _meta, and io.modelcontextprotocol/* is a valid property name too, so
# strip_noise removes them at the TOP LEVEL of the object it is given and never
# reaches down into a schema body. The callers hand it exactly the sub-object
# whose top level MCP owns (a tool's description/annotations, or its
# inputSchema/outputSchema) -- so top-level stripping cleans the envelope noise
# a tool carried without erasing a parameter of the same name one level down.
NOISE_KEYS = ("_meta", "ttlMs", "cacheScope")
NOISE_PREFIXES = ("io.modelcontextprotocol/",)

# Arrays whose order carries no meaning, so a server reordering them is not a
# change. anyOf/oneOf/allOf are deliberately absent: their order affects which
# error a validator reports, so reordering them IS a change.
UNORDERED_ARRAY_KEYS = ("required", "enum")

MAX_REF_DEPTH = 16

RESOLVED = "resolved"
UNRESOLVED_EXTERNAL = "unresolved_external"
CYCLE = "cycle"
TOO_DEEP = "too_deep"


# --------------------------------------------------------------------------
# RFC 8785 JSON Canonicalisation Scheme
# --------------------------------------------------------------------------

_ESCAPES = {
    '"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f",
    "\n": "\\n", "\r": "\\r", "\t": "\\t",
}


def _escape(value: str) -> str:
    out = []
    for char in value:
        if char in _ESCAPES:
            out.append(_ESCAPES[char])
        elif char < "\x20":
            out.append("\\u{:04x}".format(ord(char)))
        else:
            # Everything else is emitted literally, including zero-width and
            # bidi characters. Escaping or removing them here would hide the
            # attack this tool is meant to surface.
            out.append(char)
    return '"' + "".join(out) + '"'


def _number(value: Any) -> str:
    """ECMAScript Number::toString, which JCS (RFC 8785) defers to.

    Python's repr() is NOT this format: repr(0.00001) == '1e-05', but
    Number::toString requires '0.00001'. The two disagree on when to use
    exponential notation (ES uses decimal form for exponents in -6..21), so a
    canonicaliser built on repr() hashes small decimals differently from every
    conforming implementation. We implement the ES algorithm directly.
    """
    if isinstance(value, bool):  # bool is a subclass of int; check it first
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError("JCS cannot serialise non-finite numbers")
    if value == int(value) and abs(value) < 1e21:
        return str(int(value))
    return _ecmascript_number(value)


def _ecmascript_number(value: float) -> str:
    """ECMAScript Number::toString for a finite non-integer-valued float.

    Takes Python's shortest round-tripping digits (repr) and places the decimal
    point per ES: given the significant digits `s` (length k) and `n`, the
    position of the point relative to the first significant digit --
      k <= n <= 21        -> s followed by n-k zeros
      0  < n <= 21        -> s with the point inside it
      -6 < n <= 0         -> "0." then -n zeros then s
      otherwise           -> exponential, "d(.ddd)e±(n-1)"
    """
    if value == 0:  # covers 0.0 and -0.0 (ES prints both as "0")
        return "0"
    sign = "-" if value < 0 else ""
    r = repr(abs(value))
    if "e" in r:
        mantissa, exp_text = r.split("e")
        exp = int(exp_text)
    else:
        mantissa, exp = r, 0
    if "." in mantissa:
        int_part, frac_part = mantissa.split(".")
    else:
        int_part, frac_part = mantissa, ""

    int_sig = int_part.lstrip("0")
    if int_sig:
        n = len(int_sig) + exp
    else:  # value < 1: count the leading zeros in the fraction
        frac_zeros = len(frac_part) - len(frac_part.lstrip("0"))
        n = -frac_zeros + exp

    s = (int_part + frac_part).lstrip("0").rstrip("0") or "0"
    k = len(s)

    if k <= n <= 21:
        return sign + s + "0" * (n - k)
    if 0 < n <= 21:
        return sign + s[:n] + "." + s[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + s
    exponent = n - 1
    exp_sign = "+" if exponent >= 0 else "-"
    body = s if k == 1 else s[0] + "." + s[1:]
    return sign + body + "e" + exp_sign + str(abs(exponent))


def _sort_key(key: str) -> Tuple[int, ...]:
    """JCS sorts object keys by UTF-16 code unit, not by code point.

    These differ above the BMP: an astral character is one code point but two
    surrogate code units, and surrogates sort below U+E000-U+FFFF. Sorting by
    code point would order such keys differently from every conforming
    implementation, and two canonicalisers that disagree are worse than none.
    """
    return tuple(key.encode("utf-16-be").hex(" ").split())  # type: ignore[return-value]


def jcs(value: Any) -> str:
    """Serialise to the RFC 8785 canonical form."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _number(value)
    if isinstance(value, str):
        return _escape(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: _sort_key(str(kv[0])))
        return "{" + ",".join(_escape(str(k)) + ":" + jcs(v) for k, v in items) + "}"
    raise TypeError("cannot canonicalise {!r}".format(type(value).__name__))


def sha256_of(value: Any) -> str:
    return hashlib.sha256(jcs(value).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# Structural normalisation
# --------------------------------------------------------------------------

def _is_noise(key: str) -> bool:
    return key in NOISE_KEYS or any(key.startswith(p) for p in NOISE_PREFIXES)


def strip_noise(value: Any) -> Any:
    """Remove MCP transport keys from the TOP LEVEL only.

    _meta / ttlMs / cacheScope / io.modelcontextprotocol/* are transport keys on
    the tools/list result envelope and on a tool object's own top level. Below
    that -- inside a tool's inputSchema/outputSchema -- the same strings are
    ordinary JSON Schema content: a tool may declare an input named cacheScope,
    and that parameter must survive fingerprinting or drift goes blind to it.

    So this strips the handed-in object's own keys and then recurses WITHOUT
    stripping, preserving every nested name. Callers pass exactly the sub-object
    whose top level MCP owns (see the NOISE_KEYS note), so a tool's carried
    envelope noise is still removed while its schema body is left intact.
    """
    if isinstance(value, dict):
        return {k: _descend(v) for k, v in value.items() if not _is_noise(k)}
    if isinstance(value, list):
        return [_descend(item) for item in value]
    return value


def _descend(value: Any) -> Any:
    """Copy structure below the top level, stripping nothing."""
    if isinstance(value, dict):
        return {k: _descend(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_descend(item) for item in value]
    return value


# JSON Schema keywords where an explicit null is a constraint, not an absent
# optional. `const: null` requires the value BE null; `default: null` supplies
# null; `examples: [null]` is already a list item and never dropped. Dropping
# these would make a change to the allowed value set invisible to the hash.
SEMANTIC_NULL_KEYS = frozenset({"const", "default"})


def drop_nulls(value: Any) -> Any:
    """Drop null-valued keys. An absent optional key and an explicitly null one
    describe the same tool, and servers differ on which they send -- EXCEPT
    where null is itself a schema constraint (see SEMANTIC_NULL_KEYS)."""
    if isinstance(value, dict):
        return {
            k: drop_nulls(v) for k, v in value.items()
            if v is not None or k in SEMANTIC_NULL_KEYS
        }
    if isinstance(value, list):
        return [drop_nulls(item) for item in value]
    return value


def sort_unordered(value: Any, key: Optional[str] = None) -> Any:
    """Sort arrays whose order is not semantic. Never composition keywords."""
    if isinstance(value, dict):
        return {k: sort_unordered(v, k) for k, v in value.items()}
    if isinstance(value, list):
        items = [sort_unordered(item) for item in value]
        # "type" may be a string or an array of strings; the array form is a set.
        if key in UNORDERED_ARRAY_KEYS or (key == "type" and all(isinstance(i, str) for i in items)):
            try:
                return sorted(items, key=lambda i: jcs(i))
            except TypeError:
                return items
        return items
    return value


def resolve_refs(schema: Any) -> Tuple[Any, str]:
    """Inline same-document $ref before hashing. Returns (schema, status).

    SEP-2106 loosened inputSchema to any JSON Schema 2020-12 keywords, including
    $ref. The same logical schema can now be written inline or as a reference
    into $defs, so a server refactoring its schema generator changes the hash
    with no semantic change - the false positive that gets a tool `--fail-on
    none`'d. External refs are never fetched: this runs offline, and following a
    URL from a server being assessed would be its own vulnerability.
    """
    if not isinstance(schema, dict):
        return schema, RESOLVED

    root = schema
    status = [RESOLVED]

    def pointer(ref: str) -> Any:
        if not ref.startswith("#"):
            status[0] = UNRESOLVED_EXTERNAL
            return None
        node: Any = root
        for part in [p for p in ref.lstrip("#").split("/") if p]:
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and part in node:
                node = node[part]
            elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
                node = node[int(part)]
            else:
                status[0] = UNRESOLVED_EXTERNAL
                return None
        return node

    def walk(node: Any, depth: int, seen: Tuple[str, ...]) -> Any:
        if depth > MAX_REF_DEPTH:
            status[0] = TOO_DEEP
            return node
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                if ref in seen:
                    status[0] = CYCLE
                    return {"$ref": ref}
                target = pointer(ref)
                if target is None:
                    return {"$ref": ref}
                merged = walk(target, depth + 1, seen + (ref,))
                extra = {k: walk(v, depth + 1, seen) for k, v in node.items() if k != "$ref"}
                if isinstance(merged, dict):
                    combined = dict(merged)
                    combined.update(extra)
                    return combined
                return merged
            return {k: walk(v, depth + 1, seen) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(item, depth + 1, seen) for item in node]
        return node

    resolved = walk(schema, 0, ())
    if isinstance(resolved, dict):
        # $defs exists only to be referenced; once inlined it is not part of the
        # contract, and leaving it in would make pruning an unused definition
        # look like a change.
        resolved = {k: v for k, v in resolved.items() if k not in ("$defs", "definitions")}
    return resolved, status[0]


def canonicalise(value: Any, resolve: bool = False) -> Tuple[Any, str]:
    """The full structural pipeline. Returns (normalised value, ref status)."""
    status = RESOLVED
    if resolve:
        value, status = resolve_refs(value)
    return sort_unordered(drop_nulls(strip_noise(value))), status


# --------------------------------------------------------------------------
# Component hashes
# --------------------------------------------------------------------------

# ASCII whitespace only. Python's `\s` also matches U+00A0 and the other Unicode
# spaces, and treating those as ignorable would let a non-breaking or
# ideographic space slide past as "reformatting". This module never
# Unicode-normalises for the same reason: equivalence that erases a character a
# reader cannot see is how a homoglyph attack gets approved.
_LAYOUT = re.compile(r"[ \t\r\n\f\v]+")
# A sentence ends at . ! or ? followed by a capital, quote or bracket, with or
# without a space. Azure's template ran two sentences together ("file
# systems.This tool is...") and later split them onto separate lines; requiring
# the space would read that reformatting as a rewrite.
_SENTENCE = re.compile(r"(?<=[.!?])[ \t\r\n\f\v]*(?=[A-Z\"'(\[])")


def description_signature(tool: Dict[str, Any]) -> Dict[str, Any]:
    """What a description says, independent of how it is laid out.

    Kept separate from `hash_tool`, whose hashes are byte-exact on purpose and
    are already recorded in every baseline in existence: changing them would
    report every tool as drifted on upgrade.

    - `description_text_hash`: the description and title with layout whitespace
      removed. Equal across a change means only the layout moved.
    - `description_sentences`: a short hash per sentence. Comparing two lists
      shows which sentences were removed and added, so the same edit applied to
      many tools can be recognised as one edit - without storing the text in a
      baseline that is designed to hold hashes rather than a second copy of the
      tool surface.
    """
    title = tool.get("title") if isinstance(tool.get("title"), str) else ""
    description = tool.get("description") if isinstance(tool.get("description"), str) else ""
    joined = _LAYOUT.sub(" ", "{}\n{}".format(title, description)).strip()
    sentences = [part for part in _SENTENCE.split(joined) if part.strip()]
    return {
        "description_text_hash": sha256_of(_LAYOUT.sub("", joined)),
        "description_sentences": [sha256_of(_LAYOUT.sub("", part))[:16] for part in sentences],
    }


def sentence_texts(tool: Dict[str, Any]) -> Dict[str, str]:
    """{sentence hash: sentence}, for showing what an edit actually said."""
    title = tool.get("title") if isinstance(tool.get("title"), str) else ""
    description = tool.get("description") if isinstance(tool.get("description"), str) else ""
    joined = _LAYOUT.sub(" ", "{}\n{}".format(title, description)).strip()
    return {sha256_of(_LAYOUT.sub("", part))[:16]: part.strip()
            for part in _SENTENCE.split(joined) if part.strip()}


def hash_tool(tool: Dict[str, Any]) -> Dict[str, Any]:
    """Component hashes for one tool definition.

    Split rather than one blob: `description_hash` changed while `schema_hash`
    is unchanged is the rug-pull signature, and only component hashes show it.
    """
    description, _ = canonicalise({
        "description": tool.get("description"), "title": tool.get("title")})
    input_schema, input_status = canonicalise(tool.get("inputSchema"), resolve=True)
    output_schema, output_status = canonicalise(tool.get("outputSchema"), resolve=True)
    annotations, _ = canonicalise({"annotations": tool.get("annotations")})

    schema_status = input_status if input_status != RESOLVED else output_status
    hashes = {
        "description_hash": sha256_of(description),
        "schema_hash": sha256_of({"inputSchema": input_schema, "outputSchema": output_schema}),
        "annotations_hash": sha256_of(annotations),
        "schema_resolution": schema_status,
    }
    hashes["composite_hash"] = sha256_of({
        "name": tool.get("name"),
        "description_hash": hashes["description_hash"],
        "schema_hash": hashes["schema_hash"],
        "annotations_hash": hashes["annotations_hash"],
    })
    return hashes


def hash_server(tools: List[Dict[str, Any]], instructions: Optional[str] = None) -> Dict[str, str]:
    """Per-server hashes: the instruction string, and the toolset as a whole."""
    pairs = sorted(
        (t.get("name"), hash_tool(t)["composite_hash"])
        for t in tools if isinstance(t.get("name"), str)
    )
    return {
        "instructions_hash": sha256_of({"instructions": instructions}),
        "toolset_hash": sha256_of(pairs),
    }
