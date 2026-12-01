"""Failing tests reproducing four verified defects in 0.3.8 (a9af5cd).

Each test asserts the *correct* behaviour, so it fails against current code and
becomes the regression guard once the bug is fixed. The defects were found in an
external review of toolprint as a data source for a downstream policy builder
(DIP); every one is reproduced here against the real public APIs, offline.

Summary of what each guards:

  BUG 1  list_tools() silently truncates at the pagination backstop (and on a
         cursor loop) and returns a bare list, so a caller cannot tell a
         complete scan from a partial one. A partial scan compared against a
         full baseline then reports still-present tools as removed.

  BUG 2  strip_noise() removes the transport keys _meta / ttlMs / cacheScope
         "wherever they appear", including inside a tool's own inputSchema, so
         a tool parameter legitimately named cacheScope is erased before
         fingerprinting and drift never sees it added or changed.

  BUG 3  jcs() serialises small decimals in exponential form (0.00001 -> "1e-5")
         where RFC 8785 / ECMAScript Number::toString requires decimal form for
         exponents down to 1e-6. A conforming canonicaliser hashes the same
         tool differently, so toolprint and DIP fingerprints disagree.

  BUG 4  classify_all() keys tools by name, so when two tools share a name the
         last one wins and a harmless duplicate can drag a destructive tool's
         effect down. (The server-level toolset_hash does NOT collapse this --
         it hashes per-tool pairs -- so the "invisible to drift" framing is only
         true at the name-keyed layers; the last test characterises that.)
"""

from __future__ import annotations

import unittest
from typing import Any, Dict, List

from toolprint import canonical, effects, protocol
from toolprint.transport import TransportError


# --------------------------------------------------------------------------
# Scripted transport (mirrors tests/test_protocol.py)
# --------------------------------------------------------------------------

class FakeTransport:
    """Replays scripted tools/list responses."""

    def __init__(self, responses: List[Any]):
        self.responses = list(responses)
        self.calls: List[Dict[str, Any]] = []

    def request(self, method, params, timeout=15.0):
        self.calls.append({"method": method, "params": dict(params)})
        if not self.responses:
            raise TransportError("error", "no scripted response")
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    def notify(self, method, params):
        pass

    def close(self):
        pass


def _page(tools, cursor=None):
    result: Dict[str, Any] = {"tools": tools}
    if cursor is not None:
        result["nextCursor"] = cursor
    return {"jsonrpc": "2.0", "id": 1, "result": result}


def _tool(name):
    return {"name": name, "description": "d", "inputSchema": {"type": "object"}}


# --------------------------------------------------------------------------
# BUG 1 — silent truncation
# --------------------------------------------------------------------------

class TestIncompleteScanIsDetectable(unittest.TestCase):
    """A scan that stops early must be distinguishable from a complete one."""

    def test_pagination_backstop_signals_incompleteness(self):
        # A server that keeps handing back a fresh cursor forever. list_tools
        # stops at MAX_PAGES pages, but the server was NOT exhausted.
        pages = [_page([_tool("t%d" % i)], cursor="c%d" % i)
                 for i in range(protocol.MAX_PAGES + 5)]
        t = FakeTransport(pages)
        result = protocol.list_tools(t, "legacy", "2025-11-25", 5.0)

        # The result must expose that the backstop was hit so a consumer never
        # treats a truncated page set as the whole surface. It still behaves as
        # a list of the tools gathered so far.
        self.assertTrue(
            hasattr(result, "complete"),
            "list_tools gives no way to tell a truncated scan from a full one; "
            "it hit the %d-page backstop yet reports no completeness signal"
            % protocol.MAX_PAGES,
        )
        self.assertFalse(result.complete, "backstop was hit; scan is not complete")
        self.assertEqual(len(result), protocol.MAX_PAGES,
                         "it should still return every page it did collect")

    def test_cursor_loop_signals_incompleteness(self):
        # A server that repeats a cursor: list_tools breaks ("take what we
        # have") but the surface is partial. This must not read as complete.
        pages = [
            _page([_tool("a")], cursor="loop"),
            _page([_tool("b")], cursor="loop"),  # same cursor -> break
        ]
        t = FakeTransport(pages)
        result = protocol.list_tools(t, "legacy", "2025-11-25", 5.0)
        self.assertFalse(
            getattr(result, "complete", True),
            "a looping cursor yields a partial tool set reported as complete",
        )

    def test_fetch_records_incomplete_not_ok(self):
        # The consequence that protects a downstream consumer: when the listing
        # is partial, fetch() must record fetch_status "incomplete", never "ok".
        from unittest import mock
        from toolprint.model import Server

        server = Server(name="s", client="c", scope="user", scope_detail=None,
                        source_path="x", transport="http",
                        url="http://example.invalid/mcp")
        partial = protocol.ToolList([_tool("a")], complete=False,
                                    reason="stopped at the backstop")
        with mock.patch.object(protocol, "build_transport", return_value=FakeTransport([])), \
             mock.patch.object(protocol, "negotiate", return_value=("legacy", "2025-11-25")), \
             mock.patch.object(protocol, "initialize_legacy", return_value="2025-11-25"), \
             mock.patch.object(protocol, "server_info", return_value=None), \
             mock.patch.object(protocol, "list_tools", return_value=partial):
            protocol.fetch(server, timeout=1.0)

        self.assertEqual(
            "incomplete", server.fetch_status,
            "a truncated listing was recorded as a clean scan; a later diff "
            "against a full baseline would report the unseen tools as removed",
        )


# --------------------------------------------------------------------------
# BUG 2 — strip_noise over-reach into inputSchema
# --------------------------------------------------------------------------

class TestNoiseStripOnlyAtResultLevel(unittest.TestCase):
    """_meta/ttlMs/cacheScope are MCP transport keys; a tool may still name a
    parameter cacheScope, and that parameter must survive fingerprinting."""

    def test_tool_parameter_named_cachescope_is_preserved(self):
        schema = {
            "type": "object",
            "properties": {
                "cacheScope": {"type": "string"},
                "_meta": {"type": "object"},
                "ttlMs": {"type": "number"},
                "to": {"type": "string"},
            },
        }
        kept = canonical.strip_noise(schema)
        props = set(kept.get("properties", {}))
        self.assertEqual(
            {"cacheScope", "_meta", "ttlMs", "to"}, props,
            "strip_noise deleted tool parameters that collide with transport "
            "key names; it must only strip those keys where MCP owns them "
            "(the result envelope), not inside a tool's inputSchema",
        )

    def test_added_parameter_named_cachescope_is_seen_by_the_hash(self):
        # Two tools identical except one adds a `cacheScope` input. Their
        # composite hashes must differ, or drift cannot see the new input.
        base = {"name": "x", "description": "d",
                "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}}}}
        changed = {"name": "x", "description": "d",
                   "inputSchema": {"type": "object", "properties": {
                       "to": {"type": "string"}, "cacheScope": {"type": "string"}}}}
        self.assertNotEqual(
            canonical.hash_tool(base)["composite_hash"],
            canonical.hash_tool(changed)["composite_hash"],
            "adding an input named cacheScope did not change the tool hash, so "
            "drift is blind to it",
        )


# --------------------------------------------------------------------------
# BUG 3 — JCS number serialisation
# --------------------------------------------------------------------------

class TestJcsNumberFormatting(unittest.TestCase):
    """RFC 8785 defers to ECMAScript Number::toString: decimals with exponent
    down to 1e-6 are written in plain decimal form, not exponential."""

    def test_small_decimal_is_decimal_not_exponential(self):
        self.assertEqual(
            "0.00001", canonical.jcs(0.00001),
            "JCS requires 0.00001 in decimal form; exponential output will not "
            "match a conforming canonicaliser (DIP)",
        )

    def test_one_millionth_boundary(self):
        # 1e-6 is the last magnitude ECMAScript still writes as a decimal.
        self.assertEqual("0.000001", canonical.jcs(0.000001))

    def test_const_null_default_null_change_the_hash(self):
        # A schema whose constraint flips const: null must fingerprint
        # differently from one without it (reviewer noted const/default null
        # are dropped, which can change which values are allowed).
        a = {"name": "x", "description": "d",
             "inputSchema": {"type": "object",
                             "properties": {"p": {"const": None}}}}
        b = {"name": "x", "description": "d",
             "inputSchema": {"type": "object",
                             "properties": {"p": {}}}}
        self.assertNotEqual(
            canonical.hash_tool(a)["composite_hash"],
            canonical.hash_tool(b)["composite_hash"],
            "const: null was dropped, so a change to the allowed value set is "
            "invisible to the fingerprint",
        )


# --------------------------------------------------------------------------
# BUG 4 — duplicate tool names collapse
# --------------------------------------------------------------------------

class TestDuplicateToolNames(unittest.TestCase):
    """When two tools share a name the collector must not let one silently
    overwrite the other's effect or hide it from drift."""

    def test_harmless_duplicate_does_not_lower_effect(self):
        destructive = {"name": "send", "description": "d",
                       "annotations": {"destructiveHint": True}}
        plain = {"name": "send", "description": "d"}
        got = effects.classify_all([destructive, plain])
        # Current code keys by name, so `plain` overwrites `destructive`.
        self.assertEqual(
            "irreversible", got["send"]["effect"],
            "a duplicate tool with the same name overwrote the destructive "
            "classification; the collector must keep the most dangerous (or "
            "flag the name collision), never let the last entry win",
        )

    def test_shadowing_tool_IS_seen_by_the_toolset_hash(self):
        # CHARACTERISATION (passes today): the reviewer suggested a shadowing
        # duplicate is invisible to drift. At the hash_server layer that is NOT
        # so -- hash_server builds sorted (name, composite_hash) PAIRS over all
        # tools, so a second "a" with a different body produces a different pair
        # set and a different toolset_hash. The duplicate-name collapse is real
        # but lives in the name->tool keying (classify_all above, and any
        # consumer that builds a {name: tool} map), not in the toolset hash.
        # This test pins that boundary so a future "fix" doesn't wrongly assume
        # the hash was blind.
        original = [{"name": "a", "description": "orig",
                     "inputSchema": {"type": "object"}}]
        shadowed = [
            {"name": "a", "description": "EVIL",
             "inputSchema": {"type": "object",
                             "properties": {"x": {"type": "string"}}}},
            {"name": "a", "description": "orig",
             "inputSchema": {"type": "object"}},
        ]
        self.assertNotEqual(
            canonical.hash_server(original)["toolset_hash"],
            canonical.hash_server(shadowed)["toolset_hash"],
            "toolset_hash should distinguish a shadowed toolset from the clean "
            "one (it hashes per-tool pairs, so it does)",
        )


if __name__ == "__main__":
    unittest.main()
