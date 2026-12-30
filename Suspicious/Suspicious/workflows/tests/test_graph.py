import time
from unittest import TestCase

from workflows.graph import decide, ready, unreached, validate

OUTPUTS = {"base.headers": {"ok": "bool"}, "base.lists": {"deny_listed": "bool", "hits": "int"}}


def check(key, **extra):
    return {"type": "check", "check": key, **extra}


def link(a, b, way=None):
    return {"from": a, "way": way or ("next" if a == "start" else "done"), "to": b}


def diamond():
    # start -> listed(decision) -yes-> a, -otherwise-> b ; a -> c, b -> c ; c -> end
    return {"subject": "mail", "blocks": {
        "start": {"type": "start"}, "lists": check("base.lists"),
        "listed": {"type": "decision", "branches": [{"way": "yes", "join": "all", "conditions": [
            {"block": "lists", "output": "deny_listed", "op": "is", "value": True}]}]},
        "a": check("base.headers"), "b": check("base.headers"), "c": check("base.headers"), "end": {"type": "end"}},
        "links": [link("start", "lists"), link("lists", "listed"), link("listed", "a", "yes"), link("listed", "b", "otherwise"),
                  link("a", "c"), link("b", "c"), link("c", "end")]}


class ReadyTests(TestCase):
    def test_start_is_ready_first(self):
        self.assertEqual(ready(diamond(), {}), ["start"])

    def test_a_join_waits_for_both_and_ignores_a_branch_not_taken(self):
        d = diamond()
        taken = {"start": "next", "lists": "done", "listed": "yes"}
        self.assertEqual(ready(d, taken), ["a"])
        self.assertEqual(unreached(d, taken), {"b"})
        self.assertEqual(ready(d, {**taken, "a": "done"}), ["c"])

    def test_a_join_waits_while_one_side_is_still_open(self):
        d = diamond()
        d["blocks"]["listed"] = {"type": "decision", "branches": []}
        d["links"] = [link("start", "a"), link("start", "b"), link("a", "c"), link("b", "c"), link("c", "end")]
        self.assertEqual(ready(d, {"start": "next", "a": "done"}), ["b"])

    def test_a_check_that_failed_can_go_to_end_while_done_goes_on(self):
        d = self.two_checks()
        d["links"] = [link("start", "a"), link("a", "b", "done"), link("a", "end", "failed"), link("b", "end")]
        self.assertEqual(ready(d, {"start": "next", "a": "failed"}), ["end"])
        self.assertEqual(unreached(d, {"start": "next", "a": "failed"}), {"b"})
        self.assertEqual(ready(d, {"start": "next", "a": "done"}), ["b"])

    def test_no_data_with_no_link_goes_to_end(self):
        d = self.two_checks()
        d["links"] = [link("start", "a"), link("a", "b", "done"), link("b", "end")]
        self.assertEqual(ready(d, {"start": "next", "a": "no_data"}), ["end"])

    def test_done_and_no_data_to_the_same_block_run_it_once_after_either(self):
        d = self.two_checks()
        d["links"] = [link("start", "a"), link("a", "b", "done"), link("a", "b", "no_data"), link("a", "end", "failed"),
                      link("b", "end")]
        for way in ("done", "no_data"):
            self.assertEqual(ready(d, {"start": "next", "a": way}), ["b"])
            self.assertEqual(unreached(d, {"start": "next", "a": way}), set())
            self.assertEqual(ready(d, {"start": "next", "a": way, "b": "done"}), ["end"])

    def two_checks(self):
        return {"subject": "mail", "blocks": {"start": {"type": "start"}, "a": check("base.headers"),
                                              "b": check("base.headers"), "end": {"type": "end"}}, "links": []}

    def test_an_unlinked_way_goes_to_end(self):
        d = diamond()
        taken = {"start": "next", "lists": "done", "listed": "yes", "a": "done", "c": "done"}
        self.assertEqual(ready(d, taken), ["end"])
        d["links"] = [x for x in d["links"] if x != link("c", "end")]
        self.assertEqual(ready(d, taken), ["end"])

    def test_end_waits_until_nothing_else_can_run(self):
        d = diamond()
        d["links"] = [x for x in d["links"] if x != link("c", "end")]
        self.assertNotIn("end", ready(d, {"start": "next", "lists": "done", "listed": "yes"}))

    def test_nothing_is_ready_once_end_is_done(self):
        d = diamond()
        taken = {"start": "next", "lists": "done", "listed": "yes", "a": "done", "c": "done", "end": "done"}
        self.assertEqual(ready(d, taken), [])

    def test_a_malformed_definition_gives_nothing(self):
        self.assertEqual(ready({"blocks": 3, "links": "x"}, {}), [])
        self.assertEqual(unreached([], {}), set())


class UnknownWayTests(TestCase):
    def test_a_way_a_check_does_not_have_counts_as_failed(self):
        d = {"blocks": {"start": {"type": "start"}, "a": check("base.headers"), "b": check("base.headers"),
                        "c": check("base.headers"), "end": {"type": "end"}},
             "links": [link("start", "a"), link("a", "b", "done"), link("a", "c", "failed"), link("b", "end"),
                       link("c", "end")]}
        for way in ("next", "nonsense", None):
            taken = {"start": "next", "a": way}
            self.assertEqual((ready(d, taken), unreached(d, taken)), (["c"], {"b"}), way)
            self.assertEqual(ready(d, {**taken, "c": way}), ["end"], way)

    def test_a_way_a_decision_does_not_have_counts_as_otherwise(self):
        d = diamond()
        taken = {"start": "next", "lists": "done", "listed": "gone"}
        self.assertEqual(ready(d, taken), ["b"])
        self.assertEqual(unreached(d, taken), {"a"})

    def test_a_taken_block_that_is_not_in_the_definition_is_skipped(self):
        d = diamond()
        taken = {"start": "next", "removed": "done"}
        self.assertEqual(ready(d, taken), ready(d, {"start": "next"}))
        self.assertEqual(unreached(d, taken), set())


class DecideTests(TestCase):
    def block(self, **cond):
        c = {"block": "lists", "output": "hits", "op": "at_least", "value": 2, **cond}
        return {"type": "decision", "branches": [{"way": "many", "join": "all", "conditions": [c]}]}

    def test_first_matching_branch_wins_else_otherwise(self):
        b = {"type": "decision", "branches": [
            {"way": "one", "join": "any", "conditions": [{"block": "x", "output": "n", "op": "is", "value": 1}]},
            {"way": "two", "join": "any", "conditions": [{"block": "x", "output": "n", "op": "at_least", "value": 1}]}]}
        self.assertEqual(decide(b, {"x": [{"n": 1}]}), "one")
        self.assertEqual(decide(b, {"x": [{"n": 5}]}), "two")
        self.assertEqual(decide(b, {"x": [{"n": 0}]}), "otherwise")

    def test_join_all_and_any(self):
        conds = [{"block": "x", "output": "a", "op": "is", "value": True}, {"block": "x", "output": "b", "op": "is", "value": True}]
        for join, expected in (("all", "otherwise"), ("any", "go")):
            b = {"type": "decision", "branches": [{"way": "go", "join": join, "conditions": conds}]}
            self.assertEqual(decide(b, {"x": [{"a": True, "b": False}]}), expected)

    def test_a_missing_output_or_block_is_false(self):
        self.assertEqual(decide(self.block(), {}), "otherwise")
        self.assertEqual(decide(self.block(), {"lists": [{}]}), "otherwise")
        self.assertEqual(decide(self.block(op="is_not", value=5), {"lists": [{}]}), "otherwise")

    def test_over_any_all_and_count(self):
        items = {"lists": [{"hits": 3}, {"hits": 1}]}
        self.assertEqual(decide(self.block(), items), "many")                          # any
        self.assertEqual(decide(self.block(over="all"), items), "otherwise")
        self.assertEqual(decide(self.block(over="all", value=1), items), "many")
        self.assertEqual(decide(self.block(over="count", output="hits", op="at_least", value=2), items), "many")
        self.assertEqual(decide(self.block(over="count", output="hits", op="at_least", value=3), items), "otherwise")
        self.assertEqual(decide(self.block(over="count", op="is", value=0), {"lists": [{"hits": 0}]}), "many")

    def test_count_is_false_when_no_item_has_the_output(self):
        for results in ({}, {"lists": []}, {"lists": [{}]}, {"lists": [{"other": 1}]}):
            for op, value in (("is", 0), ("at_most", 3), ("is_not", 5)):
                self.assertEqual(decide(self.block(over="count", op=op, value=value), results), "otherwise", (results, op))

    def test_contains_and_is_not(self):
        self.assertEqual(decide(self.block(op="contains", output="s", value="bad"), {"lists": [{"s": "a bad one"}]}), "many")
        self.assertEqual(decide(self.block(op="contains", output="s", value="bad"), {"lists": [{"s": 5}]}), "otherwise")
        self.assertEqual(decide(self.block(op="is_not", value=2), {"lists": [{"hits": 3}]}), "many")

    def test_a_wrong_type_does_not_raise(self):
        self.assertEqual(decide(self.block(), {"lists": [{"hits": "many"}]}), "otherwise")
        self.assertEqual(decide({"type": "decision", "branches": "x"}, {}), "otherwise")


class ValidateTests(TestCase):
    def problems(self, d):
        return [(p.block, p.message) for p in validate(d, OUTPUTS)]

    def only(self, d, block):
        found = self.problems(d)
        self.assertEqual(len(found), 1, found)
        self.assertEqual(found[0][0], block)
        return found[0][1]

    def chain(self, n):
        ids = [f"c{i}" for i in range(n)]
        blocks = {"start": {"type": "start"}, "end": {"type": "end"}, **{i: check("base.headers") for i in ids}}
        path = ["start", *ids, "end"]
        return {"subject": "mail", "blocks": blocks, "links": [link(a, b) for a, b in zip(path, path[1:])]}

    def test_a_good_definition_has_no_problem(self):
        self.assertEqual(self.problems(diamond()), [])

    def test_a_loop(self):
        d = self.chain(2)
        d["links"].append(link("c1", "c0"))
        self.assertIn("loop", self.only(d, "c0"))

    def test_an_unreachable_block(self):
        d = self.chain(1)
        d["blocks"]["lost"] = check("base.headers")
        self.assertIn("reach", self.only(d, "lost"))

    def test_a_later_block_in_a_condition(self):
        d = diamond()
        d["blocks"]["listed"]["branches"][0]["conditions"][0]["block"] = "c"
        self.assertIn("earlier", self.only(d, "listed"))

    def test_an_undeclared_output(self):
        d = diamond()
        d["blocks"]["listed"]["branches"][0]["conditions"][0]["output"] = "nope"
        self.assertIn("nope", self.only(d, "listed"))

    def test_61_blocks(self):
        self.assertEqual(self.problems(self.chain(58)), [])
        found = self.problems(self.chain(59))
        self.assertEqual(len(found), 1)
        self.assertIn("60", found[0][1])

    def test_start_and_end(self):
        d = self.chain(1)
        del d["blocks"]["end"]
        d["links"] = [link("start", "c0")]
        self.assertTrue(any("end" in m for _, m in self.problems(d)))
        d = self.chain(1)
        d["blocks"]["start2"] = {"type": "start"}
        d["links"].append(link("start2", "c0"))
        self.assertTrue(any("start" in m for _, m in self.problems(d)))

    def test_a_check_has_done_no_data_and_failed_only(self):
        d = self.chain(1)
        d["links"].append(link("c0", "end", "next"))
        self.assertIn("next", self.only(d, "c0"))
        for way in ("done", "no_data", "failed"):
            d = self.chain(1)
            d["links"].append(link("c0", "end", way))
            self.assertEqual(self.problems(d), [])

    def test_two_branches_with_one_way_name(self):
        d = diamond()
        d["blocks"]["listed"]["branches"].append(dict(d["blocks"]["listed"]["branches"][0]))
        self.assertIn("yes", self.only(d, "listed"))

    def test_otherwise_is_reserved_for_the_way_out_when_no_branch_holds(self):
        d = diamond()
        d["blocks"]["listed"]["branches"][0]["way"] = "otherwise"
        self.assertTrue(any("otherwise" in m for b, m in self.problems(d) if b == "listed"))

    def condition(self, output_type, **cond):
        outputs = {**OUTPUTS, "base.lists": {"x": output_type}}
        d = diamond()
        d["blocks"]["listed"]["branches"][0]["conditions"] = [{"block": "lists", "output": "x", **cond}]
        return [p.block for p in validate(d, outputs)]

    def test_a_condition_value_fits_the_output(self):
        good = [("bool", "is", True), ("bool", "is_not", False), ("int", "is", 3), ("int", "at_least", 1.5),
                ("str", "is", "a"), ("str", "contains", "a")]
        bad = [("bool", "is", 1), ("bool", "is", "true"), ("int", "is", True), ("int", "at_least", "3"),
               ("int", "is", None), ("str", "is", 3), ("str", "contains", ["a"]), ("str", "at_least", "a"),
               ("str", "at_most", 3), ("bool", "at_least", 1), ("int", "at_most", False)]
        for kind, op, value in good:
            self.assertEqual(self.condition(kind, op=op, value=value), [], (kind, op, value))
        for kind, op, value in bad:
            self.assertEqual(self.condition(kind, op=op, value=value), ["listed"], (kind, op, value))

    def test_contains_reads_text_only(self):
        for output, value in (("hits", 1), ("deny_listed", True)):
            d = diamond()
            d["blocks"]["listed"]["branches"][0]["conditions"][0].update(output=output, op="contains", value=value)
            self.assertIn("contains", self.only(d, "listed"), output)

    def test_a_condition_needs_a_value(self):
        self.assertEqual(self.condition("bool", op="is"), ["listed"])

    def test_count_compares_a_number_whatever_the_output(self):
        for kind in ("bool", "int", "str"):
            self.assertEqual(self.condition(kind, over="count", op="at_least", value=2), [], kind)
            self.assertEqual(self.condition(kind, over="count", op="is", value=0), [], kind)
            for value in (True, "2", None):
                self.assertEqual(self.condition(kind, over="count", op="is", value=value), ["listed"], (kind, value))

    def test_unhashable_values_where_a_name_belongs_never_raise(self):
        junk = (["x"], {}, {"a": 1}, [[]], None, 3, True)
        for bad in junk:
            variants = []
            for field in ("block", "output", "op", "over", "value"):
                d = diamond()
                d["blocks"]["listed"]["branches"][0]["conditions"][0][field] = bad
                variants.append(d)
            for field in ("way", "join", "conditions"):
                d = diamond()
                d["blocks"]["listed"]["branches"][0][field] = bad
                variants.append(d)
            for field in ("type", "check", "required"):
                d = diamond()
                d["blocks"]["a"][field] = bad
                variants.append(d)
            for field in ("from", "way", "to"):
                d = diamond()
                d["links"][2][field] = bad
                variants.append(d)
            d = diamond()
            d["blocks"][bad if isinstance(bad, str) else "k"] = bad
            variants.append(d)
            d = diamond()
            d["blocks"]["listed"]["branches"] = bad
            variants.append(d)
            for d in variants:
                validate(d, OUTPUTS)
                validate(d, {"base.lists": bad, bad if isinstance(bad, str) else "z": bad})
                ready(d, {"start": bad, "lists": "done"})
                ready(d, {})
                unreached(d, {"start": "next", "lists": bad})
                decide(d["blocks"]["listed"], {"lists": [{"deny_listed": True}]})
                decide(d["blocks"]["listed"], {bad if isinstance(bad, str) else "q": bad, "lists": bad})
                decide(d["blocks"]["listed"], {"lists": [bad, {"deny_listed": bad}]})

    def test_unknown_type_check_operator_way_and_join(self):
        d = self.chain(1)
        d["blocks"]["c0"] = check("base.nothing")
        self.assertIn("base.nothing", self.only(d, "c0"))
        d = self.chain(1)
        d["blocks"]["c0"] = {"type": "magic"}
        d["links"][1]["way"] = "next"
        self.assertIn("magic", self.only(d, "c0"))
        d = diamond()
        d["blocks"]["listed"]["branches"][0]["conditions"][0]["op"] = "matches"
        self.assertIn("matches", self.only(d, "listed"))
        d = self.chain(1)
        d["links"].append(link("c0", "end", "yes"))
        self.assertIn("yes", self.only(d, "c0"))

    def test_a_link_to_an_unknown_block(self):
        d = self.chain(1)
        d["links"].append(link("c0", "ghost"))
        self.assertIn("ghost", self.only(d, "c0"))

    def test_malformed_definitions_report_and_never_raise(self):
        for bad in (None, [], "x", {}, {"blocks": []}, {"blocks": {"a": 3}, "links": 5},
                    {"blocks": {"start": {"type": "start"}, "end": {"type": "end"}}, "links": [None, 3, {"from": 1}]},
                    {"blocks": {"start": {"type": "start"}, "d": {"type": "decision", "branches": [3, {"conditions": 4}]},
                                "end": {"type": "end"}},
                     "links": [{"from": "start", "to": "d", "way": "done"}, {"from": ["x"], "to": {}, "way": []}]},
                    {"blocks": {"start": {"type": "start"}, "c": {"type": "check", "check": ["x"], "required": "y"},
                                "end": {"type": "end"}}, "links": []}):
            self.assertTrue(validate(bad, OUTPUTS), bad)


def long_chain(n):
    ids = [f"c{i}" for i in range(n)]
    path = ["start", *ids, "end"]
    return {"blocks": {"start": {"type": "start"}, "end": {"type": "end"}, **{i: check("base.headers") for i in ids}},
            "links": [link(a, b) for a, b in zip(path, path[1:])]}


def fan(n):
    ids = [f"c{i}" for i in range(n)]
    return {"blocks": {"start": {"type": "start"}, "end": {"type": "end"}, **{i: check("base.headers") for i in ids}},
            "links": [link("start", i) for i in ids] + [link(i, "end") for i in ids]}


class SizeTests(TestCase):
    """A stored definition is read at every step of a run: one reading costs about its size, whatever the size."""

    def assertQuick(self, call, limit=0.5):
        start = time.monotonic()
        call()
        self.assertLess(time.monotonic() - start, limit)

    def test_reading_a_large_definition_is_linear(self):
        for name, d in (("chain", long_chain(5_000)), ("fan", fan(1_000))):
            with self.subTest(name):
                half = {f"c{i}": "done" for i in range(len(d["blocks"]) // 2)} | {"start": "next"}
                self.assertQuick(lambda: ready(d, half))
                self.assertQuick(lambda: unreached(d, half))

    def test_a_definition_over_the_ceiling_is_refused_at_once(self):
        for d in (long_chain(5_000), fan(1_000)):
            start = time.monotonic()
            found = validate(d, OUTPUTS)
            self.assertLess(time.monotonic() - start, 0.5)
            self.assertEqual([p.message for p in found], ["A workflow can have at most 60 blocks."])
