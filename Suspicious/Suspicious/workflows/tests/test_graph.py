from unittest import TestCase

from workflows.graph import decide, ready, unreached, validate

OUTPUTS = {"base.headers": {"ok": "bool"}, "base.lists": {"deny_listed": "bool", "hits": "int"}}


def check(key, **extra):
    return {"type": "check", "check": key, **extra}


def link(a, b, way="next"):
    return {"from": a, "way": way, "to": b}


def diamond():
    # start -> listed(decision) -yes-> a, -else-> b ; a -> c, b -> c ; c -> end
    return {"subject": "mail", "blocks": {
        "start": {"type": "start"}, "lists": check("base.lists"),
        "listed": {"type": "decision", "branches": [{"way": "yes", "join": "all", "conditions": [
            {"block": "lists", "output": "deny_listed", "op": "is", "value": True}]}]},
        "a": check("base.headers"), "b": check("base.headers"), "c": check("base.headers"), "end": {"type": "end"}},
        "links": [link("start", "lists"), link("lists", "listed"), link("listed", "a", "yes"), link("listed", "b", "else"),
                  link("a", "c"), link("b", "c"), link("c", "end")]}


class ReadyTests(TestCase):
    def test_start_is_ready_first(self):
        self.assertEqual(ready(diamond(), {}), ["start"])

    def test_a_join_waits_for_both_and_ignores_a_branch_not_taken(self):
        d = diamond()
        taken = {"start": "next", "lists": "next", "listed": "yes"}
        self.assertEqual(ready(d, taken), ["a"])
        self.assertEqual(unreached(d, taken), {"b"})
        self.assertEqual(ready(d, {**taken, "a": "next"}), ["c"])

    def test_a_join_waits_while_one_side_is_still_open(self):
        d = diamond()
        d["blocks"]["listed"] = {"type": "decision", "branches": []}
        d["links"] = [link("start", "a"), link("start", "b"), link("a", "c"), link("b", "c"), link("c", "end")]
        self.assertEqual(ready(d, {"start": "next", "a": "next"}), ["b"])

    def test_an_unlinked_way_goes_to_end(self):
        d = diamond()
        taken = {"start": "next", "lists": "next", "listed": "yes", "a": "next", "c": "next"}
        self.assertEqual(ready(d, taken), ["end"])
        d["links"] = [x for x in d["links"] if x != link("c", "end")]
        self.assertEqual(ready(d, taken), ["end"])

    def test_end_waits_until_nothing_else_can_run(self):
        d = diamond()
        d["links"] = [x for x in d["links"] if x != link("c", "end")]
        self.assertNotIn("end", ready(d, {"start": "next", "lists": "next", "listed": "yes"}))

    def test_nothing_is_ready_once_end_is_done(self):
        d = diamond()
        taken = {"start": "next", "lists": "next", "listed": "yes", "a": "next", "c": "next", "end": "next"}
        self.assertEqual(ready(d, taken), [])

    def test_a_malformed_definition_gives_nothing(self):
        self.assertEqual(ready({"blocks": 3, "links": "x"}, {}), [])
        self.assertEqual(unreached([], {}), set())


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
        self.assertEqual(decide(b, {"x": [{"n": 0}]}), "else")

    def test_join_all_and_any(self):
        conds = [{"block": "x", "output": "a", "op": "is", "value": True}, {"block": "x", "output": "b", "op": "is", "value": True}]
        for join, expected in (("all", "else"), ("any", "go")):
            b = {"type": "decision", "branches": [{"way": "go", "join": join, "conditions": conds}]}
            self.assertEqual(decide(b, {"x": [{"a": True, "b": False}]}), expected)

    def test_a_missing_output_or_block_is_false(self):
        self.assertEqual(decide(self.block(), {}), "else")
        self.assertEqual(decide(self.block(), {"lists": [{}]}), "else")
        self.assertEqual(decide(self.block(op="is_not", value=5), {"lists": [{}]}), "else")

    def test_over_any_all_and_count(self):
        items = {"lists": [{"hits": 3}, {"hits": 1}]}
        self.assertEqual(decide(self.block(), items), "many")                          # any
        self.assertEqual(decide(self.block(over="all"), items), "else")
        self.assertEqual(decide(self.block(over="all", value=1), items), "many")
        self.assertEqual(decide(self.block(over="count", output="hits", op="at_least", value=2), items), "many")
        self.assertEqual(decide(self.block(over="count", output="hits", op="at_least", value=3), items), "else")
        self.assertEqual(decide(self.block(over="count", op="is", value=0), {"lists": [{"hits": 0}]}), "many")

    def test_contains_and_is_not(self):
        self.assertEqual(decide(self.block(op="contains", output="s", value="bad"), {"lists": [{"s": "a bad one"}]}), "many")
        self.assertEqual(decide(self.block(op="contains", output="s", value="bad"), {"lists": [{"s": 5}]}), "else")
        self.assertEqual(decide(self.block(op="is_not", value=2), {"lists": [{"hits": 3}]}), "many")

    def test_a_wrong_type_does_not_raise(self):
        self.assertEqual(decide(self.block(), {"lists": [{"hits": "many"}]}), "else")
        self.assertEqual(decide({"type": "decision", "branches": "x"}, {}), "else")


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
        d["links"].append(link("c1", "c0", "next"))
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

    def test_unknown_type_check_operator_way_and_join(self):
        d = self.chain(1)
        d["blocks"]["c0"] = check("base.nothing")
        self.assertIn("base.nothing", self.only(d, "c0"))
        d = self.chain(1)
        d["blocks"]["c0"] = {"type": "magic"}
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
                     "links": [{"from": "start", "to": "d", "way": "next"}, {"from": ["x"], "to": {}, "way": []}]},
                    {"blocks": {"start": {"type": "start"}, "c": {"type": "check", "check": ["x"], "required": "y"},
                                "end": {"type": "end"}}, "links": []}):
            self.assertTrue(validate(bad, OUTPUTS), bad)
