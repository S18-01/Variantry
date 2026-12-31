from variantry.generalize import lift


def test_sink_family_lift_maps_argument_positions():
    out = lift({"id": "R", "call": "os/exec.Command", "args": {"0": {"constant_in": ["sh"]}}, "cwe": "CWE-78"}, "go")
    by_call = {r["call"]: r for r in out}
    assert by_call["os/exec.CommandContext"]["args"] == {"1": {"constant_in": ["sh"]}}   # ctx comes first
    assert all(r["lifted_from"] == "R" and r["cwe"] == "CWE-78" for r in out)


def test_keyword_conditions_carry_over_and_positional_ones_need_a_mapping():
    out = lift({"id": "S", "call": "subprocess.run", "kwargs": {"shell": {"equals": True}}}, "python")
    assert {r["call"] for r in out} == {"subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"}
    assert lift({"id": "J", "call": "jinja2.Environment", "args": {"0": {"non_constant": True}}}, "python") == []


def test_value_family_lift():
    out = lift({"id": "D", "call": "java.security.MessageDigest.getInstance", "args": {"0": {"constant_in": ["MD5"]}}}, "java")
    vals = next(r for r in out if r["id"] == "D~values")["args"]["0"]["constant_in"]
    assert {"MD5", "SHA-1", "MD4"} <= set(vals)


def test_rules_outside_a_family_and_guard_rules_are_not_lifted():
    assert lift({"id": "X", "call": "foo.bar"}, "python") == []
    assert lift({"id": "G", "call": "open", "unguarded": {"by": ["os.path.realpath"]}}, "python") == []
