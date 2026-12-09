package arbiter.starter.ask_before_push

import data.arbiter.starter
import rego.v1

hit := {"id": "ask-before-push", "msg": "pushes to a remote"}

asked(name, args) := found if {
	found := ask with input as starter.bash_input([starter.cmd(name, args)])
}

test_push_asks if {
	every args in [
		["push"],
		["push", "origin", "main", "--force"],
		["push", "--force-with-lease", "-u", "origin", "x"],
	] {
		asked("git", args) == {hit}
	}
	ask == {hit} with input as starter.bash_input([starter.acting(starter.cmd("git", ["-C", "x", "push"]), "push")])
	hidden := object.union(starter.cmd("git", ["--new-option", "x", "push"]), {"use": {"program": "git", "action": "x", "options": [], "values": {}, "operands": [starter.word("push")], "unknown": true, "hidden": true}})
	ask == {hit} with input as starter.bash_input([hidden])
	every action in ["subtree push", "lfs push"] {
		ask == {hit} with input as starter.bash_input([starter.acting(starter.cmd("git", ["x"]), action)])
	}
}

# `git stash push -m wip`: the option after the subcommand is not in a list, and
# `push` is a word of `stash`.
test_a_word_of_another_subcommand_is_not_a_push if {
	stash := object.union(starter.cmd("git", ["stash", "push", "-m", "wip"]), {"use": {"program": "git", "action": "stash", "options": [], "values": {}, "operands": [starter.word("push"), starter.word("wip")], "unknown": true, "hidden": false}})
	count(ask) == 0 with input as starter.bash_input([stash])
}

test_near_misses_have_no_verdict if {
	every args in [["pull"], ["status"], ["commit", "-m", "push"], ["log", "--grep", "push"], []] {
		asked("git", args) == set()
	}
	asked("echo", ["git", "push"]) == set()
}

test_on_through_decision_only_when_enabled if {
	pushes := starter.bash_input([starter.cmd("git", ["push"])])
	d := starter.decision with input as pushes with data.arbiter.config as {"starter": {"ask-before-push": {"on": true}}}
	d.policy_id == "starter/ask-before-push"
	off := starter.decision with input as pushes with data.arbiter.config as {"starter": {"ask-before-push": {"on": false}}}
	off.verdict == "ALLOW"
}
