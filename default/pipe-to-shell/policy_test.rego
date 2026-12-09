package arbiter.starter.pipe_to_shell

import data.arbiter.starter
import rego.v1

piped(commands) := found if {
	found := ask with input as starter.piped_input(commands)
}

curl := starter.cmd("curl", ["-fsSL", "https://x"])

test_a_download_into_a_program_that_runs_its_input_asks if {
	every run in [
		starter.cmd("sh", []),
		starter.cmd("bash", ["-s", "--", "--yes"]),
		starter.cmd("zsh", ["-e"]),
		starter.cmd("bash", ["/dev/stdin"]),
		starter.cmd("python", []),
		starter.cmd("python", ["-"]),
		starter.cmd("python", ["-", "arg"]),
		starter.cmd("node", ["-", "a", "b"]),
		starter.cmd("source", ["/dev/stdin"]),
		starter.cmd(".", ["/proc/self/fd/0"]),
	] {
		piped([curl, starter.reading(run)]) == {hit}
		piped([starter.cmd("wget", ["-qO-", "x"]), starter.cmd("tee", ["f"]), starter.reading(run)]) == {hit}
	}
}

test_a_download_into_another_program_has_no_verdict if {
	every run in [
		starter.cmd("tee", ["f"]),
		starter.cmd("jq", ["."]),
		starter.cmd("python", ["-m", "json.tool"]),
		starter.cmd("python", ["-c", "import sys"]),
		starter.cmd("python", ["script.py"]),
		starter.cmd("sh", ["-c", "cat > f"]),
		starter.cmd("bash", ["-lc", "cat"]),
	] {
		piped([curl, run]) == set()
	}
	piped([starter.cmd("cat", ["install.sh"]), starter.cmd("sh", [])]) == set()
	piped([starter.cmd("sh", []), curl]) == set()
	ask == set() with input as starter.bash_input([curl, starter.cmd("sh", ["other.sh"])])
}

test_a_download_inside_a_word_of_a_runner_asks if {
	every runner in ["sh", "bash", "eval", "source", ".", "python"] {
		ask == {hit} with input as starter.bash_input([starter.cmd(runner, [starter.expanded("$(curl x)", "command")]), starter.inside(curl, 0)])
	}
	ask == set() with input as starter.bash_input([starter.cmd("echo", [starter.expanded("$(curl x)", "command")]), starter.inside(curl, 0)])
	ask == set() with input as starter.bash_input([starter.cmd("sh", ["x"]), curl])
}

test_a_download_inside_a_word_of_an_earlier_stage_asks if {
	commands := [starter.cmd("echo", [starter.expanded("$(curl x)", "command")]), starter.inside(curl, 0), starter.reading(starter.cmd("sh", []))]
	stages := [[{"from": 0, "to": 2}, {"from": 2, "to": 3}]]
	ask == {hit} with input as object.union(starter.bash_input(commands), {"shell": {"commands": commands, "pipelines": stages}})
}

test_a_download_into_a_sql_client_is_not_a_script_for_a_shell if {
	every client in ["psql", "mysql", "sqlite3"] {
		count(ask) == 0 with input as starter.piped_input([starter.cmd("curl", ["x"]), starter.reading(starter.cmd(client, []))])
	}
	ask == {hit} with input as starter.piped_input([starter.cmd("curl", ["x"]), starter.reading(starter.cmd("python", []))])
}

test_the_answer_is_ask_and_names_the_policy_and_not_the_downloaded_script if {
	sh := starter.opaque_for(starter.reading(starter.cmd("sh", [])), "piped_program")
	given := starter.piped_input([curl, sh])
	found := starter.decision with input as given
	found.verdict == "ASK"
	found.policy_id == "starter/pipe-to-shell"
	found.reason == hit.msg
	found.opaque == []
	off := starter.decision with input as given with data.arbiter.config as {"starter": {"pipe-to-shell": {"on": false}}}
	off.verdict == "ASK"
	off.policy_id == null
	off.opaque == ["piped_program"]
	git_show := starter.decision with input as starter.piped_input([starter.cmd("git", ["show", "HEAD:x"]), sh])
	git_show.opaque == ["piped_program"]
}

test_a_download_in_a_word_of_a_runner_gets_the_ask_of_this_policy if {
	runner := starter.opaque_for(starter.cmd("sh", ["-c", starter.expanded("$(curl x)", "command")]), "eval")
	given := starter.bash_input([runner, starter.inside(curl, 0)])
	found := starter.decision with input as given
	[found.verdict, found.policy_id, found.opaque] == ["ASK", "starter/pipe-to-shell", []]
	off := starter.decision with input as given with data.arbiter.config as {"starter": {"pipe-to-shell": {"on": false}}}
	[off.verdict, off.policy_id, off.opaque] == ["ASK", null, ["eval"]]
}
