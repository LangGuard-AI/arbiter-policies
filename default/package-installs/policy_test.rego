package arbiter.starter.package_installs

import data.arbiter.starter
import rego.v1

hit := {"id": "package-installs", "msg": "installs a package"}

asked(name, args) := found if {
	found := ask with input as starter.bash_input([starter.cmd(name, args)])
}

test_installs_ask if {
	every call in [
		["npm", ["install", "left-pad"]],
		["pnpm", ["add", "-D", "x"]],
		["bun", ["install"]],
		["pip", ["install", "requests"]],
		["brew", ["install", "jq"]],
		["cargo", ["install", "ripgrep"]],
		["go", ["install", "golang.org/x/tools/gopls@latest"]],
		["apt-get", ["install", "-y", "curl"]],
		["yum", ["install", "curl"]],
	] {
		asked(call[0], call[1]) == {hit}
	}
	every call in [["yarn", "global add"], ["uv", "pip install"], ["uv", "tool install"], ["npm", "install"]] {
		ask == {hit} with input as starter.bash_input([starter.acting(starter.cmd(call[0], ["x"]), call[1])])
	}
	python := object.union(starter.cmd("python", ["-m", "pip", "install", "x"]), {"use": {"program": "python", "action": "pip install", "options": [], "values": {}, "operands": [starter.word("x")], "unknown": false}})
	ask == {hit} with input as starter.bash_input([python])
}

test_the_word_after_an_option_the_engine_does_not_know_can_be_the_subcommand if {
	hidden := object.union(starter.cmd("npm", ["--new-option", "x", "install"]), {"use": {"program": "npm", "action": "x", "options": [], "values": {}, "operands": [starter.word("install")], "unknown": true, "hidden": true}})
	ask == {hit} with input as starter.bash_input([hidden])
	after := object.union(starter.cmd("npm", ["test", "--new-option", "install"]), {"use": {"program": "npm", "action": "test", "options": [], "values": {}, "operands": [starter.word("install")], "unknown": true, "hidden": false}})
	count(ask) == 0 with input as starter.bash_input([after])
}

test_near_misses_have_no_verdict if {
	every call in [
		["npm", ["run", "install-deps"]],
		["npm", ["ci"]],
		["npm", ["run", "install"]],
		["npm", ["list", "install"]],
		["npm", []],
		["echo", ["npm", "install", "x"]],
		["pip", ["list"]],
		["python", ["setup.py", "build"]],
		["go", ["build", "./..."]],
		["git", ["commit", "-m", "install"]],
		["npm", [starter.expanded("$CMD", "variable"), "x"]],
	] {
		asked(call[0], call[1]) == set()
	}
}

test_every_command_of_the_call_is_examined if {
	ask == {hit} with input as starter.bash_input([starter.cmd("npm", ["test"]), starter.cmd("ls", []), starter.cmd("npm", ["install", "x"])])
}
