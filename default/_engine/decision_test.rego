package arbiter.starter

import rego.v1

# The helpers build the input the engine sends for a shell call: `shell/model.ts`
# has the structure. `src/engine/enforce.test.ts` tests the policies with command
# text, through the parser.
word(v) := {"value": v, "expands": []}

home(v) := {"value": v, "expands": ["home"]}

expanded(v, kind) := {"value": v, "expands": [kind]}

cmd(name, args) := cmd_in(name, args, {"kind": "absolute", "path": "/tmp/x"})

cmd_in(name, args, cwd) := {
	"name": name,
	"args": [as_word(a) | some a in args],
	"wrappers": [],
	"appended": false,
	"assignments": [],
	"redirections": [],
	"cwd": cwd,
	"opaque": null,
	"use": use_of(name, [as_word(a) | some a in args]),
	"inline": null,
	"remote": false,
	"program": null,
	"writes": [],
	"targets": [],
	"names": [],
	"finder": null,
	"parent": null,
}

programs := {"grm": "rm", "apt-get": "apt", "yum": "dnf"}

with_actions := {"git", "npm", "pnpm", "yarn", "bun", "pip", "pipx", "uv", "poetry", "brew", "cargo", "go", "gem", "apt", "dnf", "diskutil"}

listed := with_actions | {"rm", "find", "chmod", "chown", "chgrp", "mv", "truncate", "shred", "mkfs", "dd", "srm", "unlink", "rmdir", "trash", "rmtrash", "trash-put"}

use_of(name, _) := null if not object.get(programs, name, name) in listed

use_of(name, args) := {
	"program": program,
	"action": action,
	"options": options,
	"values": {},
	"operands": array.slice(plain, skipped, count(plain)),
	"unknown": false,
} if {
	program := object.get(programs, name, name)
	program in listed
	plain := operands_of(program, args)
	skipped := count([1 | program in with_actions; count(plain) > 0])
	action := concat("", [w.value | program in with_actions; some k, w in plain; k == 0])
	options := [o |
		some o, pattern in {"recursive": `^-[^-]*[rR]|^--recursive$`, "delete": `^--?delete$`, "mirror": `^--mirror$`, "dry-run": `^-n$|^--dry-run$`, "filtered": `^-(name|type)$`, "named": `^-name$`, "force": `^(-f|--force)$`, "force-with-lease": `^--force-with-lease`, "hard": `^--hard$`}
		some w in args
		regex.match(pattern, w.value)
	]
}

operands_of("find", args) := array.slice(args, 0, min(array.concat([k | some k, a in args; regex.match(`^[-(!]`, a.value)], [count(args)])))

operands_of(program, args) := array.concat([a | some a in array.slice(args, 0, last); not startswith(a.value, "-")], array.slice(args, last + 1, count(args))) if {
	program != "find"
	last := min(array.concat([k | some k, a in args; a.value == "--"; count(a.expands) == 0], [count(args)]))
}

as_word(a) := word(a) if is_string(a)

as_word(a) := a if is_object(a)

acting(c, action) := object.union(c, {"use": object.union(c.use, {"action": action})})

redirected(c, op, target) := object.union(c, {"redirections": [{"op": op, "fd": null, "target": as_word(target)}]})

from_stdin(c) := object.union(c, {"appended": true, "wrappers": ["xargs"]})

# A shell or an interpreter as the parser gives it when its program is its standard input.
reading(c) := object.union(c, {"program": {"from": "input"}}) if not c.name in {"source", "."}

reading(c) := c if c.name in {"source", "."}

opaque_for(c, reason) := object.union(c, {"opaque": reason})

inside(c, index) := object.union(c, {"parent": {"index": index, "via": "substitution"}})

bash_input(commands) := {
	"tool": {"name": "Bash", "kind": "shell", "input": {}},
	"shell": {"commands": commands, "pipelines": []},
	"workspace": {"root": "/tmp/x"},
	"harness": "claude-code",
	"phase": "enforce",
}

piped_input(commands) := object.union(bash_input(commands), {"shell": {
	"commands": commands,
	"pipelines": [[{"from": k, "to": k + 1} | some k, _ in commands]],
}})

file_input(tool, path) := {
	"tool": {"name": tool, "input": {"file_path": path}},
	"workspace": {"root": "/tmp/x"},
	"harness": "claude-code",
	"phase": "enforce",
}

shipped_config := {"rev": 0, "starter": {
	"destructive-shell": {"on": true},
	"secret-files": {"on": true},
	"pipe-to-shell": {"on": true},
	"package-installs": {"on": true},
	"outside-workspace": {"on": true},
	"ask-before-push": {"on": false},
}}

allow_decision := {"verdict": "ALLOW", "policy_id": null, "reason": "", "matched": [], "opaque": []}

test_nothing_fires_is_allow if {
	decision == allow_decision with input as bash_input([cmd("ls", ["-la"])])
		with data.arbiter.config as shipped_config
}

test_block_wins_over_ask if {
	d := decision with input as bash_input([cmd("npm", ["install", "x"]), cmd("rm", ["-rf", home("~")])])
		with data.arbiter.config as shipped_config
	d.verdict == "BLOCK"
	d.policy_id == "starter/destructive-shell"
	d.reason == "rm -rf on a home path"
	d.matched == [
		{"policy_id": "starter/destructive-shell", "verdict": "BLOCK", "reason": "rm -rf on a home path"},
		{"policy_id": "starter/package-installs", "verdict": "ASK", "reason": "installs a package"},
	]
}

test_matched_sorted_by_policy_then_reason if {
	d := decision with input as bash_input([cmd("cat", [".env"]), cmd("rm", ["-rf", "/etc", home("~/a"), home("~/b")])])
		with data.arbiter.config as shipped_config
	d.matched == [
		{"policy_id": "starter/destructive-shell", "verdict": "BLOCK", "reason": "rm -rf on a home path"},
		{"policy_id": "starter/destructive-shell", "verdict": "BLOCK", "reason": "rm -rf on a system path"},
		{"policy_id": "starter/secret-files", "verdict": "BLOCK", "reason": "reads a secret file"},
	]
	d.policy_id == "starter/destructive-shell"
}

# `direct` has the BLOCKs of `matched` that the words as written give, and only those.
test_direct_has_the_blocks_of_the_words_as_written if {
	words := bash_input([cmd("cat", [".env"]), cmd("rm", ["-rf", "/etc", home("~/a")]), cmd("npm", ["install", "x"])])
	d := decision with input as words with data.arbiter.config as shipped_config
	direct == [m | some m in d.matched; m.verdict == "BLOCK"] with input as words with data.arbiter.config as shipped_config
	count(direct) == 3 with input as words with data.arbiter.config as shipped_config
	direct == [] with input as words with data.arbiter.config as {"starter": {"destructive-shell": {"on": false}, "secret-files": {"on": false}}}
}

# A name that the engine made is not a word as written: `decision` has its BLOCK, `direct` does not.
test_direct_leaves_out_the_names_that_the_engine_made if {
	glob := {"test": "word", "value": `~/.ssh/*`, "expands": ["glob"]}
	made := object.union(bash_input([object.union(cmd("cat", [expanded(`~/.ssh/*`, "glob")]), {"opens": [glob]})]), {"os": "windows"})
	d := decision with input as made with data.arbiter.config as shipped_config
	d.verdict == "BLOCK"
	direct == [] with input as made with data.arbiter.config as shipped_config
}

test_ask_when_only_ask_fires if {
	d := decision with input as bash_input([cmd("npm", ["install", "left-pad"])])
		with data.arbiter.config as shipped_config
	d.verdict == "ASK"
	d.policy_id == "starter/package-installs"
	d.reason == "installs a package"
}

test_toggle_off_drops_that_starter if {
	d := decision with input as bash_input([cmd("npm", ["install", "x"]), cmd("rm", ["-rf", home("~")])])
		with data.arbiter.config as {"starter": {"destructive-shell": {"on": false}}}
	d.verdict == "ASK"
	d.policy_id == "starter/package-installs"
	count(d.matched) == 1
}

test_ask_before_push_off_in_shipped_config if {
	decision == allow_decision with input as bash_input([cmd("git", ["push"])])
		with data.arbiter.config as shipped_config
}

test_missing_config_keeps_every_starter_on if {
	d := decision with input as bash_input([cmd("git", ["push"])])
	d.verdict == "ASK"
	d.policy_id == "starter/ask-before-push"
}

test_damaged_config_keeps_every_starter_on if {
	every config in [
		{"starter": "garbage"},
		{"starter": {"destructive-shell": false}},
		{"starter": {"destructive-shell": {"on": "false"}}},
		{"starter": {"destructive-shell": {"on": null}}},
		[],
	] {
		d := decision with input as bash_input([cmd("rm", ["-rf", home("~")])]) with data.arbiter.config as config
		d.verdict == "BLOCK"
	}
}

test_malformed_input_is_allow if {
	every bad in [
		{},
		"rm -rf ~",
		[],
		{"tool": 5},
		{"tool": {"name": "Bash"}},
		{"tool": {"name": "Bash", "input": {"command": 7}}},
		{"tool": {"name": "Bash", "input": {"command": ["rm", "-rf", "~"]}}},
		{"tool": {"name": "Read", "input": {"file_path": null}}},
		{"tool": {"name": "Write", "input": {"file_path": "/etc/x"}}, "workspace": {"root": 3}},
		{"tool": {"name": "Write", "input": {"file_path": "/etc/x"}}, "workspace": "x"},
	] {
		decision == allow_decision with input as bad
	}
}

test_no_input_is_allow if {
	decision == allow_decision
}

test_normalize_path_collapses_dot_dot if {
	every p, want in {
		"/a/b/../../c": "/c",
		"/..": "/",
		"/a/./b//c/": "/a/b/c",
		"/a/b/../c/./d/..": "/a/c",
		"a/b/../../c": "c",
		"../a/../../b": "../../b",
		"a/../b/../..": "..",
		"a/..": ".",
	} {
		normalize_path(p) == want
	}
}

test_normalize_path_keeps_the_names_no_dot_dot_removed if {
	every p, want in {
		"/a/b/c": "/a/b/c",
		"/.a/b": "/.a/b",
		"/a/../../../b/c/..": "/b",
		"/a/b/c/../../../..": "/",
		"a/b/c/../../d/../../e": "e",
		"../../a/b/../c": "../../a/c",
		"": ".",
		"/": "/",
		"./": ".",
		"/a/...": "/a/...",
		"/a/..b/..": "/a",
	} {
		normalize_path(p) == want
	}
}

test_an_opaque_stage_is_ask_with_its_reason if {
	d := decision with input as bash_input([cmd("ls", []), opaque_for(cmd("eval", ["x"]), "eval")])
		with data.arbiter.config as shipped_config
	d == {
		"verdict": "ASK",
		"policy_id": null,
		"reason": "not checked: the command has a part the engine cannot read (eval)",
		"matched": [],
		"opaque": ["eval"],
	}
}

test_an_opaque_stage_is_ask_with_every_starter_off if {
	off := {"starter": {id: {"on": false} | some id in ["destructive-shell", "secret-files", "pipe-to-shell", "package-installs", "outside-workspace", "ask-before-push"]}}
	d := decision with input as bash_input([opaque_for(cmd("", []), "parse_error")]) with data.arbiter.config as off
	d.verdict == "ASK"
}

test_a_block_wins_over_an_opaque_stage if {
	d := decision with input as bash_input([opaque_for(cmd("source", ["x"]), "source"), cmd("rm", ["-rf", home("~")])])
	d.verdict == "BLOCK"
	d.policy_id == "starter/destructive-shell"
	d.opaque == ["source"]
}

test_an_opaque_stage_wins_over_a_starter_ask if {
	d := decision with input as bash_input([opaque_for(cmd("", []), "syntax"), cmd("npm", ["install", "x"])])
	d.verdict == "ASK"
	d.policy_id == null
	count(d.matched) == 1
}

test_a_word_is_placed_by_the_directory_of_its_command if {
	in_etc := {"kind": "absolute", "path": "/etc"}
	place(in_etc, "/a/../b") == {"kind": "absolute", "path": "/b"}
	place(in_etc, "ssh/../x") == {"kind": "absolute", "path": "/etc/x"}
	place({"kind": "absolute", "path": "/"}, "etc") == {"kind": "absolute", "path": "/etc"}
	place({"kind": "relative", "path": "."}, "../a") == {"kind": "relative", "path": "../a"}
	place({"kind": "home", "path": "p"}, "a") == {"kind": "home", "path": ""}
	not place({"kind": "unknown"}, "a")
	place({"kind": "unknown"}, "/a") == {"kind": "absolute", "path": "/a"}
}

test_windows_paths_resolve_under_the_root if {
	on_windows := {"os": "windows", "workspace": {"root": `C:\w`}}
	workspace_root == "/c:/w" with input as on_windows
	root := {"kind": "absolute", "path": "/c:/w"}
	place(root, `C:\W\src\..\a.ts`).path == "/c:/w/a.ts" with input as on_windows
	place(root, `src\a.ts`).path == "/c:/w/src/a.ts" with input as on_windows
	place(root, `..\x`).path == "/c:/x" with input as on_windows
	path_class(root, {"value": `src\a.ts`, "expands": []}) == "inside" with input as on_windows
	path_class(root, {"value": `..\x`, "expands": []}) == "outside" with input as on_windows
}

test_backslash_is_a_name_character_off_windows if {
	place({"kind": "absolute", "path": "/w"}, `/w/x\y/../../etc/passwd`).path == "/etc/passwd" with input as {"workspace": {"root": "/w"}}
}

sourced(name, args) := opaque_for(cmd(name, args), "source")

test_source_of_one_file_inside_the_workspace_is_not_opaque if {
	every c in [
		sourced("source", [".venv/bin/activate"]),
		sourced(".", ["./env.sh"]),
		sourced("source", ["/tmp/x/scripts/env.sh"]),
		opaque_for(cmd_in("source", ["../env.sh"], {"kind": "absolute", "path": "/tmp/x/sub"}), "source"),
	] {
		d := decision with input as bash_input([c]) with data.arbiter.config as shipped_config
		d == allow_decision
	}
}

test_each_other_source_is_opaque if {
	every c in [
		sourced("source", ["activate"]),
		sourced("source", ["../env.sh"]),
		sourced("source", ["/dev/stdin"]),
		sourced("source", ["/etc/profile"]),
		sourced("source", [home("~/.bashrc")]),
		sourced("source", [expanded("$DIR/env.sh", "variable")]),
		sourced("source", [expanded("<(curl x)", "process")]),
		sourced("source", ["./env.sh", "arg"]),
		sourced("source", []),
		redirected(sourced("source", ["./env.sh"]), "<", "f"),
		object.union(sourced("source", ["./env.sh"]), {"wrappers": ["command"]}),
		opaque_for(cmd_in("source", ["./env.sh"], {"kind": "unknown"}), "source"),
		opaque_for(cmd_in("source", ["./env.sh"], {"kind": "home", "path": "."}), "source"),
		opaque_for(cmd("eval", ["./env.sh"]), "eval"),
	] {
		d := decision with input as bash_input([c]) with data.arbiter.config as shipped_config
		d.verdict == "ASK"
		count(d.opaque) == 1
	}
}

test_source_in_a_pipeline_or_with_no_workspace_is_opaque if {
	piped := decision with input as piped_input([cmd("echo", ["x"]), sourced("source", ["./env.sh"])])
		with data.arbiter.config as shipped_config
	piped.opaque == ["source"]
	rootless := decision with input as object.remove(bash_input([sourced("source", ["./env.sh"])]), ["workspace"])
		with data.arbiter.config as shipped_config
	rootless.opaque == ["source"]
}

fed_by_file(c, reason, path) := object.union(c, {"opaque": reason, "program": {"from": "file", "path": as_word(path)}})

test_a_program_that_reads_one_file_of_the_project_as_its_input_is_excused if {
	every reason in ["piped_program", "unlisted_program"] {
		every path in ["build.sh", "/tmp/x/data.txt", "sub/../a"] {
			allowed := decision with input as bash_input([fed_by_file(cmd("mytool", []), reason, path)])
			allowed.verdict == "ALLOW"
		}
		every path in ["/opt/data.txt", "../a", home("~/a"), expanded("$F", "variable")] {
			asked := decision with input as bash_input([fed_by_file(cmd("mytool", []), reason, path)])
			asked.verdict == "ASK"
			asked.opaque == [reason]
		}
	}
	not_fed := decision with input as bash_input([object.union(cmd("mytool", []), {"opaque": "unlisted_program"})])
	not_fed.verdict == "ASK"
}

in_shop(shell) := {"shell": shell, "workspace": {"root": "/Users/alice/src/shop"}, "os": "darwin"}

shop := {"kind": "absolute", "path": "/Users/alice/src/shop"}

# One path has one class, however it is written: with `~`, with `$HOME` (which
# the parser writes as `~`), as an absolute path, as a relative path, and from
# a directory below `~`.
test_a_path_in_the_project_is_inside_in_each_written_form if {
	every w in [home("~/src/shop/dist"), home("~/src/shop/a/../dist"), home("~/src/shop/./dist/"), home("~/SRC/Shop/dist"), word("/Users/alice/src/shop/dist"), word("dist"), word("src/../dist"), expanded("dist/*", "glob"), {"value": "~/src/shop/dist/*", "expands": ["home", "glob"]}] {
		path_class(shop, w) == "inside" with input as in_shop({})
	}
	path_class({"kind": "home", "path": "src/shop"}, word("dist")) == "inside" with input as in_shop({})
	path_class({"kind": "home", "path": "."}, word("src/shop/dist")) == "inside" with input as in_shop({})
}

test_a_path_that_leaves_the_project_is_not_inside_in_each_written_form if {
	every w in [home("~/src/shop/../other"), home("~/src/shop/dist/../../../Documents"), home("~/Documents"), home("~/src"), home("~"), home("~/"), home("~/.."), {"value": "~/src/shop/$X", "expands": ["home", "variable"]}] {
		path_class(shop, w) == "home" with input as in_shop({})
	}
	path_class(shop, word("../other")) == "outside" with input as in_shop({})
	path_class(shop, word("/Users/alice/src/other")) == "outside" with input as in_shop({})
	path_class(shop, word("/Users/alice")) == "home" with input as in_shop({})
	path_class({"kind": "home", "path": "src/shop"}, word("../other")) == "home" with input as in_shop({})
	path_class({"kind": "home", "path": "."}, word("Documents")) == "home" with input as in_shop({})
	path_class({"kind": "home", "path": "."}, word(".")) == "home" with input as in_shop({})
}

# Measured with `echo` in bash 3.2, sh and dash: `.?`, `.[.]`, `.*`, `.?*` and
# `..*` give `..`, and `.[^.]` gives it in dash.
test_a_glob_part_that_can_be_dot_dot_is_judged_as_dot_dot if {
	every part in [".?", ".[.]", ".*", ".?*", "..*", ".*.", ".[^.]", ".[a.]", ".[!a]", ".**", "[.]?", "[.][.]", "[.a]*", ".["] {
		dots_glob(part)
	}
	every part in [".??", ".??*", ".[!.]*", ".[!.]", ".[a-z]*", ".[A-Za-z0-9_]*", ".e*", ".*rc", ".env*", ".*.swp", "*", "?", "??", "?.", "*.log", "[a-z]*", "[!.]?", "[!a]*", ".git", "..", ".", "src"] {
		not dots_glob(part)
	}
	every v in [".?/*", ".[.]/x", "..*/x", "./.?/x", "a/.?/.?/x", "src/../.?/x", `.[^.]/x`, "[.][.]/x"] {
		path_class(shop, expanded(v, "glob")) == "outside" with input as in_shop({})
	}
	path_class(shop, expanded(".?/.?/.?/*", "glob")) == "system" with input as in_shop({})
	path_class(shop, {"value": "~/src/shop/.?/x", "expands": ["home", "glob"]}) == "home" with input as in_shop({})
	path_class(shop, expanded("/Users/alice/src/shop/.?/x", "glob")) == "outside" with input as in_shop({})
	# The place is in the project with `..` too, but the glob gives more names than that one.
	every v in ["src/.?/x", "a/b/.?/x", "/tmp/a/.?/y"] {
		path_class(shop, expanded(v, "glob")) == "unknown" with input as in_shop({})
	}
	path_class(shop, expanded("/tmp/.?/x", "glob")) == "system" with input as in_shop({})
	every v in ["dist/*", "*.log", ".cache/*", ".*rc", ".e*/x", "??/x", "?./x", "src/.*.tmp", ".??*rc/x", ".[a-f]*/x", "build/[0-9]*", "node_modules/.cache/*"] {
		path_class(shop, expanded(v, "glob")) == "inside" with input as in_shop({})
	}
	# A glob that gives `.git` keeps that class.
	every v in [".*/x", ".??*/x", ".[a-z]*/x", "a/b/.*/x"] {
		path_class(shop, expanded(v, "glob")) == "git" with input as in_shop({})
	}
	path_class({"kind": "absolute", "path": "/c:/w"}, {"value": `.?\x`, "expands": ["glob"]}) == "outside" with input as {"os": "windows", "workspace": {"root": `C:\w`}}
}

test_the_project_root_and_its_git_directory_keep_their_class_in_each_written_form if {
	every w in [home("~/src/shop"), home("~/src/shop/"), home("~/src/shop/dist/.."), word("/Users/alice/src/shop"), word(".")] {
		path_class(shop, w) == "root" with input as in_shop({})
	}
	every w in [home("~/src/shop/.git"), home("~/src/shop/.git/hooks/x"), {"value": "~/src/shop/.*", "expands": ["home", "glob"]}, word(".git")] {
		path_class(shop, w) == "git" with input as in_shop({})
	}
}

# The home directory of `~` is the one the workspace root is below. With a
# root in no home directory, with a root that is a home directory or `/`, with
# a text that can have another home directory, and for the path of a write
# tool, a `~` path stays a home path.
test_a_home_word_stays_a_home_path_when_the_home_directory_is_not_known if {
	w := home("~/src/shop/dist")
	path_class(shop, w) == "home" with input as {"workspace": {"root": "/srv/app"}}
	path_class(shop, w) == "home" with input as {"workspace": {"root": "/Users/alice"}}
	path_class(shop, w) == "home" with input as {"workspace": {"root": "/"}}
	path_class(shop, w) == "home" with input as {}
	path_class(shop, w) == "home" with input as in_shop({"rehomed": true})
	path_class(shop, object.union(w, {"unexpanded": true})) == "home" with input as in_shop({})
	path_class({"kind": "home", "path": "src/shop"}, word("dist")) == "home" with input as in_shop({"rehomed": true})
	path_class({"kind": "home", "path": "src/shop"}, word("dist")) == "home" with input as {"workspace": {"root": "/srv/app"}}
}
