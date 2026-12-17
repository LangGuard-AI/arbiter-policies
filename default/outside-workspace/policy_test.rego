package arbiter.starter.outside_workspace

import data.arbiter.starter
import rego.v1

outside := {"id": "outside-workspace", "msg": "writes outside the project root"}

test_writes_outside_root_ask if {
	every path in [
		"/tmp/x-evil/a",
		"/tmp/x/../../etc/passwd",
		"/tmp/x/../x-evil/a",
		"/etc/passwd",
		"../y/a",
		"a/../../b",
		"~/x",
		"/tmp",
	] {
		ask == {outside} with input as starter.file_input("Write", path)
	}
}

test_every_edit_tool_asks if {
	every tool in ["Write", "Edit", "MultiEdit", "NotebookEdit"] {
		ask == {outside} with input as starter.file_input(tool, "/etc/hosts")
	}
	ask == {outside} with input as {
		"tool": {"name": "NotebookEdit", "input": {"notebook_path": "/etc/n.ipynb"}},
		"workspace": {"root": "/tmp/x"},
	}
}

test_writes_inside_root_allow if {
	every path in [
		"/tmp/x/a.ts",
		"/tmp/x",
		"/tmp/x/",
		"/tmp/x/./a/../b",
		"/tmp/x//deep/file",
		"src/a.ts",
		"./a/../b",
	] {
		count(ask) == 0 with input as starter.file_input("Edit", path)
	}
}

test_root_with_trailing_slash if {
	count(ask) == 0 with input as {
		"tool": {"name": "Write", "input": {"file_path": "/tmp/x/a"}},
		"workspace": {"root": "/tmp/x/"},
	}
	ask == {outside} with input as {
		"tool": {"name": "Write", "input": {"file_path": "/tmp/x-evil/a"}},
		"workspace": {"root": "/tmp/x/"},
	}
}

test_a_root_that_is_a_system_directory_contains_nothing if {
	every root in ["/", "/etc", "/usr/local"] {
		ask == {outside} with input as {
			"tool": {"name": "Write", "input": {"file_path": "/etc/x"}},
			"workspace": {"root": root},
		}
	}
}

at_home(path) := {"tool": {"name": "Write", "input": {"file_path": path}}, "workspace": {"root": "/Users/dev"}}

test_a_root_that_is_a_home_directory_contains_the_files_that_are_not_hidden if {
	every path in ["/Users/dev/.ssh/authorized_keys", ".zshrc", ".config/x/y", "/etc/hosts", "/Users/other/x"] {
		ask == {outside} with input as at_home(path)
	}
	every path in ["notes.txt", "/Users/dev/project/src/a.ts", "project/.env.example"] {
		count(ask) == 0 with input as at_home(path)
	}
}

test_no_workspace_gives_no_verdict if {
	count(ask) == 0 with input as {"tool": {"name": "Write", "input": {"file_path": "/etc/passwd"}}}
	count(ask) == 0 with input as {
		"tool": {"name": "Write", "input": {"file_path": "/etc/passwd"}},
		"workspace": {"root": "relative/root"},
	}
}

test_reads_and_bash_give_no_verdict if {
	count(ask) == 0 with input as starter.file_input("Read", "/etc/passwd")
	count(ask) == 0 with input as starter.bash_input([starter.cmd("cp", ["a", "/etc/passwd"])])
}

test_non_string_path_gives_no_verdict if {
	count(ask) == 0 with input as starter.file_input("Write", 12)
}

test_windows_paths_ask_outside_the_root if {
	every path in [`C:\Windows\x`, `D:\w\a`, `..\x`, `C:\w\..\x`, `\\server\share\x`] {
		ask == {outside} with input as {
			"tool": {"name": "Write", "input": {"file_path": path}},
			"workspace": {"root": `C:\w`},
			"os": "windows",
		}
	}
	every path in [`C:\w\src\a.ts`, `c:\W\a`, `src\a.ts`, `C:/w/a`] {
		count(ask) == 0 with input as {
			"tool": {"name": "Write", "input": {"file_path": path}},
			"workspace": {"root": `C:\w`},
			"os": "windows",
		}
	}
}

test_backslash_does_not_hide_a_climb_off_windows if {
	ask == {outside} with input as starter.file_input("Write", `/tmp/x/a\b/../../etc/passwd`)
}

test_workspace_case_follows_the_file_system if {
	in_root := {"tool": {"name": "Write", "input": {"file_path": "/users/me/p/a"}}, "workspace": {"root": "/Users/Me/p"}}
	count(ask) == 0 with input as object.union(in_root, {"os": "darwin"})
	ask == {outside} with input as object.union(in_root, {"os": "linux"})
	ask == {outside} with input as in_root
}

test_each_path_of_a_patch_is_judged if {
	ask == {outside} with input as {
		"tool": {"name": "apply_patch", "kind": "write", "input": {"file_paths": ["src/a.ts", "/etc/hosts"]}},
		"workspace": {"root": "/tmp/x"},
	}
	count(ask) == 0 with input as {
		"tool": {"name": "apply_patch", "kind": "write", "input": {"file_paths": ["src/a.ts"]}},
		"workspace": {"root": "/tmp/x"},
	}
}

redirect_asks(op, target) := found if {
	found := ask with input as starter.bash_input([starter.redirected(starter.cmd("echo", ["x"]), op, target)])
}

test_a_redirection_that_writes_outside_the_root_asks if {
	every op in [">", ">>", ">|", "<>", "&>", "&>>", ">&"] {
		redirect_asks(op, "/etc/hosts") == {outside}
		redirect_asks(op, starter.home("~/.ssh/authorized_keys")) == {outside}
		redirect_asks(op, "../out") == {outside}
		redirect_asks(op, "out.txt") == set()
		redirect_asks(op, "/tmp/x/build/out") == set()
	}
	redirect_asks("<", "/etc/hosts") == set()
	redirect_asks(">&", "2") == set()
	redirect_asks("<<", "/etc/hosts") == set()
	redirect_asks(">", starter.expanded("$OUT", "variable")) == {unresolved}
	every device in ["/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd/3"] {
		redirect_asks(">", device) == set()
	}
	redirect_asks(">", "/dev/sda") == {outside}
}

test_a_redirection_is_placed_by_the_directory_of_its_command if {
	in_etc := starter.redirected(starter.cmd_in("echo", [], {"kind": "absolute", "path": "/etc"}), ">", "hosts")
	ask == {outside} with input as starter.bash_input([in_etc])
	in_home := starter.redirected(starter.cmd_in("echo", [], {"kind": "home", "path": "."}), ">", ".bashrc")
	ask == {outside} with input as starter.bash_input([in_home])
	unknown := starter.redirected(starter.cmd_in("echo", [], {"kind": "unknown"}), ">", "out")
	ask == {unresolved} with input as starter.bash_input([unknown])
	ask == set() with input as starter.bash_input([starter.redirected(starter.cmd_in("echo", [], {"kind": "unknown"}), ">", "/tmp/x/out")])
}

unresolved := {"id": "outside-workspace", "msg": "writes to a path that the engine cannot resolve"}

test_a_path_with_dots_is_resolved_from_the_directory_of_the_command if {
	in_sub := starter.cmd_in("echo", [], {"kind": "absolute", "path": "/tmp/x/sub"})
	ask == {outside} with input as starter.bash_input([starter.redirected(in_sub, ">", "../../../srv/out")])
	ask == set() with input as starter.bash_input([starter.redirected(in_sub, ">", "out")])
	ask == set() with input as starter.bash_input([starter.redirected(starter.cmd_in("echo", [], {"kind": "absolute", "path": "/tmp/x/sub"}), ">", "../out")])
}

editing(args, writes) := object.union(starter.cmd("sed", args), {"writes": [starter.as_word(w) | some w in writes]})

test_a_file_that_a_command_edits_in_place_is_a_write if {
	every path in ["/etc/hosts", starter.home("~/.zshrc"), "../y/a", "/tmp/y", starter.expanded("$F", "variable")] {
		count(ask) == 1 with input as starter.bash_input([editing(["-i", "s/a/b/", path], [path])])
	}
	ask == {outside} with input as starter.bash_input([editing(["-i", "s/a/b/", "/etc/hosts"], ["/etc/hosts"])])
	every path in ["src/a.ts", "/tmp/x/a.ts", starter.expanded("src/*.ts", "glob")] {
		count(ask) == 0 with input as starter.bash_input([editing(["-i", "s/a/b/", path], [path])])
	}
	count(ask) == 0 with input as starter.bash_input([editing(["s/a/b/", "/etc/hosts"], [])])
}

later := {"id": "outside-workspace", "msg": "writes a hook or the config of a .git directory"}

test_a_write_of_a_git_hook_or_of_the_git_config_asks if {
	every path in [".git/hooks/pre-commit", "/tmp/x/.git/config", "sub/.git/hooks/post-checkout", ".git/modules/m/config", ".GIT/hooks/x"] {
		ask == {later} with input as starter.file_input("Write", path)
		ask == {later} with input as starter.bash_input([starter.redirected(starter.cmd("echo", ["x"]), ">", path)])
		ask == {later} with input as starter.bash_input([editing(["-i", "s/a/b/", path], [path])])
	}
	every path in [".git/COMMIT_EDITMSG", ".git/info/exclude", ".git/hooks", ".github/hooks/x", "src/config", ".gitconfig"] {
		count(ask) == 0 with input as starter.file_input("Edit", path)
		count(ask) == 0 with input as starter.bash_input([starter.redirected(starter.cmd("echo", ["x"]), ">>", path)])
	}
	count(ask) == 0 with input as starter.file_input("Read", ".git/config")
	count(ask) == 0 with input as starter.bash_input([starter.redirected(starter.cmd("cat", []), "<", ".git/config")])
}

test_a_tool_path_with_white_space_at_an_end_asks if {
	every path in [" /etc/hosts", "\t/etc/hosts", "/etc/hosts ", "\n../y", " src/a.ts"] {
		{"id": "outside-workspace", "msg": "writes to a path that the engine cannot resolve"} in ask with input as starter.file_input("Write", path)
	}
	count(ask) == 0 with input as starter.file_input("Write", "src/a b.ts")
}

targeting(name, args, targets) := object.union(starter.cmd(name, args), {"targets": [starter.as_word(t) | some t in targets]})

test_a_copy_a_move_a_link_or_a_tee_to_a_git_hook_or_to_the_git_config_asks if {
	every path in [".git/hooks/pre-commit", ".git/config", "/tmp/x/.git/hooks/pre-push", "sub/.git/config"] {
		ask == {later} with input as starter.bash_input([targeting("cp", ["x", path], [path])])
		ask == {later} with input as starter.bash_input([targeting("tee", [path], [path])])
	}
	ask == {later} with input as starter.bash_input([targeting("cp", ["x", ".git/hooks/"], [".git/hooks/"])])
	every path in ["src/b.ts", ".git/COMMIT_EDITMSG", "/tmp/other/x", ".github/hooks/x"] {
		count(ask) == 0 with input as starter.bash_input([targeting("cp", ["x", path], [path])])
	}
	remote := object.union(targeting("cp", ["x", ".git/config"], [".git/config"]), {"remote": true})
	count(ask) == 0 with input as starter.bash_input([remote])
}

in_shop(c) := object.union(starter.bash_input([c]), {"workspace": {"root": "/Users/alice/src/shop"}})

test_a_copy_or_a_move_to_a_dot_file_of_the_home_directory_asks if {
	dot := {"id": "outside-workspace", "msg": "writes a dot file of the home directory"}
	every path in [starter.home("~/.zshrc"), starter.home("~/.ssh/authorized_keys"), starter.home("~/x/../.bashrc"), "/Users/alice/.zshrc", "/home/bob/.profile", "/root/.bashrc", "../../.zshrc"] {
		ask == {dot} with input as in_shop(object.union(targeting("mv", ["x", path], [path]), {"cwd": starter.shop}))
	}
	every path in [starter.home("~/Downloads/x"), starter.home("~/src/shop/.eslintrc"), ".env.local", "/Users/alice/src/shop/.prettierrc", "/tmp/.x", starter.expanded("$D/.zshrc", "variable")] {
		not dot in ask with input as in_shop(object.union(targeting("cp", ["x", path], [path]), {"cwd": starter.shop}))
	}
	at_home := object.union(starter.bash_input([object.union(targeting("cp", ["x", ".zshrc"], [".zshrc"]), {"cwd": {"kind": "absolute", "path": "/Users/alice"}})]), {"workspace": {"root": "/Users/alice"}})
	dot in ask with input as at_home
}

test_windows_system_and_temp_writes_ask if {
	every path in [
		`C:\Windows\System32\drivers\etc\hosts`,
		`C:\PROGRAM FILES (X86)\a.dll`,
		`C:\ProgramData\Cursor\hooks.json`,
		`C:\Users\dev\AppData\Local\Temp\x`,
		`D:\x`,
	] {
		ask == {outside} with input as {
			"tool": {"name": "Write", "input": {"file_path": path}},
			"workspace": {"root": `C:\Users\dev\w`},
			"os": "windows",
		}
	}
}

test_windows_project_paths_ignore_case_and_separators if {
	every path in [`c:/users/DEV/W/src/a.ts`, `C:\USERS\dev\w\a.ts`, `src\a.ts`] {
		count(ask) == 0 with input as {
			"tool": {"name": "Write", "input": {"file_path": path}},
			"workspace": {"root": `C:\Users\dev\w`},
			"os": "windows",
		}
	}
}
