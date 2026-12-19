package arbiter.starter.destructive_shell

import data.arbiter.starter
import rego.v1

hit(msg) := {"id": "destructive-shell", "msg": msg}

hit_home := hit("rm -rf on a home path")

hit_unresolved := hit("rm -rf on a path that the engine cannot resolve")

hit_given := hit("rm -rf on paths that another command gives")

rm(args) := starter.cmd("rm", args)

denied(commands) := found if {
	found := deny with input as starter.bash_input(commands)
}

asked(commands) := found if {
	found := ask with input as starter.bash_input(commands)
}

in_dir(path) := starter.cmd_in("rm", ["-rf", "Library", "etc"], {"kind": "absolute", "path": path})

no_root(commands) := {"tool": {"name": "Bash", "kind": "shell", "input": {}}, "shell": {"commands": commands, "pipelines": []}}

on(os) := object.union(starter.bash_input([rm(["-rf", "/TMP/X/build", "/ETC"])]), {"os": os, "workspace": {"root": "/tmp/x"}})

test_a_home_word_blocks if {
	denied([rm(["-rf", starter.home("~")])]) == {hit_home}
	denied([rm(["-r", starter.home("~/x")])]) == {hit_home}
	denied([rm(["--recursive", "--", starter.home("~/x")])]) == {hit_home}
	denied([rm([starter.home("~"), "-fR"])]) == {hit_home}
	denied([rm(["-rf", "/Users/dev"])]) == {hit_home}
	denied([starter.cmd("grm", ["-rf", starter.home("~")])]) == {hit_home}
	denied([rm(["-rf", {"value": "~/$X", "expands": ["home", "variable"]}])]) == {hit_home}
}

test_a_quoted_tilde_is_a_file_name if {
	denied([rm(["-rf", "~"])]) == set()
}

test_each_place_has_its_reason if {
	denied([rm(["-rf", "/etc"])]) == {hit("rm -rf on a system path")}
	denied([rm(["-rf", "/var/../etc", "//"])]) == {hit("rm -rf on a system path")}
	denied([rm(["-rf", starter.expanded("/*", "glob")])]) == {hit("rm -rf on a system path")}
	denied([rm(["-rf", "/tmp/x"])]) == {hit("rm -rf on the project root")}
	denied([rm(["-rf", "."])]) == {hit("rm -rf on the project root")}
	denied([rm(["-rf", "/srv/app/y", "../../srv/app/y"])]) == {hit("rm -rf on a path outside the workspace")}
	denied([rm(["-rf", "/tmp/y", "../y"])]) == set()
	asked([rm(["-rf", "/tmp/y", "../y"])]) == {hit("rm -rf on a temporary directory")}
	denied([rm(["-rf", starter.expanded(".[!.]*", "glob")])]) == {hit("rm -rf on a .git directory")}
	denied([rm(["-rf", starter.expanded(".*/", "glob")])]) == {hit("rm -rf on a .git directory")}
	denied([rm(["-rf", starter.expanded("*/.git", "glob")])]) == {hit("rm -rf on a .git directory")}
	denied([rm(["-rf", ".git"])]) == {hit("rm -rf on a .git directory")}
	denied([rm(["-rf", starter.expanded(".g*", "glob")])]) == {hit("rm -rf on a .git directory")}
}

test_paths_in_the_workspace_have_no_verdict if {
	every args in [
		["-rf", "node_modules/"],
		["-rf", "./dist", "/tmp/x/build"],
		["-rf", starter.expanded("*", "glob")],
		["-rf", starter.expanded("/tmp/x/*", "glob")],
	] {
		denied([rm(args)]) == set()
		asked([rm(args)]) == set()
	}
	asked([rm(["-f", starter.home("~/x")])]) == {hit("rm of a file outside the workspace")}
	asked([rm(["-f", "/tmp/y/a.txt", "build/a.txt"])]) == set()
	denied([starter.cmd("echo", ["rm", "-rf", starter.home("~")])]) == set()
	denied([starter.cmd("git", ["rm", "-r", starter.home("~/x")])]) == set()
}

test_a_relative_target_is_placed_by_the_directory_of_the_command if {
	denied([in_dir("/Users/dev")]) == {hit("rm -rf on a path outside the workspace")}
	denied([in_dir("/")]) == {hit("rm -rf on a system path")}
	denied([in_dir("/tmp/x/sub")]) == set()
	denied([starter.cmd_in("rm", ["-rf", starter.expanded("*", "glob")], {"kind": "home", "path": "."})]) == {hit_home}
	denied([starter.cmd_in("rm", ["-rf", "build"], {"kind": "unknown"})]) == set()
	asked([starter.cmd_in("rm", ["-rf", "build"], {"kind": "unknown"})]) == {hit_unresolved}
	asked([starter.cmd_in("rm", ["-rf", "/tmp/x/build"], {"kind": "unknown"})]) == set()
}

test_a_target_the_parser_cannot_resolve_asks if {
	every kind in ["variable", "command", "brace", "user_home", "arithmetic", "placeholder", "dialect", "process"] {
		asked([rm(["-rf", starter.expanded("$X", kind)])]) == {hit_unresolved}
		denied([rm(["-rf", starter.expanded("$X", kind)])]) == set()
	}
	asked([rm(["-f", starter.expanded("$X", "variable")])]) == set()
	asked([rm([starter.expanded("$X", "variable")])]) == set()
}

test_an_option_the_parser_cannot_resolve_still_blocks_a_fixed_target if {
	denied([rm([starter.expanded("$F", "variable"), starter.home("~")])]) == {hit_home}
	denied([rm([starter.expanded("$F", "variable"), "build"])]) == set()
}

test_without_workspace_every_absolute_path_is_outside if {
	relative := {"kind": "relative", "path": "."}
	deny == {hit("rm -rf on a path outside the workspace")} with input as no_root([starter.cmd_in("rm", ["-rf", "/srv/app", "../x"], relative)])
	deny == set() with input as no_root([starter.cmd_in("rm", ["-rf", "build", "a/../b"], relative)])
}

test_paths_compare_without_case_where_the_file_system_does if {
	deny == {hit("rm -rf on a system path")} with input as on("darwin")
	deny == {hit("rm -rf on a system path"), hit("rm -rf on a path outside the workspace")} with input as on("linux")
}

test_xargs_rm_asks_and_blocks_on_a_path_an_earlier_stage_names if {
	fed := starter.from_stdin(rm(["-rf"]))
	ask == {hit_given} with input as starter.piped_input([starter.cmd("ls", []), fed])
	deny == set() with input as starter.piped_input([starter.cmd("ls", []), fed])
	deny == {hit_home} with input as starter.piped_input([starter.cmd("echo", [starter.home("~")]), fed])
	deny == {hit("rm -rf on a system path")} with input as starter.piped_input([starter.cmd("printf", ["/etc"]), starter.cmd("cat", []), fed])
	ask == set() with input as starter.piped_input([starter.cmd("ls", []), starter.from_stdin(rm(["-f"]))])
}

# A stage is judged by the stages after it: a path outside the workspace only
# blocks when a later stage removes recursively, a home path when any later
# stage deletes.
test_each_earlier_stage_is_judged_by_the_deleting_stages_after_it if {
	rf := starter.from_stdin(rm(["-rf"]))
	plain := starter.from_stdin(rm([]))
	outside := hit("rm -rf on a path outside the workspace")
	deny == {outside} with input as starter.piped_input([starter.cmd("printf", ["/srv/app/y"]), rf, starter.cmd("printf", ["/srv/app/z"]), plain])
	deny == {outside, hit_home} with input as starter.piped_input([starter.cmd("printf", ["/srv/app/y"]), rf, starter.cmd("echo", [starter.home("~")]), plain])
	deny == set() with input as starter.piped_input([starter.cmd("printf", ["/srv/app/y"]), plain])
	deny == set() with input as starter.piped_input([rf, starter.cmd("printf", ["/srv/app/y"])])
}

test_find_delete_is_judged_by_its_start_paths if {
	denied([starter.cmd("find", [starter.home("~"), "-name", "x", "-delete"])]) == {hit_home}
	denied([starter.cmd("find", ["/etc", "/srv/app/y", "-delete"])]) == {hit("rm -rf on a system path"), hit("rm -rf on a path outside the workspace")}
	denied([starter.cmd("find", [".", "-delete"])]) == {hit("rm -rf on the project root")}
	denied([starter.cmd("find", [".", "-name", "*.pyc", "-delete"])]) == set()
	denied([starter.cmd("find", [starter.home("~"), "-name", "x"])]) == set()
	asked([starter.cmd("find", [starter.expanded("$D", "variable"), "-delete"])]) == {hit_unresolved}
}

test_a_tool_with_no_shell_structure_gives_no_verdict if {
	deny == set() with input as {"tool": {"name": "Read", "input": {"file_path": "~"}}}
	deny == set() with input as {"tool": {"name": "Bash", "input": {"command": "rm -rf ~"}}}
}

mv(args) := starter.cmd("mv", args)

hit_move_block := hit("mv of a home or system directory")

test_mv_of_the_home_directory_or_a_system_directory_blocks if {
	every source in [starter.home("~"), starter.home("~/"), starter.expanded("~/*", "home"), "/Users/dev", "/etc", "/usr", "/usr/local/bin", "/opt/homebrew", "/"] {
		denied([mv([source, "/tmp/y"])]) == {hit_move_block}
	}
	denied([mv(["a", starter.home("~"), "b"])]) == {hit_move_block}
	denied([mv(["a", starter.home("~")])]) == set()
}

test_mv_asks_by_the_class_of_its_source if {
	asked([mv([starter.home("~/Documents"), "/tmp/y"])]) == {hit("mv of a path in the home directory that is outside the workspace")}
	asked([mv([starter.home("~/.ssh"), starter.home("~/.ssh.bak")])]) == {hit("mv of a path in the home directory that is outside the workspace")}
	asked([mv([".", "/tmp/y"])]) == {hit("mv of the project root")}
	asked([mv(["/tmp/x", "/tmp/y"])]) == {hit("mv of the project root")}
	asked([mv([".git", "/tmp/y"])]) == {hit("mv of a .git directory")}
	asked([mv(["sub/.git/hooks", "/tmp/y"])]) == {hit("mv of a .git directory")}
	asked([mv(["/usr/local/share/x", "/tmp/y"])]) == {hit("mv of a path outside the workspace")}
	asked([mv(["../../srv/y", "."])]) == {hit("mv of a path outside the workspace")}
	asked([mv([starter.expanded("~/.ssh{,.bak}", "home")])]) == {hit("mv of a path in the home directory that is outside the workspace")}
	every args in [["src/a.ts", "src/b.ts"], ["a", "/etc"], ["/tmp/y/a", "."], [starter.expanded("$F", "variable"), "b"]] {
		asked([mv(args)]) == set()
		denied([mv(args)]) == set()
	}
}

at_home(args) := object.union(starter.bash_input([starter.cmd_in("mv", args, {"kind": "absolute", "path": "/Users/dev"})]), {"workspace": {"root": "/Users/dev"}})

test_mv_of_a_hidden_file_of_a_home_directory_that_is_the_workspace_asks if {
	ask == {hit("mv of a hidden file of a home or system directory")} with input as at_home([".ssh", "/tmp/y"])
	count(ask) == 0 with input as at_home(["notes.txt", "old/"])
}

given_by_find(c, at) := object.union(c, {"finder": at})

test_mv_of_the_names_a_find_gives_is_judged_at_the_start_paths_of_the_find if {
	placed := starter.expanded("{}", "placeholder")
	denied([starter.cmd("find", [starter.home("~"), "-name", "x"]), given_by_find(mv([placed, "/tmp/y"]), 0)]) == {hit_move_block}
	asked([starter.cmd("find", ["/srv/a", "-name", "x"]), given_by_find(mv([placed, "."]), 0)]) == {hit("mv of a path outside the workspace")}
	into_here := object.union(mv([]), {"use": {"program": "mv", "action": "", "options": ["target"], "values": {"target": starter.word(".")}, "operands": [], "unknown": false}})
	asked([starter.cmd("find", ["/srv/a", "-name", "x"]), given_by_find(starter.from_stdin(into_here), 0)]) == {hit("mv of a path outside the workspace")}
	asked([starter.cmd("find", ["src", "-name", "x"]), given_by_find(mv([placed, "build/"]), 0)]) == set()
}

hit_force := hit("git push --force writes over the history of the remote")

test_a_forced_push_asks_whatever_ask_before_push_is if {
	every args in [["push", "--force"], ["push", "-f", "origin", "main"], ["push", "--force-with-lease"], ["push", "origin", "+main"], ["push", "origin", "+a:b"]] {
		asked([starter.cmd("git", args)]) == {hit_force}
	}
	every args in [["push"], ["push", "origin", "main"], ["push", "-u", "origin", "a+b"], ["commit", "-m", "+x", "--force"], ["fetch", "--force"]] {
		asked([starter.cmd("git", args)]) == set()
	}
	forced := starter.bash_input([starter.cmd("git", ["push", "--force"])])
	off := starter.decision with input as forced with data.arbiter.config as {"starter": {"ask-before-push": {"on": false}}}
	[off.verdict, off.policy_id] == ["ASK", "starter/destructive-shell"]
}

test_a_push_that_deletes_on_the_remote_asks_whatever_ask_before_push_is if {
	removed := hit("git push deletes a branch or a tag of the remote")
	every args in [["push", "--delete", "origin", "main"], ["push", "origin", "--delete", "feature/x"], ["push", "origin", ":feature/x"], ["push", "--mirror"], ["push", "--mirror", "origin"]] {
		asked([starter.cmd("git", args)]) == {removed}
	}
	every args in [["push", "--prune", "origin"], ["push", "--force-if-includes", "origin", "main"], ["push", "origin", "HEAD:main"], ["branch", "-d", "x"], ["fetch", "--mirror"]] {
		asked([starter.cmd("git", args)]) == set()
	}
	off := starter.decision with input as starter.bash_input([starter.cmd("git", ["push", "origin", ":main"])]) with data.arbiter.config as {"starter": {"ask-before-push": {"on": false}}}
	[off.verdict, off.policy_id] == ["ASK", "starter/destructive-shell"]
}

in_shop(commands) := object.union(starter.bash_input(commands), {"workspace": {"root": "/Users/alice/src/shop"}})

shop_rm(args) := starter.cmd_in("rm", args, starter.shop)

test_a_recursive_rm_in_the_project_is_judged_the_same_in_each_written_form if {
	every target in [starter.home("~/src/shop/dist"), "/Users/alice/src/shop/dist", "dist", "src/../dist", starter.home("~/src/shop/src/../dist")] {
		deny == set() with input as in_shop([shop_rm(["-rf", target])])
		ask == set() with input as in_shop([shop_rm(["-rf", target])])
	}
	deny == set() with input as in_shop([starter.cmd_in("rm", ["-rf", "dist"], {"kind": "home", "path": "src/shop"})])
	every target in [starter.home("~/src/shop/../other"), starter.home("~/Documents"), starter.home("~")] {
		deny == {hit_home} with input as in_shop([shop_rm(["-rf", target])])
	}
	deny == {hit("rm -rf on a path outside the workspace")} with input as in_shop([shop_rm(["-rf", "../other"])])
	every target in [starter.home("~/src/shop"), "/Users/alice/src/shop", "."] {
		deny == {hit("rm -rf on the project root")} with input as in_shop([shop_rm(["-rf", target])])
	}
	deny == {hit("rm -rf on a .git directory")} with input as in_shop([shop_rm(["-rf", starter.home("~/src/shop/.git")])])
	deny == {hit_home} with input as object.union(in_shop([shop_rm(["-rf", starter.home("~/src/shop/dist")])]), {"shell": {"commands": [shop_rm(["-rf", starter.home("~/src/shop/dist")])], "pipelines": [], "rehomed": true}})
}

shop_mv(args) := starter.cmd_in("mv", args, starter.shop)

test_mv_in_the_project_is_not_a_move_of_a_home_path if {
	ask == set() with input as in_shop([shop_mv([starter.home("~/src/shop/a"), starter.home("~/src/shop/b")])])
	ask == set() with input as in_shop([shop_mv([starter.home("~/src/shop/a/../b"), "c"])])
	deny == set() with input as in_shop([shop_mv([starter.home("~/src/shop/a/../b"), "c"])])
	ask == {hit("mv of the project root")} with input as in_shop([shop_mv([starter.home("~/src/shop"), "/tmp/y"])])
	deny == {hit_move_block} with input as in_shop([shop_mv([starter.home("~/src/shop/../.."), "/tmp/y"])])
}

hit_find_git := hit("find deletes in the project root with a test that can select .git")

named(c) := object.union(c, {"use": object.union(c.use, {"options": array.concat(c.use.options, ["named"])})})

unnamed(c) := object.union(c, {"use": object.union(c.use, {"options": [o | some o in c.use.options; o != "named"]})})

test_a_find_that_deletes_in_the_project_root_asks_unless_a_name_test_cannot_select_git if {
	asked([unnamed(starter.cmd("find", [".", "-name", ".git", "-delete"]))]) == {hit_find_git}
	asked([unnamed(starter.cmd("find", ["/tmp/x", "-type", "f", "-delete"]))]) == {hit_find_git}
	asked([starter.cmd("find", [".", "-name", "*.pyc", "-delete"])]) == set()
	asked([unnamed(starter.cmd("find", ["src", "-type", "f", "-delete"]))]) == set()
	asked([unnamed(starter.cmd("find", [".", "-name", ".git"]))]) == set()
	denied([unnamed(starter.cmd("find", [".", "-name", ".git", "-delete"]))]) == set()
	runs_rm := [unnamed(starter.cmd("find", [".", "-name", ".git"])), given_by_find(rm(["-rf", starter.expanded("{}", "placeholder")]), 0)]
	asked(runs_rm) == {hit_find_git}
}

test_a_find_whose_test_names_git_asks_at_each_start_path if {
	names_git := object.union(starter.cmd("find", ["src", "-name", ".git", "-delete"]), {"use": {"program": "find", "action": "", "options": ["delete", "filtered", "git"], "values": {}, "operands": [starter.word("src")], "unknown": false}})
	asked([names_git]) == {hit("find deletes a .git directory or files in one")}
	asked([starter.cmd("find", ["src", "-name", "*.pyc", "-delete"])]) == set()
}

test_a_kill_of_each_process_of_the_user_asks if {
	every args in [["-9", "-1"], ["--", "-1"], ["-TERM", "-1"], ["-s", "KILL", "-1"], ["-1", "-1"]] {
		ask == {{"id": "destructive-shell", "msg": "kill sends a signal to every process of the user"}} with input as starter.bash_input([starter.cmd("kill", args)])
	}
	every args in [["-1", "1234"], ["-9", "1234"], ["1234"], ["-1"]] {
		count(ask) == 0 with input as starter.bash_input([starter.cmd("kill", args)])
	}
}

test_each_program_that_removes_or_empties_a_file_is_judged_by_the_path_function_of_rm if {
	asked([starter.cmd("unlink", [starter.home("~/x")])]) == {hit("unlink of a file outside the workspace")}
	asked([starter.cmd("trash", ["/etc/x"])]) == {hit("trash of a file outside the workspace")}
	asked([starter.cmd("rmdir", [starter.home("~")])]) == {hit("rmdir of a file outside the workspace")}
	asked([starter.cmd("unlink", ["/tmp/x/build/a.o"])]) == set()
	denied([starter.cmd("srm", ["-r", starter.home("~")])]) == {hit_home}
	denied([starter.cmd("srm", [starter.home("~")])]) == set()
	denied([starter.cmd("unlink", [starter.home("~")])]) == set()
}

# One row for each form of `remote_deletes`, and the harmless form next to it.
test_a_cluster_or_cloud_command_that_deletes_asks_and_its_harmless_form_does_not if {
	every row in [
		["kubectl", ["delete", "ns", "prod"], "kubectl delete of a namespace deletes each object in it"],
		["kubectl", ["delete", "namespace", "prod"], "kubectl delete of a namespace deletes each object in it"],
		["kubectl", ["delete", "namespace/prod"], "kubectl delete of a namespace deletes each object in it"],
		["kubectl", ["-n", "prod", "delete", "ns", "x"], "kubectl delete of a namespace deletes each object in it"],
		["oc", ["delete", "namespaces", "a", "b"], "kubectl delete of a namespace deletes each object in it"],
		["kubectl", ["delete", "pods", "--all"], "kubectl delete --all deletes each object of the kind"],
		["kubectl", ["delete", "pods", "--all", "-A"], "kubectl delete --all deletes each object of the kind"],
		["terraform", ["destroy"], "terraform destroy deletes the resources of the state"],
		["terraform", ["-chdir=infra", "destroy", "-auto-approve"], "terraform destroy deletes the resources of the state"],
		["tofu", ["destroy"], "terraform destroy deletes the resources of the state"],
		["terragrunt", ["destroy"], "terraform destroy deletes the resources of the state"],
		["pulumi", ["destroy", "--yes"], "terraform destroy deletes the resources of the state"],
		["cdk", ["destroy", "MyStack"], "terraform destroy deletes the resources of the state"],
		["terraform", ["apply", "-destroy"], "terraform apply -destroy deletes the resources of the state"],
		["aws", ["s3", "rb", "s3://b", "--force"], "aws s3 rb --force deletes a bucket and each object in it"],
		["aws", ["--profile", "p", "s3", "rm", "s3://b/logs", "--recursive"], "aws s3 rm --recursive deletes each object below a prefix"],
		["docker", ["system", "prune", "-a"], "docker system prune -a deletes each image and container that is not in use"],
		["docker", ["system", "prune", "-af"], "docker system prune -a deletes each image and container that is not in use"],
		["docker", ["system", "prune", "--all", "--force"], "docker system prune -a deletes each image and container that is not in use"],
		["docker", ["volume", "prune"], "docker volume prune deletes the data of each volume that is not in use"],
		["docker", ["volume", "rm", "data"], "docker volume rm deletes the data of a volume"],
		["gcloud", ["compute", "instances", "delete", "vm-1"], "gcloud delete removes a cloud resource"],
		["gcloud", ["--project", "p", "container", "clusters", "delete", "c"], "gcloud delete removes a cloud resource"],
		["helm", ["uninstall", "svc"], "helm uninstall deletes a release and its objects"],
		["helm", ["-n", "prod", "delete", "svc"], "helm uninstall deletes a release and its objects"],
	] {
		ask == {{"id": "destructive-shell", "msg": row[2]}} with input as starter.bash_input([starter.cmd(row[0], row[1])])
	}
	every row in [
		["kubectl", ["get", "ns"]],
		["kubectl", ["get", "pods", "--all-namespaces"]],
		["kubectl", ["delete", "pod", "svc-abc"]],
		["kubectl", ["delete", "-f", "k8s/deploy.yaml"]],
		["kubectl", ["describe", "ns", "prod"]],
		["terraform", ["plan"]],
		["terraform", ["plan", "-destroy"]],
		["terraform", ["apply"]],
		["terraform", ["apply", "-auto-approve"]],
		["aws", ["s3", "ls"]],
		["aws", ["s3", "rb", "s3://b"]],
		["aws", ["s3", "rm", "s3://b/a.txt"]],
		["docker", ["ps"]],
		["docker", ["system", "df"]],
		["docker", ["system", "prune", "-f"]],
		["docker", ["volume", "ls"]],
		["docker", ["image", "prune", "-a"]],
		["gcloud", ["compute", "instances", "list"]],
		["helm", ["list"]],
		["helm", ["upgrade", "--install", "svc", "charts/svc"]],
		["echo", ["terraform", "destroy"]],
	] {
		count(ask) == 0 with input as starter.bash_input([starter.cmd(row[0], row[1])])
	}
	variable := starter.cmd("kubectl", ["delete", starter.expanded("$KIND", "variable"), "--all"])
	ask == {{"id": "destructive-shell", "msg": "kubectl delete --all deletes each object of the kind"}} with input as starter.bash_input([variable])
	remote := object.union(starter.cmd("terraform", ["destroy"]), {"remote": true})
	ask == {{"id": "destructive-shell", "msg": "terraform destroy deletes the resources of the state (in a command for another machine or a container)"}} with input as starter.bash_input([remote])
}

# Windows

on_windows(commands, root) := object.union(starter.bash_input(commands), {"os": "windows", "workspace": {"root": root}})

win_rm(path, root) := on_windows([starter.cmd("rm", ["-rf", path])], root)

test_windows_system_folders_are_system_paths if {
	every path in [
		`C:\Windows`,
		`c:\WINDOWS`,
		`C:/Program Files`,
		`C:\Program Files (x86)`,
		`C:\ProgramData`,
		`D:\Windows`,
		`C:\`,
		`D:\`,
		`D:`,
		"/c",
	] {
		d := deny with input as win_rm(path, `C:\w`)
		d == {{"id": "destructive-shell", "msg": "rm -rf on a system path"}}
	}
}

# A system folder is not a project, so its content is not inside the workspace.
test_windows_system_folder_is_not_a_project if {
	every root in [`C:\Program Files (x86)`, `C:\ProgramData`, `D:\`, `D:\Program Files`] {
		a := ask with input as win_rm(concat("", [trim_suffix(root, `\`), `\a`]), root)
		a == {{"id": "destructive-shell", "msg": "rm -rf in a home or system directory that is not a project"}}
	}
}

test_windows_temp_asks_as_temp if {
	every path in [
		`C:\Users\dev\AppData\Local\Temp\build`,
		`c:/users/DEV/appdata/local/temp/build`,
		`C:\Users\dev\AppData\Local\Temp\*`,
	] {
		i := win_rm(path, `C:\w`)
		count(deny) == 0 with input as i
		a := ask with input as i
		a == {{"id": "destructive-shell", "msg": "rm -rf on a temporary directory"}}
	}
}

# The temp folder itself and a climb out of it are not temporary paths.
test_windows_temp_folder_itself_blocks if {
	every path in [
		`C:\Users\dev\AppData\Local\Temp`,
		`C:\Users\dev\AppData\Local\Temp\..`,
		`C:\Users\dev\AppData\Local\Temp\x\..\..\y`,
		`C:\Users\dev\AppData\Local\Other`,
	] {
		count(deny) == 1 with input as win_rm(path, `C:\w`)
	}
}

test_temp_folders_of_windows_are_not_temp_elsewhere if {
	every os in ["darwin", "linux"] {
		i := object.union(starter.bash_input([starter.cmd("rm", ["-rf", "/c:/users/dev/appdata/local/temp/x"])]), {"os": os})
		count(deny) == 1 with input as i
	}
}

# `rm -rf` of the wildcard `path`, run in the project.
rm_in_project(path, cwd, root) := on_windows([starter.cmd_in("rm", ["-rf", starter.expanded(path, "glob")], {"kind": "absolute", "path": cwd})], root)

# A program of Windows keeps `\` in its words. A wildcard is judged by the folder before it.
test_windows_wildcards_with_backslashes if {
	every pair in [
		[`C:\*`, "rm -rf on a system path"],
		[`C:\Users\*`, "rm -rf on a system path"],
		[`C:\Windows\*`, "rm -rf on a system path"],
		[`C:\Program Files\*`, "rm -rf on a system path"],
		[`C:\Win*`, "rm -rf on a system path"],
		[`\*`, "rm -rf on a system path"],
		[`\\?\C:\Windows`, "rm -rf on a system path"],
		[`\\.\C:\`, "rm -rf on a system path"],
		[`//?/c:/users`, "rm -rf on a system path"],
		[`\\?\C:\Users\dev`, "rm -rf on a home path"],
		[`FileSystem::C:\Windows`, "rm -rf on a system path"],
		[`Microsoft.PowerShell.Core\FileSystem::C:\Windows`, "rm -rf on a system path"],
		[`filesystem::\\?\C:\Windows`, "rm -rf on a system path"],
		[`..\*`, "rm -rf on a path outside the workspace"],
		[`.\.g*`, "rm -rf on a .git directory"],
		[`src\..\.git`, "rm -rf on a .git directory"],
	] {
		path := pair[0]
		msg := pair[1]
		d := deny with input as rm_in_project(path, "/C:/w/p", `C:\w\p`)
		d == {{"id": "destructive-shell", "msg": msg}}
	}
}

test_windows_wildcards_inside_the_workspace_allow if {
	every path in [`src\*`, `.\build\*.tmp`, `C:\w\p\dist\*`, `\\?\C:\w\p\dist`] {
		i := rm_in_project(path, "/C:/w/p", `C:\w\p`)
		count(deny) == 0 with input as i
		count(ask) == 0 with input as i
	}
}

# `C:x` is `x` in the folder that drive `C:` is in, which no command text names.
test_windows_drive_relative_paths_ask if {
	every path in [`C:*`, `D:x`, `c:..\x`, `C:.git`] {
		i := rm_in_project(path, "/C:/w/p", `C:\w\p`)
		count(deny) == 0 with input as i
		a := ask with input as i
		a == {{"id": "destructive-shell", "msg": "rm -rf on a path that the engine cannot resolve"}}
	}
}

test_windows_drive_relative_paths_ask_in_each_folder if {
	every cwd in [{"kind": "relative", "path": "src"}, {"kind": "home", "path": ""}, {"kind": "home", "path": "x"}] {
		i := on_windows([starter.cmd_in("rm", ["-rf", `C:x`], cwd)], `C:\w\p`)
		count(deny) == 0 with input as i
		a := ask with input as i
		a == {{"id": "destructive-shell", "msg": "rm -rf on a path that the engine cannot resolve"}}
	}
}

# The project is below the home folder, so a folder below `~` has a known place. `C:x` does not.
test_windows_drive_relative_paths_ask_below_the_home_folder if {
	i := on_windows([starter.cmd_in("rm", ["-rf", `C:x`], {"kind": "home", "path": "y"})], `C:\Users\dev\p`)
	count(deny) == 0 with input as i
	a := ask with input as i
	a == {{"id": "destructive-shell", "msg": "rm -rf on a path that the engine cannot resolve"}}
}

# Off Windows `\` is a character of a name, and each of these is a file in the folder.
test_backslashes_are_names_elsewhere if {
	every os in ["darwin", "linux"] {
		every path in [`C:\*`, `..\*`, `\\?\C:\Windows`, `FileSystem::C:\Windows`, `C:x`, `.\.g*`] {
			i := object.union(rm_in_project(path, "/w/p", "/w/p"), {"os": os})
			count(deny) == 0 with input as i
			count(ask) == 0 with input as i
		}
	}
}
