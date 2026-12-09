package arbiter.starter.outside_workspace

import data.arbiter.starter
import rego.v1

# A write tool gives a path that the tool does not expand, so a `~` path is
# never inside the root. A relative path is below the workspace root.
ask contains {"id": "outside-workspace", "msg": "writes outside the project root"} if {
	root := starter.workspace_root
	some p in targets
	asks(tool_word(p), {"kind": "absolute", "path": root})
}

targets contains p if {
	starter.tool_kind == "write"
	some key in ["file_path", "notebook_path"]
	p := input.tool.input[key]
	is_string(p)
	p != ""
}

targets contains p if {
	starter.tool_kind == "write"
	some p in input.tool.input.file_paths
	is_string(p)
	p != ""
}

# A path with white space at its start or its end: one harness removes it and
# another does not, so the engine does not know which file the tool writes.
ask contains {"id": "outside-workspace", "msg": "writes to a path that the engine cannot resolve"} if {
	starter.workspace_root
	some p in targets
	trim_space(p) != p
}

tool_word(p) := {"value": p, "expands": []} if not startswith(p, "~")

tool_word(p) := {"value": p, "expands": ["home"], "unexpanded": true} if startswith(p, "~")

# A redirection that writes a file is a write of that file. A device such as
# `/dev/null` is not a file of the user.
ask contains {"id": "outside-workspace", "msg": msg} if {
	starter.workspace_root
	some c in starter.shell_commands
	some r in c.redirections
	writes(r)
	not device(r.target)
	asks(r.target, c.cwd)
	msg := message(starter.path_class(c.cwd, r.target))
}

# A command that edits a file in place writes that file: `sed -i`, `perl -i`,
# `ruby -i`, `gawk -i inplace`. `shell/in-place.ts` reads which words are the files.
ask contains {"id": "outside-workspace", "msg": msg} if {
	starter.workspace_root
	some c in starter.shell_commands
	some w in c.writes
	asks(w, c.cwd)
	msg := message(starter.path_class(c.cwd, w))
}

# A hook or the config file of a `.git` directory of the project runs a program
# later, outside the call: git runs each hook, and the config names programs.
ask contains {"id": "outside-workspace", "msg": "writes a hook or the config of a .git directory"} if {
	root := starter.workspace_root
	some p in targets
	runs_later(tool_word(p), {"kind": "absolute", "path": root})
}

ask contains {"id": "outside-workspace", "msg": "writes a hook or the config of a .git directory"} if {
	starter.workspace_root
	some c in starter.shell_commands
	some w in written(c)
	runs_later(w, c.cwd)
}

# The file that `cp`, `mv`, `install`, `ln` or `tee` writes is judged at two
# places only: a hook or the config of a `.git` directory, and a dot file of
# the home directory, such as `~/.zshrc`. A shell or a program runs these later.
ask contains {"id": "outside-workspace", "msg": "writes a hook or the config of a .git directory"} if {
	starter.workspace_root
	some c in starter.shell_commands
	not c.remote
	some w in c.targets
	holds_hooks(w, c.cwd)
}

holds_hooks(w, cwd) if runs_later(w, cwd)

holds_hooks(w, cwd) if hooks_directory(w, cwd)

# `cp -t .git/hooks x` and `cp x .git/hooks`.
hooks_directory(w, cwd) if {
	starter.path_class(cwd, w) == "git"
	regex.match(`(?i)/\.git/(.+/)?hooks$`, starter.word_place(cwd, w).path)
}

ask contains {"id": "outside-workspace", "msg": "writes a dot file of the home directory"} if {
	some c in starter.shell_commands
	not c.remote
	some w in c.targets
	home_dotfile(w, c.cwd)
}

home_dotfile(w, cwd) if {
	"home" in w.expands
	not starter.unresolved(w)
	starter.path_class(cwd, w) == "home"
	regex.match(`^/~/\.[^/]`, starter.normalize_path(concat("", ["/", w.value])))
}

home_dotfile(w, cwd) if {
	not "home" in w.expands
	not starter.unresolved(w)
	at := starter.place(cwd, w.value)
	at.kind == "absolute"
	not starter.inside_workspace(at.path)
	regex.match(`(?i)^(/(home|users)/[^/]+|/root|/[a-z]:/users/[^/]+)/\.[^/]`, at.path)
}

written(c) := array.concat([r.target | some r in c.redirections; writes(r)], c.writes)

runs_later(w, cwd) if {
	starter.path_class(cwd, w) == "git"
	at := starter.word_place(cwd, w)
	regex.match(`(?i)/\.git/(.+/)?(hooks/.+|config)$`, at.path)
}

message("unknown") := "writes to a path that the engine cannot resolve"

message(class) := "writes outside the project root" if class != "unknown"

asks(w, cwd) if starter.path_class(cwd, w) in {"unknown", "home", "system", "temp", "outside"}

asks(w, cwd) if {
	starter.path_class(cwd, w) == "loose"
	not starter.home_dir(starter.workspace_root)
}

asks(w, cwd) if {
	starter.path_class(cwd, w) == "loose"
	starter.home_dir(starter.workspace_root)
	at := starter.place(cwd, w.value)
	startswith(trim_prefix(at.path, starter.root_prefix), ".")
}

writes(r) if r.op in {">", ">>", ">|", "<>", "&>", "&>>"}

# `>&file` writes a file, and `>&2` copies a descriptor.
writes(r) if {
	r.op == ">&"
	not regex.match(`^([0-9]+|-)$`, r.target.value)
}

device(w) if {
	count(w.expands) == 0
	regex.match(`^/dev/(null|stdout|stderr|tty|fd/[0-9]+)$`, w.value)
}
