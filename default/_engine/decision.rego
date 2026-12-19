package arbiter.starter

import rego.v1

# The helpers after `decision` are shared by the six starter policies.

default decision := {"verdict": "ALLOW", "policy_id": null, "reason": "", "matched": [], "opaque": []}

decision := {
	"verdict": matched[0].verdict,
	"policy_id": matched[0].policy_id,
	"reason": matched[0].reason,
	"matched": matched,
	"opaque": opaque,
} if {
	count(matched) > 0
	not asks_for_opaque
}

decision := {
	"verdict": "ASK",
	"policy_id": null,
	"reason": concat("", ["not checked: the command has a part the engine cannot read (", opaque[0], ")"]),
	"matched": matched,
	"opaque": opaque,
} if {
	asks_for_opaque
}

asks_for_opaque if {
	count(opaque) > 0
	not blocks
}

blocks if matched[0].verdict == "BLOCK"

# The reason codes of the opaque stages, from `OPAQUE_REASONS` of `shell/model.ts`.
opaque := sort({c.opaque | some k, c in shell_commands; is_string(c.opaque); not excused(k, c)})

excused(k, c) if sources_project_file(k, c)

excused(k, _) if {
	enabled("pipe-to-shell")
	k in data.arbiter.starter.pipe_to_shell.download_runs
}

# A program that reads one fixed file of the project as its input: a shell or an
# interpreter that runs it, and a program that is not in the table of
# `shell/given.ts`. The file is not read.
excused(_, c) if {
	c.opaque in {"piped_program", "unlisted_program"}
	c.program.from == "file"
	path_class(c.cwd, c.program.path) == "inside"
}

# `source file` or `. file` with one fixed operand that names a path inside the
# workspace, as in `source .venv/bin/activate`. The operand has a `/`: a name
# with none is looked up in `PATH` first. The file is not read.
sources_project_file(k, c) if {
	c.opaque == "source"
	count(c.args) == 1
	count(c.args[0].expands) == 0
	contains(c.args[0].value, "/")
	count(c.wrappers) == 0
	count(c.redirections) == 0
	not in_pipeline(k)
	path_class(c.cwd, c.args[0]) == "inside"
}

in_pipeline(k) if {
	some p in shell_pipelines
	some stage in p
	k >= stage.from
	k < stage.to
}

# Only an explicit `on: false` turns a starter off, so damaged or missing
# config data keeps every starter on.
enabled(id) if not data.arbiter.config.starter[id].on == false

verdict_names := ["BLOCK", "ASK"]

matched := [m |
	some h in sort(hits)
	m := {"policy_id": concat("", ["starter/", h[1]]), "verdict": verdict_names[h[0]], "reason": h[2]}
]

hits contains [0, "destructive-shell", r.msg] if {
	enabled("destructive-shell")
	some r in data.arbiter.starter.destructive_shell.deny
}

hits contains [1, "destructive-shell", r.msg] if {
	enabled("destructive-shell")
	some r in data.arbiter.starter.destructive_shell.ask
}

hits contains [0, "secret-files", r.msg] if {
	enabled("secret-files")
	some r in data.arbiter.starter.secret_files.deny
}

# The BLOCKs that the words of the call give as they are written, in the form of
# `matched`. Their time grows with the words alone: the engine asks for them in a
# second query, and a call whose `decision` runs out of time still gets BLOCK for one.
direct := [m |
	some h in sort(direct_hits)
	m := {"policy_id": concat("", ["starter/", h[0]]), "verdict": "BLOCK", "reason": h[1]}
]

direct_hits contains ["destructive-shell", r.msg] if {
	enabled("destructive-shell")
	some r in data.arbiter.starter.destructive_shell.deny
}

direct_hits contains ["secret-files", r.msg] if {
	enabled("secret-files")
	some r in data.arbiter.starter.secret_files.direct
}

hits contains [1, "pipe-to-shell", r.msg] if {
	enabled("pipe-to-shell")
	some r in data.arbiter.starter.pipe_to_shell.ask
}

hits contains [1, "package-installs", r.msg] if {
	enabled("package-installs")
	some r in data.arbiter.starter.package_installs.ask
}

hits contains [1, "outside-workspace", r.msg] if {
	enabled("outside-workspace")
	some r in data.arbiter.starter.outside_workspace.ask
}

hits contains [1, "ask-before-push", r.msg] if {
	enabled("ask-before-push")
	some r in data.arbiter.starter.ask_before_push.ask
}

# The engine sends `tool.kind`. An input without it, such as a test input, gets
# the kind of its canonical tool name.
kinds_by_name := {
	"Bash": "shell",
	"Read": "read",
	"NotebookRead": "read",
	"Grep": "search",
	"Write": "write",
	"Edit": "write",
	"MultiEdit": "write",
	"NotebookEdit": "write",
}

tool_kind := input.tool.kind if {
	is_string(input.tool.kind)
} else := kinds_by_name[input.tool.name]

# The engine sends `os`. The default file systems of macOS and Windows ignore
# case, so `/Users/Me` and `/users/me` are one directory there.
ignores_case if input.os in {"darwin", "windows"}

windows if input.os == "windows"

fold_path(p) := lower(p) if ignores_case

fold_path(p) := p if not ignores_case

# On Windows `\` separates the parts and `C:\x` is absolute. On each other
# system `\` is a character of a file name, and to split on it there would let
# `x\y/../..` hide a climb out of the workspace.
posix_path(p) := p if not windows

posix_path(p) := rooted(unprefixed(replace(p, `\`, "/"))) if windows

# `\\?\C:\x`, `\\.\C:\x` and `FileSystem::C:\x` name the same file as `C:\x`.
unprefixed(p) := regex.replace(
	regex.replace(p, `(?i)^(microsoft\.powershell\.core/)?filesystem::`, ""),
	`^//[?.]/([A-Za-z]:)(/|$)`, "$1$2",
)

# `C:x` is `x` in the folder that drive `C:` is in. No command text names that folder.
drive_relative(t) if {
	windows
	regex.match(`^[A-Za-z]:[^/]`, posix_path(t))
}

rooted(p) := concat("", ["/", p]) if regex.match(`^[A-Za-z]:(/|$)`, p)

rooted(p) := p if not regex.match(`^[A-Za-z]:(/|$)`, p)

workspace_root := normalize_path(p) if {
	r := input.workspace.root
	is_string(r)
	p := fold_path(posix_path(r))
	startswith(p, "/")
}

root_prefix := "/" if workspace_root == "/"

root_prefix := concat("", [workspace_root, "/"]) if workspace_root != "/"

system_dirs := {
	"/", "/applications", "/library", "/system", "/users", "/volumes", "/bin",
	"/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/private",
	"/private/etc", "/private/tmp", "/private/var", "/proc", "/sbin", "/srv",
	"/sys", "/tmp", "/usr", "/usr/bin", "/usr/include", "/usr/lib", "/usr/libexec", "/usr/local",
	"/usr/local/bin", "/usr/local/lib", "/usr/local/sbin", "/usr/local/share", "/usr/sbin", "/usr/share", "/opt/homebrew",
	"/var", "/var/lib", "/var/log", "/c:", "/c:/windows", "/c:/program files",
	"/c:/users",
}

# Windows. The system folders of each drive, and each drive root. `/c` is the
# root of a drive as Git Bash writes it.
windows_system(path) if {
	windows
	regex.match(`^/[a-z](:(/(windows|program files|program files \(x86\)|programdata|users))?)?$`, path)
}

# Windows. A path below `%TEMP%` of a user.
windows_temp(path) if {
	windows
	regex.match(`^/[a-z]:/users/[^/]+/appdata/local/temp/.`, path)
}

home_dir(path) if regex.match(`(?i)^(/(home|users)/[^/]+|/root|/[a-z]:/users/[^/]+)$`, path)

project_root := workspace_root if {
	not lower(workspace_root) in system_dirs
	not windows_system(lower(workspace_root))
	not home_dir(workspace_root)
}

inside_workspace(path) if path == project_root

inside_workspace(path) if {
	project_root
	startswith(path, root_prefix)
}

# Where the word `w` of a command that runs in `cwd` names a path. This one
# function decides it for every starter policy, and `unknown` is not inside.
#   unknown  the value or the directory is not known
#   home     a home directory, and a `~` path or a path of a command that runs below `~` when it is not in the project
#   system   `/` or a system directory
#   root     the project root itself
#   git      a `.git` directory of the project, a path in one, or a glob in the project that matches `.git`
#   inside   below the project root
#   temp     below a temporary directory
#   loose    below a workspace root that is a home or system directory
#   outside  each other place
path_class(_, w) := home_class(w) if "home" in w.expands

path_class(_, w) := "unknown" if {
	unresolved(w)
	not "home" in w.expands
}

path_class(cwd, w) := climbed(cwd, w.value, class_at(w.value, base, place(cwd, base))) if {
	fixed_path(w)
	base := glob_base(w.value)
}

path_class(cwd, w) := "unknown" if {
	fixed_path(w)
	not place(cwd, glob_base(w.value))
}

path_class(_, w) := "unknown" if {
	not unresolved(w)
	not "home" in w.expands
	w.value == ""
}

# A `~` path is written out with the home directory first, and then judged as
# the absolute form of the same path is. Only a place in the project comes of
# that: each other `~` path stays `home`.
home_class(w) := class if {
	not unresolved(w)
	not w.unexpanded
	t := concat("", [workspace_home, trim_prefix(w.value, "~")])
	base := glob_base(t)
	class := climbed({"kind": "unknown"}, t, class_at(t, base, place({"kind": "unknown"}, base)))
	class in {"root", "git", "inside"}
} else := "home"

# The home directory that `~` and `$HOME` name: the one the workspace root is
# below. It is not known when the root is in no home directory, and when a
# command of the text can have another one (`rehomed` of `shell/model.ts`).
workspace_home := found[0][1] if {
	not input.shell.rehomed == true
	found := regex.find_all_string_submatch_n(`(?i)^(/(?:home|users)/[^/]+|/root|/[a-z]:/users/[^/]+)(?:/|$)`, workspace_root, 1)
	count(found) == 1
}

# Where the word `w` names a path: `place`, with a `~` path written out.
word_place(_, w) := place({"kind": "unknown"}, concat("", [workspace_home, trim_prefix(w.value, "~")])) if "home" in w.expands

word_place(cwd, w) := place(cwd, w.value) if not "home" in w.expands

fixed_path(w) if {
	not unresolved(w)
	not "home" in w.expands
	w.value != ""
}

class_at(t, base, at) := "home" if {
	at.kind == "home"
} else := "home" if {
	at.below_home
	not inside_workspace(at.path)
} else := "unknown" if {
	at.kind == "relative"
} else := "system" if {
	lower(at.path) in system_dirs
} else := "system" if {
	windows_system(lower(at.path))
} else := "home" if {
	home_dir(at.path)
} else := "root" if {
	base == t
	at.path == project_root
} else := "git" if {
	inside_workspace(at.path)
	names_git(t, at)
} else := "inside" if {
	inside_workspace(at.path)
} else := "temp" if {
	regex.match(`^/(private/)?(tmp|var/tmp|var/folders)/.`, at.path)
} else := "temp" if {
	windows_temp(at.path)
} else := "temp" if {
	# A wildcard for the files of `%TEMP%`: `base` is the folder itself.
	base != t
	windows_temp(concat("/", [at.path, "x"]))
} else := "loose" if {
	startswith(at.path, root_prefix)
} else := "outside"

# A glob part that can be `..` is judged as `..`: `.?/*` is `../*` in bash 3.2,
# sh and dash. The class is that of the path with `..` in the place of each such
# part when it is a place outside, and `unknown` in each other case. Only the two
# classes that a policy can allow change: each other class is judged already.
climbed(_, t, class) := class if not climbs(t, class)

climbed(cwd, t, class) := up_class(cwd, t) if climbs(t, class)

climbs(t, class) if {
	class in {"inside", "temp"}
	some part in split(posix_path(t), "/")
	dots_glob(part)
}

up_class(cwd, t) := class if {
	up := concat("/", [up_part(part) | some part in split(posix_path(t), "/")])
	base := glob_base(up)
	class := class_at(up, base, place(cwd, base))
	class in {"home", "system", "outside"}
} else := "unknown"

up_part(part) := ".." if dots_glob(part)

up_part(part) := part if not dots_glob(part)

# True when a shell can put `.` or `..` in the place of the glob `part`. The
# rules are those of bash 3.2, of dash and of POSIX (2.13.3). A name that starts
# with a dot is matched only by a pattern that starts with a dot, and POSIX does
# not say whether a bracket expression with a dot in it, as in `[.]?`, counts as
# one: it does here. After that first dot the pattern must be able to match no
# character or one dot, so it has only `*` and at most one more unit. zsh never
# gives the two names, and bash 5.2 and later do not with `globskipdots`.
dots_glob(part) if {
	regex.match(`[*?\[]`, part)
	units := regex.find_n(`(?s)\[!?\]?[^\]]*\]|.`, part, -1)
	dot_unit(units[0])
	rest := [u | some k, u in units; k > 0; u != "*"]
	count(rest) < 2
	not no_dot_unit(rest)
}

dot_unit(".")

dot_unit(u) if {
	startswith(u, "[")
	not startswith(u, "[!")
	contains(u, ".")
}

# A unit that is one character and never a dot: a plain character, a bracket
# expression of letters and digits, or `[!...]` with a dot in it. `[^.]` is not
# here: dash reads its `^` as a character of the set.
no_dot_unit([u]) if regex.match(`^[^.?\[\\]$`, u)

no_dot_unit([u]) if regex.match(`^\[([A-Za-z0-9_](-[A-Za-z0-9_])?)+\]$`, u)

no_dot_unit([u]) if regex.match(`^\[![^\[]*\.[^\[]*\]$`, u)

names_git(_, at) if ".git" in split(lower(at.path), "/")

names_git(t, _) if ".git" in split(lower(posix_path(t)), "/")

# `.*`, `.g*`, `.[!.]*` and `.??*` match `.git`. A glob that does not start
# with a dot does not match a name that does.
names_git(t, _) if {
	some part in split(posix_path(t), "/")
	startswith(part, ".")
	regex.match(`[*?\[]`, part)
	pattern := replace(replace(replace(replace(part, ".", `\.`), "*", ".*"), "?", "."), "[!", "[^")
	regex.match(concat("", ["^(?i:", pattern, ")$"]), ".git")
}

glob_base(t) := t if {
	drive_relative(t)
} else := p if {
	regex.match(`[*?\[]`, t)
	written := posix_path(t)
	comps := split(written, "/")
	globs := [k | some k, c in comps; regex.match(`[*?\[]`, c)]
	p := non_empty(concat("/", array.slice(comps, 0, min(globs))), written)
} else := t

non_empty(p, _) := p if p != ""

non_empty("", t) := "/" if startswith(t, "/")

non_empty("", t) := "." if not startswith(t, "/")

# The shell command of the call as the engine parsed it: `shell/model.ts` has
# the structure. The policies read this and never the command text.
default shell_commands := []

shell_commands := input.shell.commands if is_array(input.shell.commands)

default shell_pipelines := []

shell_pipelines := input.shell.pipelines if is_array(input.shell.pipelines)

stage_commands(stage) := array.slice(shell_commands, stage.from, stage.to)

# A word whose value the parser does not know. A word with `home` or `glob`
# only names a place the policies can judge.
unresolved(w) if {
	some kind in w.expands
	not kind in {"home", "glob"}
}

# Where the text `v` of a word is as a path, for a command that runs in `cwd`.
# The result is undefined when that directory is not known.
place(_, v) := {"kind": "absolute", "path": normalize_path(q)} if {
	q := fold_path(posix_path(v))
	startswith(q, "/")
}

place(cwd, v) := {"kind": "absolute", "path": normalize_path(concat("/", [fold_path(cwd.path), q]))} if {
	q := fold_path(posix_path(v))
	not startswith(q, "/")
	not drive_relative(v)
	cwd.kind == "absolute"
}

place(cwd, v) := {"kind": "relative", "path": normalize_path(concat("/", [cwd.path, q]))} if {
	q := fold_path(posix_path(v))
	not startswith(q, "/")
	not drive_relative(v)
	cwd.kind == "relative"
}

place(cwd, v) := {"kind": "home", "path": ""} if {
	not startswith(fold_path(posix_path(v)), "/")
	not drive_relative(v)
	cwd.kind == "home"
	not workspace_home
}

# A directory below `~`, as `cd ~/src/shop` gives it. `below_home` keeps a path
# that is not in the project in the class `home`.
place(cwd, v) := {"kind": "absolute", "path": normalize_path(concat("/", [workspace_home, fold_path(cwd.path), q])), "below_home": true} if {
	q := fold_path(posix_path(v))
	not startswith(q, "/")
	not drive_relative(v)
	cwd.kind == "home"
}

# `hidden`: an unknown option before the subcommand can take the next word as
# its value, so the first operand can be the subcommand too. See
# `CommandUse.hidden` of `shell/model.ts`.
actions_of(c) := {c.use.action} | {w.value | c.use.hidden; some k, w in c.use.operands; k == 0}

where(c, msg) := msg if not c.remote

where(c, msg) := concat("", [msg, " (in a command for another machine or a container)"]) if c.remote

path_parts(p) := [c | some c in split(p, "/"); c != ""; c != "."]

# An absolute path that is its own normal form: no empty part, no part that
# starts with a dot, no slash at the end.
plain_absolute := `^(/[^/.][^/]*)+$`

# Collapses `.`, `..` and repeated slashes without touching the file system.
normalize_path(p) := p if regex.match(plain_absolute, p)

normalize_path(p) := concat("", ["/", concat("/", kept_parts(path_parts(p)).names)]) if {
	startswith(p, "/")
	not regex.match(plain_absolute, p)
}

normalize_path(p) := relative_or_dot(concat("/", array.concat(ups, kept.names))) if {
	not startswith(p, "/")
	kept := kept_parts(path_parts(p))
	ups := [".." | kept.ups > 0; some _ in numbers.range(1, kept.ups)]
}

relative_or_dot(rel) := rel if rel != ""

relative_or_dot("") := "."

# The names that stay after each `..` removed the name before it, and the
# number of `..` parts that had no name to remove.
kept_parts(parts) := {"names": parts, "ups": 0} if not ".." in parts

# The level of a part is the directory depth after it. The name at level `d`
# stays when the path never goes below `d` again, which makes it the part after
# the last position at level `d - 1`. One sort finds that position for every level.
kept_parts(parts) := {"names": names, "ups": 0 - lowest} if {
	".." in parts
	levels := part_levels(parts)
	marks := sort(array.concat([[0, -1]], [[level, k] | some k, level in levels]))
	lowest := marks[0][0]
	final := levels[count(levels) - 1]
	names := [parts[k + 1] |
		some at, [level, k] in marks
		level < final
		last_of_level(marks, at)
	]
}

last_of_level(marks, at) if at == count(marks) - 1

last_of_level(marks, at) if marks[at + 1][0] != marks[at][0]

# `levels[k]` is `k + 1` less two for each `..` at or before part `k`. The parts
# between two `..` have the same count, so one pass over those runs gives it.
part_levels(parts) := [level |
	ups := [k | some k, c in parts; c == ".."]
	edges := array.concat(array.concat([0], ups), [count(parts)])
	some m, from in edges
	m + 1 < count(edges)
	to := edges[m + 1]
	to > from
	some k in numbers.range(from, to - 1)
	level := (k + 1) - (2 * m)
]
