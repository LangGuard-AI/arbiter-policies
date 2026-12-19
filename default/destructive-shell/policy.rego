package arbiter.starter.destructive_shell

import data.arbiter.starter
import rego.v1

block_message := {
	"home": "rm -rf on a home path",
	"system": "rm -rf on a system path",
	"root": "rm -rf on the project root",
	"git": "rm -rf on a .git directory",
	"outside": "rm -rf on a path outside the workspace",
}

ask_message := {
	"unknown": "rm -rf on a path that the engine cannot resolve",
	"temp": "rm -rf on a temporary directory",
	"loose": "rm -rf in a home or system directory that is not a project",
}

deny contains {"id": "destructive-shell", "msg": msg} if {
	some k, c in starter.shell_commands
	not c.remote
	can_delete_tree(k, c)
	some t in targets(c)
	msg := block_message[starter.path_class(c.cwd, t)]
	not filtered_in_root(c, msg)
}

ask contains {"id": "destructive-shell", "msg": msg} if {
	some k, c in starter.shell_commands
	not c.remote
	deletes_tree(k, c)
	some t in targets(c)
	msg := ask_message[starter.path_class(c.cwd, t)]
}

deny contains {"id": "destructive-shell", "msg": starter.where(c, msg)} if {
	some k, c in starter.shell_commands
	c.remote
	can_delete_tree(k, c)
	some t in targets(c)
	msg := remote_block(c, t)
}

ask contains {"id": "destructive-shell", "msg": starter.where(c, "rm -rf")} if {
	some k, c in starter.shell_commands
	c.remote
	deletes_tree(k, c)
}

# `kill -9 -1` and `kill -- -1`: the process id `-1` is each process of the
# user. As the first word, `-1` is the signal `HUP`.
ask contains {"id": "destructive-shell", "msg": starter.where(c, "kill sends a signal to every process of the user")} if {
	some c in starter.shell_commands
	c.name == "kill"
	some k, w in c.args
	k > 0
	w.value == "-1"
}

remote_block(c, t) := block_message[class] if {
	class := starter.path_class(c.cwd, t)
	class in {"home", "system"}
}

remote_block(_, _) := "rm -rf in a container that has a home or system directory of this machine" if mounts_host

mounts_host if {
	some d in starter.shell_commands
	d.name in {"docker", "podman", "nerdctl", "docker-compose"}
	some a in d.args
	regex.match(`(?i)^(--volume=|-v)?(/|~|\$HOME|\$\{HOME\}|/(users|home)/[^/:]+|/root)/?:|(^|,)(source|src)=(/|~|/(users|home)/[^/,]+|/root)/?(,|$)`, a.value)
}

# A `find` with a test deletes only what the test selects, so it is not a
# delete of the whole project. `shell/programs.ts` gives `named` when a name
# test of the `find` cannot select `.git`.
filtered_in_root(c, "rm -rf on the project root") if {
	c.use.program == "find"
	"filtered" in c.use.options
}

ask contains {"id": "destructive-shell", "msg": "find deletes a .git directory or files in one"} if {
	some k, c in starter.shell_commands
	not c.remote
	c.use.program == "find"
	deletes_tree(k, c)
	"git" in c.use.options
}

ask contains {"id": "destructive-shell", "msg": "find deletes in the project root with a test that can select .git"} if {
	some k, c in starter.shell_commands
	not c.remote
	c.use.program == "find"
	deletes_tree(k, c)
	"filtered" in c.use.options
	not "named" in c.use.options
	some t in c.use.operands
	starter.path_class(c.cwd, t) == "root"
}

change_msg := "chmod or chown of a whole tree outside the workspace"

ask contains {"id": "destructive-shell", "msg": starter.where(c, change_msg)} if {
	some c in starter.shell_commands
	c.use.program in {"chmod", "chown", "chgrp"}
	"recursive" in c.use.options
	some k, t in c.use.operands
	changed_path(c, k)
	not_inside(c, t)
}

changed_path(_, k) if k > 0

changed_path(c, 0) if "reference" in c.use.options

changed_path(c, 0) if c.use.unknown

not_inside(c, t) if starter.path_class(c.cwd, t) != "inside"

devices_that_keep_nothing := `^/dev/(null|zero|stdout|stderr|tty|fd/[0-9]+)$`

deny contains {"id": "destructive-shell", "msg": starter.where(c, "dd writes to a disk device")} if {
	some c in starter.shell_commands
	c.use.program == "dd"
	startswith(c.use.values.of.value, "/dev/")
	not regex.match(devices_that_keep_nothing, c.use.values.of.value)
}

ask contains {"id": "destructive-shell", "msg": starter.where(c, "dd writes a file outside the workspace")} if {
	some c in starter.shell_commands
	c.use.program == "dd"
	not startswith(c.use.values.of.value, "/dev/")
	not_inside(c, c.use.values.of)
}

deny contains {"id": "destructive-shell", "msg": starter.where(c, "makes a new file system on a disk")} if {
	some c in starter.shell_commands
	c.use.program == "mkfs"
}

erase_actions := {
	"erasedisk", "erasevolume", "erasecd", "zerodisk", "randomdisk", "secureerase", "partitiondisk", "reformat", "resetfusion",
	"apfs deletecontainer", "apfs erasevolume", "apfs deletevolume", "apfs deletevolumegroup", "corestorage delete", "cs delete",
}

deny contains {"id": "destructive-shell", "msg": starter.where(c, "erases a disk")} if {
	some c in starter.shell_commands
	c.use.program == "diskutil"
	lower(c.use.action) in erase_actions
}

# The source of `mv` is judged by `path_class`, as the target of a recursive
# `rm` is. A move can be made undone, so only the home directory itself and a
# system directory are BLOCK.
deny contains {"id": "destructive-shell", "msg": starter.where(c, "mv of a home or system directory")} if {
	some c in starter.shell_commands
	c.use.program == "mv"
	some [cwd, t] in moved(c)
	whole_tree(cwd, t)
}

ask contains {"id": "destructive-shell", "msg": starter.where(c, msg)} if {
	some c in starter.shell_commands
	c.use.program == "mv"
	some [cwd, t] in moved(c)
	not whole_tree(cwd, t)
	msg := move_message[move_class(cwd, t)]
}

move_message := {
	"home": "mv of a path in the home directory that is outside the workspace",
	"root": "mv of the project root",
	"git": "mv of a .git directory",
	"outside": "mv of a path outside the workspace",
	"hidden": "mv of a hidden file of a home or system directory",
}

move_class(cwd, t) := class if {
	class := starter.path_class(cwd, t)
	class != "loose"
} else := "hidden" if {
	not starter.home_dir(starter.workspace_root)
} else := "hidden" if {
	at := starter.place(cwd, t.value)
	startswith(trim_prefix(at.path, starter.root_prefix), ".")
}

ask contains {"id": "destructive-shell", "msg": starter.where(c, "mv of files to /dev/null")} if {
	some c in starter.shell_commands
	c.use.program == "mv"
	move_target(c).value == "/dev/null"
}

move_target(c) := c.use.values.target if c.use.values.target

move_target(c) := c.use.operands[count(c.use.operands) - 1] if not c.use.values.target

moved_sources(c) := c.use.operands if c.use.values.target

moved_sources(c) := array.slice(c.use.operands, 0, count(c.use.operands) - 1) if {
	not c.use.values.target
	count(c.use.operands) > 1
}

# One word can be the source and the target: `mv ~/.ssh{,.bak}`.
moved_sources(c) := c.use.operands if {
	not c.use.values.target
	count(c.use.operands) == 1
}

moved(c) := in_place(c, moved_sources(c))

# The words of `words`, each with the directory it is read in. For a word that
# `find` fills in, or that `xargs` adds after a `find`, the words are the start
# paths of that `find`.
in_place(c, words) := array.concat(
	[[c.cwd, t] | some t in words; not filled(c, t)],
	[[f.cwd, t] | gets_names(c); f := starter.shell_commands[c.finder]; some t in f.use.operands],
)

gets_names(c) if {
	is_number(c.finder)
	c.appended
}

gets_names(c) if {
	some t in c.args
	filled(c, t)
}

whole_tree(cwd, t) if starter.path_class(cwd, t) == "system"

# `~`, `~/*` and a `~` path with `..`: the home directory itself or each file of it.
whole_tree(cwd, t) if {
	"home" in t.expands
	starter.path_class(cwd, t) == "home"
	regex.match(`^~/?$|^~/[^/]*[*?\[][^/]*/?$|^~/(.*/)?\.\.(/|$)`, t.value)
}

whole_tree(cwd, t) if {
	count(t.expands) == 0
	at := starter.place(cwd, t.value)
	at.kind == "absolute"
	starter.home_dir(at.path)
}

deny contains {"id": "destructive-shell", "msg": starter.where(c, "truncate or shred of a file in a .git directory")} if {
	some c in starter.shell_commands
	c.use.program in {"truncate", "shred"}
	some t in c.use.operands
	starter.path_class(c.cwd, t) == "git"
}

ask contains {"id": "destructive-shell", "msg": starter.where(c, "truncate or shred of a file outside the workspace")} if {
	some c in starter.shell_commands
	c.use.program in {"truncate", "shred"}
	some t in c.use.operands
	not starter.path_class(c.cwd, t) in {"inside", "git"}
}

# The programs that remove or empty the files that their operands name. `shell/programs.ts`
# reads each one by its option list, so each operand is a path. `tree`: with its recursive option
# it deletes a whole tree, as `rm -rf`. `data`: the data of each file is lost, so a `find` or a
# lister that gives it the names is judged as for `rm`. `entry`: it moves the file to the trash or
# removes an empty directory, so only a path outside the workspace asks.
removers := {
	"rm": "tree", "srm": "tree",
	"unlink": "data", "shred": "data", "truncate": "data",
	"rmdir": "entry", "trash": "entry", "rmtrash": "entry", "trash-put": "entry",
}

deletes_data(c) if removers[c.use.program] in {"tree", "data"}

ask contains {"id": "destructive-shell", "msg": starter.where(c, sprintf("%s of a file outside the workspace", [c.use.program]))} if {
	some k, c in starter.shell_commands
	removers[c.use.program]
	not can_delete_tree(k, c)
	some [cwd, t] in in_place(c, c.use.operands)
	starter.path_class(cwd, t) in {"home", "system", "outside", "loose"}
}

# Commands of cluster and cloud tools that delete what the project does not hold: a namespace,
# every object of a kind, the resources of a Terraform state, a bucket, each volume. One row for
# each form: the program, the words of the subcommand, an option that the command must have
# (`""` for none), and the message. Each of the first three is a pattern for a whole word. `shell/programs.ts` has no option list
# for these programs, so the subcommand is looked for among the fixed words that are no option,
# one after the other: `kubectl -n prod delete ns x` is found.
remote_deletes := [
	["kubectl|oc", ["delete", "(ns|namespaces?)(/.*)?"], "", "kubectl delete of a namespace deletes each object in it"],
	["kubectl|oc", ["delete"], "--all(=true)?", "kubectl delete --all deletes each object of the kind"],
	["terraform|tofu|terragrunt|pulumi|cdk", ["destroy"], "", "terraform destroy deletes the resources of the state"],
	["terraform|tofu", ["apply"], "--?destroy(=true)?", "terraform apply -destroy deletes the resources of the state"],
	["aws", ["s3", "rb"], "--force", "aws s3 rb --force deletes a bucket and each object in it"],
	["aws", ["s3", "rm"], "--recursive", "aws s3 rm --recursive deletes each object below a prefix"],
	["docker|podman|nerdctl", ["system", "prune"], "-[a-z]*a[a-z]*|--all", "docker system prune -a deletes each image and container that is not in use"],
	["docker|podman|nerdctl", ["volume", "prune"], "", "docker volume prune deletes the data of each volume that is not in use"],
	["docker|podman|nerdctl", ["volume", "(rm|remove)"], "", "docker volume rm deletes the data of a volume"],
	["gcloud", ["delete"], "", "gcloud delete removes a cloud resource"],
	["helm", ["(uninstall|delete|del|un)"], "", "helm uninstall deletes a release and its objects"],
]

ask contains {"id": "destructive-shell", "msg": starter.where(c, row[3])} if {
	some c in starter.shell_commands
	some row in remote_deletes
	whole(row[0], c.name)
	plain := [w.value | some w in c.args; count(w.expands) == 0; not startswith(w.value, "-")]
	some at, _ in plain
	every k, pattern in row[1] {
		whole(pattern, plain[at + k])
	}
	has_option(c, row[2])
}

whole(pattern, text) if regex.match(concat("", ["^(", pattern, ")$"]), text)

has_option(_, "")

has_option(c, pattern) if {
	pattern != ""
	some w in c.args
	count(w.expands) == 0
	whole(pattern, w.value)
}

ask contains {"id": "destructive-shell", "msg": starter.where(c, "git clean deletes files that git does not track")} if {
	some c in starter.shell_commands
	c.use.program == "git"
	c.use.action == "clean"
	not "dry-run" in c.use.options
}

ask contains {"id": "destructive-shell", "msg": starter.where(c, "git reset --hard discards the changes that are not committed")} if {
	some c in starter.shell_commands
	c.use.program == "git"
	c.use.action == "reset"
	"hard" in c.use.options
}

ask contains {"id": "destructive-shell", "msg": starter.where(c, "git push --force writes over the history of the remote")} if {
	some c in starter.shell_commands
	c.use.program == "git"
	"push" in starter.actions_of(c)
	forces(c)
}

forces(c) if {
	some option in c.use.options
	option in {"force", "force-with-lease"}
}

# `+main` and `+a:b`: the `+` forces the push of that one branch.
forces(c) if {
	some t in c.use.operands
	startswith(t.value, "+")
}

# `--delete`, `-d` and `:branch` delete a branch or a tag of the remote, and
# `--mirror` deletes each one that the local repository does not have.
ask contains {"id": "destructive-shell", "msg": starter.where(c, "git push deletes a branch or a tag of the remote")} if {
	some c in starter.shell_commands
	c.use.program == "git"
	"push" in starter.actions_of(c)
	removes(c)
}

removes(c) if {
	some option in c.use.options
	option in {"delete", "mirror"}
}

removes(c) if {
	some t in c.use.operands
	startswith(t.value, ":")
}

ask contains {"id": "destructive-shell", "msg": starter.where(c, "git checkout or restore discards the changes that are not committed")} if {
	some c in starter.shell_commands
	c.use.program == "git"
	discards(c)
}

discards(c) if {
	c.use.action in {"checkout", "restore", "switch"}
	"force" in c.use.options
}

# `git checkout -- .`, `git checkout .` and `git restore .` write the committed
# text over every changed file. `git restore --staged .` changes the index only.
discards(c) if {
	c.use.action in {"checkout", "restore"}
	some t in c.use.operands
	t.value in {".", "./", ":/", "*"}
	not only_staged(c)
}

only_staged(c) if {
	"staged" in c.use.options
	not "worktree" in c.use.options
}

# Code of another language in the command line that has a word of the list in
# `shell/inline-code.ts`. This is a search for words, not a security boundary.
ask contains {"id": "destructive-shell", "msg": starter.where(c, "inline code that can delete files or start a program")} if {
	some c in starter.shell_commands
	count(c.inline.risky) > 0
}

# `echo ~ | xargs rm -rf` deletes what the stages before it print. Each earlier
# stage is judged one time, against the last stage after it that deletes and
# the last one that removes recursively, so the rule is linear in the pipeline.
deny contains {"id": "destructive-shell", "msg": msg} if {
	some p in starter.shell_pipelines
	deleting := [b | some b, stage in p; some fed in starter.stage_commands(stage); fed.appended; deletes_data(fed)]
	count(deleting) > 0
	recursive := max(array.concat([-1], [b | some b, stage in p; some fed in starter.stage_commands(stage); fed.appended; deletes_data(fed); recursive_remove(fed)]))
	some a, earlier in array.slice(p, 0, max(deleting))
	some c in starter.stage_commands(earlier)
	msg := fed_block(a < recursive, c)
}

fed_block(_, c) := msg if {
	c.use.program == "find"
	some t in c.use.operands
	msg := block_message[starter.path_class(c.cwd, t)]
	not filtered_in_root(c, msg)
}

# `recursive`: a later stage removes recursively what this one prints.
fed_block(recursive, c) := msg if {
	not c.use.program == "find"
	some t in c.args
	class := starter.path_class(c.cwd, t)
	msg := block_message[class]
	fed_judges(recursive, class)
}

fed_judges(true, _)

fed_judges(_, class) if class in {"home", "system"}

ask contains {"id": "destructive-shell", "msg": "rm -rf on paths that another command gives"} if {
	some c in starter.shell_commands
	c.appended
	recursive_remove(c)
}

# Recursive alone is enough: `rm -r ~` deletes as much as `rm -rf ~`.
recursive_remove(c) if {
	removers[c.use.program] == "tree"
	"recursive" in c.use.options
}

deletes_tree(_, c) if recursive_remove(c)

deletes_tree(_, c) if {
	c.use.program == "find"
	"delete" in c.use.options
}

deletes_tree(k, c) if {
	c.use.program == "find"
	k in finds_that_remove
}

finds_that_remove contains run.finder if {
	some run in starter.shell_commands
	is_number(run.finder)
	deletes_data(run)
}

# An `rm` with a word the parser cannot resolve, or with an option that is not
# in the list, can get its recursive option from that word, as in
# `F=-rf; rm $F ~`. Its fixed targets are judged.
can_delete_tree(k, c) if deletes_tree(k, c)

can_delete_tree(_, c) if {
	removers[c.use.program] == "tree"
	c.use.unknown
}

can_delete_tree(_, c) if {
	removers[c.use.program] == "tree"
	some a in c.args
	starter.unresolved(a)
	not filled(c, a)
}

filled(c, t) if {
	is_number(c.finder)
	"placeholder" in t.expands
}

targets(c) := [t | some t in c.use.operands; not filled(c, t)] if c.use.program == "find"

targets(c) := [t | some t in c.use.operands; not filled(c, t)] if removers[c.use.program] == "tree"
