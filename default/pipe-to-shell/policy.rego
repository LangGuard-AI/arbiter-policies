package arbiter.starter.pipe_to_shell

import data.arbiter.starter
import rego.v1

hit := {"id": "pipe-to-shell", "msg": "remote script piped into a shell"}

ask contains hit if count(runners_of_downloads) > 0

# The index of each command that runs a download as its program, and of each
# command of the script that such a command is given as a word (`sh -c
# "$(curl x)"`). `decision` does not also ask for the part of such a command
# that it cannot read: that part is the download, and this policy names it.
download_runs := runners_of_downloads | {k |
	some k, c in starter.shell_commands
	c.parent.via == "script"
	c.parent.index in runners_of_downloads
}

runners_of_downloads contains k if {
	some p in starter.shell_pipelines
	first := min([a | some a, stage in p; some fetch in starter.stage_commands(stage); fetch.name in fetchers])
	some later in array.slice(p, first + 1, count(p))
	some k in numbers.range(later.from, later.to - 1)
	k >= later.from
	k < later.to
	runs_input(starter.shell_commands[k])
}

runs_input(c) if {
	c.program.from == "input"
	not c.name in sql_clients
}

# SQL from the network is code for a database and not for a shell. It gets ASK,
# as each input of a SQL client that the engine does not know (`piped_program`).
sql_clients := {"mariadb", "mysql", "psql", "sqlite", "sqlite3"}

runs_input(c) if {
	c.name in sourcing
	some a in c.args
	a.value in stdin_files
}

# A download in `$(...)` or `<(...)` of a word of a command that runs text as a
# program: `sh -c "$(curl x)"`, `bash <(curl x)`, `eval "$(wget -O- x)"`,
# `source <(curl x)`, `bash <<< "$(curl x)"`.
runners_of_downloads contains fetch.parent.index if {
	some fetch in starter.shell_commands
	fetch.name in fetchers
	fetch.parent.via == "substitution"
	starter.shell_commands[fetch.parent.index].name in runners
}

fetchers := {"curl", "wget"}

shells := {"ash", "bash", "csh", "dash", "es", "fish", "hush", "ksh", "lksh", "mksh", "oksh", "osh", "pdksh", "posh", "rbash", "rc", "sash", "sh", "tcsh", "yash", "zsh"}

sourcing := {".", "source"}

runners := (shells | sourcing) | {"eval", "node", "perl", "php", "python", "ruby"}

stdin_files := {"-", "/dev/fd/0", "/dev/stdin", "/proc/self/fd/0"}
