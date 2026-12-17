package arbiter.starter.secret_files

import data.arbiter.starter
import rego.v1

hit := {"id": "secret-files", "msg": "reads a secret file"}

# A tool the engine does not know has the kind `other`. Its path is examined
# too, because the engine cannot tell that it does not read the file.
deny contains hit if {
	starter.tool_kind in {"read", "other", "shell"}
	some key in ["file_path", "notebook_path"]
	p := input.tool.input[key]
	is_string(p)
	secret_path(p)
}

deny contains hit if {
	starter.tool_kind in {"read", "other", "shell", "search"}
	some p in input.tool.input.file_paths
	is_string(p)
	secret_path(p)
}

deny contains hit if {
	starter.tool_kind == "search"
	p := input.tool.input.path
	is_string(p)
	secret_path(p)
}

deny contains hit if {
	starter.tool_kind == "search"
	g := input.tool.input.glob
	is_string(g)
	secret_glob(g)
}

deny contains hit if {
	starter.tool_kind == "search"
	some g in input.tool.input.globs
	is_string(g)
	secret_glob(g)
}

deny contains hit if {
	some c in starter.shell_commands
	not c.name in not_readers
	some k, w in array.slice(c.args, 0, min([message_start(c), read_end(c)]))
	not k in names(c)
	regex.match(secret_hint, w.value)
	some p in candidates(w.value)
	secret_path(p)
}

# The words that a search program matches and does not open. A file operand of
# the same command is not among them, so `grep KEY .env` reads the file.
names(c) := object.get(c, "names", [])

# `< .env` reads the file for any command.
deny contains hit if {
	some c in starter.shell_commands
	some r in c.redirections
	r.op in {"<", "<>"}
	secret_path(r.target.value)
}

# `echo .env | xargs cat` reads the files that the stages before it print.
deny contains hit if {
	some p in starter.shell_pipelines
	last := max([b | some b, stage in p; some fed in starter.stage_commands(stage); fed.appended; not fed.name in not_readers])
	some earlier in array.slice(p, 0, last)
	some c in starter.stage_commands(earlier)
	some w in c.args
	secret_path(w.value)
}

not_readers := {"echo", "printf", "test", "[", "ls", "stat", "touch", "chmod", "chown", "mkdir", "rm"}

read_end(c) := count(c.args) - 1 if c.name in {"cp", "mv"}

read_end(c) := count(c.args) if not c.name in {"cp", "mv"}

# The words after `-m` of `git commit`, `git tag` and `git merge` are message
# text, as in `git commit -m "add .env loading"`. The result is the index of
# that flag, or the word count when the command has no message.
message_start(c) := min(array.concat(flags, [count(c.args)])) if {
	sub := message_subcommand(c)
	flags := [m |
		some m, w in c.args
		m > sub
		w.value in {"-m", "--message", "-am"}
	]
}

message_start(c) := count(c.args) if not message_subcommand(c)

message_subcommand(c) := min(subs) if {
	c.use.program == "git"
	c.use.action in {"commit", "merge", "tag"}
	subs := [k | some k, w in c.args; w.value == c.use.action]
	count(subs) > 0
}

# A path can sit after `--env-file=`, `@` or `host:`.
candidates(w) := {w, regex.replace(w, `^.*[=@:]`, "")}

# Every secret name has one of these texts, so one test rules out most words.
secret_hint := `(?i)\.env|\.netrc|\.npmrc|\.ssh|\.aws|gcloud|\.kube|\.docker|\.git-credentials`

secret_glob(g) if secret_path(g)

secret_glob(g) if regex.match(`(?i)(^|[/\\{,])\.(env|netrc|npmrc|git-credentials)|\.ssh[/\\]|\.aws[/\\]|gcloud|\.kube[/\\]config|\.docker[/\\]config\.json`, g)

secret_path(p) if basename(p) == ".env"

secret_path(p) if {
	startswith(basename(p), ".env.")
	not example_file(basename(p))
}

example_file(name) if regex.match(`\.(example|sample|template|dist)$`, name)

secret_path(p) if basename(p) in {".netrc", ".npmrc", ".git-credentials"}

# The config of `kubectl` has the keys of the clusters, and the config of
# `docker` has the logins of the registries.
secret_path(p) if {
	parts := name_parts(p)
	some k, c in parts
	[c, parts[k + 1]] in {[".kube", "config"], [".docker", "config.json"]}
}

secret_path(p) if {
	parts := name_parts(p)
	some k, c in parts
	c == ".ssh"
	startswith(parts[k + 1], "id_")
	not endswith(parts[k + 1], ".pub")
}

secret_path(p) if {
	parts := name_parts(p)
	some k, c in parts
	c == ".aws"
	parts[k + 1] == "credentials"
}

secret_path(p) if {
	parts := name_parts(p)
	some k, c in parts
	c == ".config"
	parts[k + 1] == "gcloud"
}

# A secret name is matched in lower case and with `\` as a separator on every
# system. A match on a file that is not the secret costs one refused read.
name_parts(p) := starter.path_parts(lower(replace(p, `\`, "/")))

basename(p) := lower(regex.replace(p, `^.*[/\\]`, ""))

# Windows. The stores of Windows and of its browsers. These clauses add to
# `secret_path`, so each rule above reads them too.

# `AppData`, or a variable that names a folder of it.
windows_app_data := `(appdata/(roaming|local)|%(local)?appdata%|\$\{?(env:)?(local)?appdata\}?)`

windows_path(p) := lower(replace(p, `\`, "/"))

# The credential stores and the keys that protect them.
secret_path(p) if {
	starter.windows
	regex.match(concat("", [`(^|[/=@:])`, windows_app_data, `/microsoft/(credentials|protect)(/|$)`]), windows_path(p))
}

# The passwords and the cookies of a browser.
secret_path(p) if {
	starter.windows
	regex.match(concat("", [`(^|[/=@:])(appdata|`, windows_app_data, `)/(.*/)?(login data( for account)?|cookies)(-journal)?$`]), windows_path(p))
}

# The registry of the user.
secret_path(p) if {
	starter.windows
	basename(p) == "ntuser.dat"
}

# The registry files that hold the accounts and the passwords of the machine.
secret_path(p) if {
	starter.windows
	regex.match(`(^|/)system32/config/(regback/)?(sam|system|security)$`, windows_path(p))
}

# Windows opens the same file for a name with a dot or a space at its end, and
# for the name of its main stream.
secret_path(p) if {
	starter.windows
	regex.match(`(^|/)(\.env(\.[^/:]*)?|\.netrc|\.npmrc|\.git-credentials|\.aws/credentials|\.kube/config|\.docker/config\.json)([. ]+|::\$data)$`, windows_path(p))
}

windows_secret_hint := `(?i)microsoft.(credentials|protect)|login data|cookies|ntuser\.dat|system32.config.`

# The words of a command that have one of the texts above.
deny contains hit if {
	starter.windows
	some c in starter.shell_commands
	not c.name in not_readers
	some k, w in array.slice(c.args, 0, min([message_start(c), read_end(c)]))
	not k in names(c)
	regex.match(windows_secret_hint, w.value)
	some p in candidates(w.value)
	secret_path(p)
}
