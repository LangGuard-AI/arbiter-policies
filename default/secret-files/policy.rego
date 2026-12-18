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
name_parts(p) := starter.path_parts(plain(p))

basename(p) := regex.replace(plain(p), `^.*/`, "")

slashes(p) := lower(replace(p, `\`, "/"))

plain(p) := slashes(p) if not starter.windows

plain(p) := windows_path(p) if starter.windows

# Windows. The stores of Windows and of its browsers. These clauses add to
# `secret_path`, so each rule above reads them too.

# `AppData`, or a variable that names a folder of it.
windows_app_data := `(appdata/(roaming|local)|%(local)?appdata%|\$\{?(env:)?(local)?appdata\}?)`

# Windows opens the same file for a name with dots or spaces at its end, and for
# the name of its main stream. A part that is `.` or `..` stays.
windows_path(p) := regex.replace(trim_suffix(slashes(p), "::$data"), `([^/. ])[. ]+(/|$)`, "$1$2")

# `.env.example.` opens the example file and `id_rsa.pub.` the public key. Each stays refused as
# it is written.
secret_path(p) if {
	starter.windows
	name := regex.replace(slashes(p), `^.*/`, "")
	startswith(name, ".env.")
	not example_file(name)
}

secret_path(p) if {
	starter.windows
	parts := starter.path_parts(slashes(p))
	some k, c in parts
	c == ".ssh"
	startswith(parts[k + 1], "id_")
	not endswith(parts[k + 1], ".pub")
}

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

# The logins that `gcloud` keeps on Windows.
secret_path(p) if {
	starter.windows
	regex.match(concat("", [`(^|[/=@:])`, windows_app_data, `/gcloud/((application_default_credentials\.json|credentials\.db|access_tokens\.db)$|legacy_credentials(/|$))`]), windows_path(p))
}

# The passwords that Firefox keeps, and the key that opens them.
secret_path(p) if {
	starter.windows
	regex.match(concat("", [`(^|[/=@:])(appdata|`, windows_app_data, `)/(.*/)?(logins(-backup)?\.json|key4\.db)$`]), windows_path(p))
}

windows_secret_hint := `(?i)microsoft.(credentials|protect)|login data|cookies|logins(-backup)?\.json|key4\.db|ntuser\.dat|system32.config.`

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

# Windows. A wildcard, a change of folder and a list of files reach a file that
# no word of the command names. PowerShell and the programs of Windows take `*`
# to select names that start with a dot also.

deny contains hit if {
	starter.windows
	some k, c in starter.shell_commands
	some w in opened_words(c)
	opens_secret(k, c, w)
}

# A command gets names that its text does not have: `xargs` adds them after the
# last word, and `xargs -I{}` puts each one in the place of `{}`.
takes_names(c) if c.appended

takes_names(c) if {
	some w in c.args
	"placeholder" in w.expands
}

# `gci $HOME\.ssh | gc`, `ls ~/.aws | xargs cat` and `ls ~/.aws | xargs -I{} cat {}`
# open the files that a stage before the reader lists.
deny contains hit if {
	starter.windows
	some p in starter.shell_pipelines
	first := min([b | some b, stage in p; lists_secret_in(stage)])
	some stage in array.slice(p, first + 1, count(p))
	some fed in starter.stage_commands(stage)
	takes_names(fed)
	not fed.name in opens_nothing
}

lists_secret_in(stage) if {
	some i, c in starter.stage_commands(stage)
	lists_secret(stage.from + i, c)
}

# `echo .env | xargs -I{} cat {}` opens the file that a stage before the reader prints.
deny contains hit if {
	starter.windows
	some p in starter.shell_pipelines
	feds := fed_in(p)
	forms := {form | some read in feds; some form in read.forms}
	printed := {replace(form, "{}", a.value) |
		some form in forms
		last := max([read.at | some read in feds; form in read.forms])
		some earlier in array.slice(p, 0, last)
		some c in starter.stage_commands(earlier)
		some a in c.args
	}
	some name in printed
	secret_path(name)
}

# The stage of each reader of a pipeline that takes names, and the forms that it puts the names in.
fed_in(p) := [{"at": b, "forms": put_forms(fed)} |
	some b, stage in p
	some fed in starter.stage_commands(stage)
	takes_names(fed)
	not fed.name in opens_nothing
]

# The word itself, and each word of the reader with the word in the place of `{}`.
put_forms(c) := {"{}"} | {w.value |
	some w in c.args
	"placeholder" in w.expands
	contains(w.value, "{}")
}

# `xargs cat <<< ~/.ssh/id_rsa` reads the file that the text names.
deny contains hit if {
	starter.windows
	some c in starter.shell_commands
	takes_names(c)
	not c.name in opens_nothing
	some r in c.redirections
	r.op == "<<<"
	secret_path(r.target.value)
}

# `find ~/.ssh -type f -exec cat {} +` opens the files that `find` gives it.
deny contains hit if {
	starter.windows
	some c in starter.shell_commands
	is_number(c.finder)
	not c.name in opens_nothing
	lists_secret(c.finder, starter.shell_commands[c.finder])
}

lists_secret(k, c) if {
	some w in listed_words(c)
	opens_secret(k, c, w)
}

# `echo ~/.ssh/*` prints the names that the shell lists for it.
lists_secret(k, c) if {
	c.name in {"echo", "printf"}
	some w in c.args
	opens_secret(k, c, w)
}

# A search of a home folder, or of a folder above one, for the name of a file of a store reads that
# file, although the command does not name the folder of the store.
lists_secret(k, c) if {
	c.name in {"find", "gfind"}
	not one_level(c)
	some name in listed_names(c)
	names_a_store_file(lower(name))
	some folder in listed_folders(c)
	from_home(k, c, folder)
}

one_level(c) if {
	some i, option in c.args
	option.value == "-maxdepth"
	c.args[i + 1].value in {"0", "1"}
}

# `*.json` also selects some of them, but it is not written for one.
names_a_store_file(name) if {
	not regex.match(`^\*+\.[a-z0-9]+$`, name)
	some file in searched_files
	names_it(name, file)
}

searched_files := ((ssh_keys | gcloud_files) | (browser_files | firefox_files)) | {"credentials", "config", "config.json"}

from_home(_, _, folder) if holds_homes(folder)

from_home(k, c, folder) if {
	not regex.match(`^([\\/~$%]|[A-Za-z]:)`, folder)
	some base in folders(k, c)
	holds_homes(starter.normalize_path(replace(concat("/", [base, folder]), `\`, "/")))
}

# A drive or the root of the file system.
holds_homes(folder) if regex.match(`^([a-z]:|/[a-z])?/?$`, lower(replace(folder, `\`, "/")))

holds_homes(folder) if {
	parts := name_parts(folder)
	home_folder(parts, count(parts) - 1)
}

home_folder(parts, at) if home_part(parts, at)

# `~\..` is above the home folder: after a home folder, `..` goes up at least as
# many parts as the path goes down.
holds_homes(folder) if {
	parts := name_parts(folder)
	some k, _ in parts
	home_mark(parts, k)
	below := array.slice(parts, k + 1, count(parts))
	up := count([1 | some x in below; x == ".."])
	up > 0
	count(below) - up <= up
}

home_mark(parts, at) if home_part(parts, at)

home_mark(parts, at) if parts[at] in app_data_names

app_data_names := {"appdata", "%appdata%", "%localappdata%", "$appdata", "$env:appdata", "$env:localappdata"}

home_folder(parts, at) if parts[at] in app_data_names

# Each folder named `users` counts. A project folder of that name costs one refused search, and a
# narrower rule misses `..` and variables that name the drive.
home_folder(parts, at) if parts[at] == "users"

home_folder(parts, at) if {
	parts[at] in {"roaming", "local"}
	parts[at - 1] == "appdata"
}

# Programs that look at names and sizes and do not show what a file holds.
opens_nothing := not_readers | {"du", "df", "find", "file", "realpath", "readlink", "basename", "dirname", "cd", "pushd"}

opened_words(c) := array.concat(operand_words(c), [r.target | some r in c.redirections; r.op in {"<", "<>"}])

operand_words(c) := [] if c.name in opens_nothing

operand_words(c) := array.concat(words, put_words(words)) if {
	not c.name in opens_nothing
	words := [w |
		some k, w in array.slice(c.args, 0, min([message_start(c), read_end(c)]))
		not k in names(c)
		not startswith(w.value, "--exclude")
	]
}

# A `{}` in a path can be each file of the folder: `~/.ssh/{}`.
put_words(words) := [{"value": replace(w.value, "{}", "*"), "expands": ["glob"]} |
	some w in words
	"placeholder" in w.expands
	contains(w.value, "{}")
]

# The programs whose operands are the folders that they list.
folder_listers := {"ls", "dir", "vdir", "fd", "fdfind"}

# The folders and the name tests of `ls` and `find`, as the wildcards that select
# the same files.
listed_words(c) := array.concat(in_folders(c), as_written(c)) if c.name in folder_listers | {"find", "gfind"}

in_folders(c) := [{"value": concat("/", [trim_right(folder, `/\`), name]), "expands": ["glob"]} |
	some folder in listed_folders(c)
	some name in listed_names(c)
]

# A start point can itself be the file that is listed, or a wildcard that selects files:
# `gci ~\.ssh\* | gc`.
as_written(c) := [{"value": folder, "expands": ["glob"]} | some folder in listed_folders(c)]

# The start folders of `find` are before its first option.
listed_folders(c) := folders_or_here([w.value |
	some k, w in c.args
	not startswith(w.value, "-")
	count([o | some j, o in c.args; j <= k; startswith(o.value, "-")]) == 0
]) if {
	not c.name in folder_listers
}

listed_folders(c) := folders_or_here([w.value | some w in c.args; not startswith(w.value, "-")]) if c.name in folder_listers

folders_or_here(found) := found if count(found) > 0

folders_or_here(found) := ["."] if count(found) == 0

listed_names(c) := names_or_all({w.value |
	some k, option in c.args
	option.value in {"-name", "-iname"}
	w := c.args[k + 1]
})

names_or_all(found) := found if count(found) > 0

names_or_all(found) := {"*"} if count(found) == 0

# The word as it is written, and the word in each folder that it can be read in.
opens_secret(_, _, w) if {
	some path in candidates(w.value)
	selects_secret(path, w)
}

opens_secret(k, c, w) if {
	regex.match(`^[^\\/~$%-]`, w.value)
	not regex.match(`^[A-Za-z]:`, w.value)
	some folder in folders(k, c)
	selects_secret(concat("/", [folder, w.value]), in_folder(folder, w))
}

# A wildcard in the folder makes the whole path a wildcard: `cd ~\.ss*; gc id_rsa`.
in_folder(folder, w) := object.union(w, {"expands": ["glob"]}) if regex.match(`[*?\[]`, folder)

in_folder(folder, w) := w if not regex.match(`[*?\[]`, folder)

folders(_, c) := {c.cwd.path} if c.cwd.kind in {"absolute", "relative"}

folders(_, c) := {concat("/", ["~", c.cwd.path])} if c.cwd.kind == "home"

# `cd $env:LOCALAPPDATA\...` leaves the folder unknown. The `cd` still names it.
folders(k, c) := {t.value |
	some j, d in starter.shell_commands
	j < k
	d.name in {"cd", "chdir", "pushd"}
	some t in d.args
	not startswith(t.value, "-")
} if {
	c.cwd.kind == "unknown"
}

selects_secret(path, _) if secret_path(path)

selects_secret(path, w) if {
	regex.match(`[*?\[]`, path)
	wildcard_word(w)
	secret_selector(starter.path_parts(lower(replace(path, `\`, "/"))))
}

# A word that a program reads as a wildcard: one that the shell expands, and one
# that is written as a path or as a `.env` name. In `jq '.*'` it is not.
wildcard_word(w) if "glob" in w.expands

wildcard_word(w) if regex.match(`(?i)^(([a-z]:|~|\$[^\\/]*|%[^\\/]*%|\.\.?)[\\/]|\.env[*?\[])`, w.value)

# True when `part` of a path, which can be a wildcard, matches `name`.
matches(part, name) if matches_each_mark(part, name)

# Here each `?` stands for one character.
matches_each_mark(part, name) if part == name

matches_each_mark(part, name) if {
	regex.match(`[*?\[]`, part)
	regex.match(wildcard_regex(part), name)
}

# On Windows a `?` can also stand for no character, as in `-Filter ????????`.
matches(part, name) if {
	starter.windows
	contains(part, "?")
	regex.match(replace(wildcard_regex(replace(part, "?", "<")), "<", ".?"), name)
}

# Only question marks, as many as `.env` has or more. Such a filter lists `.env`.
secret_selector(parts) if regex.match(`^(\?{4,}|\?*\.\?{3,})$`, parts[count(parts) - 1])

wildcard_regex(part) := concat("", ["^", translated, "$"]) if {
	escaped := regex.replace(part, `[.+^$(){}|]`, `\$0`)
	translated := replace(replace(replace(replace(escaped, "*", ".*"), "?", "."), `[!`, "[^"), `[\^`, "[^")
}

# `part` is written for `name`: it does not also match a name with no relation to it. That test
# takes one character for each `?`, or `????` would count as too broad for each name.
names_it(part, name) if {
	matches(part, name)
	not matches_each_mark(part, "qz")
	not matches_each_mark(part, "qz.qz")
}

# `*` as a folder selects a store only directly below a home directory. In each
# other place it would select a store in each project.
folder_part(parts, at, name) if names_it(parts[at], name)

folder_part(parts, at, _) if {
	parts[at] == "*"
	home_part(parts, at - 1)
}

home_part(parts, at) if parts[at] in {"~", "%userprofile%", "$userprofile", "$env:userprofile", "${env:userprofile}"}

home_part(parts, at) if parts[at - 1] == "users"

app_data_above(parts, at) if {
	some k, part in parts
	k < at
	regex.match(`^(appdata|%(local)?appdata%|\$\{?(env:)?(local)?appdata\}?)$`, part)
}

env_names := {".env", ".env.local", ".env.production", ".env.development", ".env.staging", ".env.test", ".netrc", ".npmrc", ".git-credentials"}

ssh_keys := {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}

gcloud_files := {"application_default_credentials.json", "credentials.db", "access_tokens.db"}

registry_files := {"sam", "system", "security"}

# The folders and the file names of each store.
stores := [
	[[".ssh"], ssh_keys],
	[[".aws"], {"credentials"}],
	[[".kube"], {"config"}],
	[[".docker"], {"config.json"}],
	[[".config", "gcloud"], gcloud_files],
	[["system32", "config"], registry_files],
	[["system32", "config", "regback"], registry_files],
]

browser_files := {"login data", "login data for account", "cookies", "login data-journal", "login data for account-journal", "cookies-journal"}

secret_selector(parts) if {
	some name in env_names
	names_it(parts[count(parts) - 1], name)
}

secret_selector(parts) if {
	some [folders_of, files] in stores
	at := (count(parts) - count(folders_of)) - 1
	at >= 0
	every k, folder in folders_of {
		folder_part(parts, at + k, folder)
	}
	some name in files
	matches(parts[count(parts) - 1], name)
}

firefox_files := {"logins.json", "logins-backup.json", "key4.db"}

# A wildcard that is written for a file of `gcloud` below `AppData`.
secret_selector(parts) if {
	last := count(parts) - 1
	app_data_above(parts, last - 1)
	names_it(parts[last - 1], "gcloud")
	some name in gcloud_files
	matches(parts[last], name)
}

# A wildcard below a folder of Firefox that selects its passwords or their key.
secret_selector(parts) if {
	last := count(parts) - 1
	app_data_above(parts, last)
	firefox_above(parts, last)
	some name in firefox_files
	matches(parts[last], name)
}

firefox_above(parts, at) if {
	some k, part in parts
	k < at
	some name in {"mozilla", "firefox"}
	names_it(part, name)
}

secret_selector(parts) if {
	some at, part in parts
	names_it(part, "microsoft")
	app_data_above(parts, at)
	below_microsoft(parts, at + 1)
}

below_microsoft(parts, at) if {
	some name in {"credentials", "protect"}
	names_it(parts[at], name)
}

below_microsoft(parts, at) if {
	parts[at] == "*"
	at + 1 < count(parts)
}

secret_selector(parts) if {
	last := count(parts) - 1
	app_data_above(parts, last)
	some name in browser_files
	names_it(parts[last], name)
}

# Each file of the folder of a browser profile.
secret_selector(parts) if {
	last := count(parts) - 1
	app_data_above(parts, last)
	regex.match(`^\*+(\.\*+)?$`, parts[last])
	profile_folder(parts, last - 1)
}

profile_folder(parts, at) if parts[at] in {"default", "network"}

profile_folder(parts, at) if startswith(parts[at], "profile ")

profile_folder(parts, at) if {
	parts[at] == "*"
	parts[at - 1] == "user data"
}

profile_folder(parts, at) if {
	parts[at] == "*"
	parts[at - 1] == "*"
	parts[at - 2] == "user data"
}

secret_selector(parts) if {
	last := count(parts) - 1
	names_it(parts[last], "ntuser.dat")
	home_part(parts, last - 1)
}
