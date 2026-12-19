package arbiter.starter.secret_files

import data.arbiter.starter
import rego.v1

hit := {"id": "secret-files", "msg": "reads a secret file"}

# `direct` tests the words of a call as they are written, and its time grows with the
# words alone: the engine also asks for it alone, so that a call whose other tests run
# out of time still gets BLOCK for it (`direct` of `decision.rego`).
deny contains r if some r in direct

# A tool the engine does not know has the kind `other`. Its path is examined
# too, because the engine cannot tell that it does not read the file.
direct contains hit if {
	starter.tool_kind in {"read", "other", "shell"}
	some key in ["file_path", "notebook_path"]
	p := input.tool.input[key]
	is_string(p)
	secret_path(p)
}

direct contains hit if {
	starter.tool_kind in {"read", "other", "shell", "search"}
	some p in input.tool.input.file_paths
	is_string(p)
	secret_path(p)
}

direct contains hit if {
	starter.tool_kind == "search"
	p := input.tool.input.path
	is_string(p)
	secret_path(p)
}

direct contains hit if {
	starter.tool_kind == "search"
	g := input.tool.input.glob
	is_string(g)
	secret_glob(g)
}

direct contains hit if {
	starter.tool_kind == "search"
	some g in input.tool.input.globs
	is_string(g)
	secret_glob(g)
}

direct contains hit if {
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
direct contains hit if {
	some c in starter.shell_commands
	some r in c.redirections
	r.op in {"<", "<>"}
	secret_path(r.target.value)
}

# `echo .env | xargs cat` reads the files that the stages before it print.
direct contains hit if {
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

# Each name of a secret has one of the texts of `secret_marks` in lower case with
# `/` as the separator, so one test rules out most paths. Making a path plain only
# takes text away from the end of a part, so a plain path has no text that its
# slashed form does not have.
secret_path(p) if {
	s := slashes(p)
	regex.match(secret_marks, s)
	secret_slashed(s)
}

secret_slashed(s) if secret_name(plain_slashed(s))

# `q` is a plain path: in lower case, with `/` as the separator.
secret_name(q) if file_name(q) == ".env"

secret_name(q) if {
	name := file_name(q)
	startswith(name, ".env.")
	not example_file(name)
}

example_file(name) if regex.match(`\.(example|sample|template|dist)$`, name)

secret_name(q) if file_name(q) in {".netrc", ".npmrc", ".git-credentials"}

# Each test on the parts below first looks for its two parts in the text. Between
# two parts there can only be more `/` and parts `.`, which `path_parts` drops.
ssh_key_text(q) if regex.match(`(^|/)\.ssh/(\.?/)*id_`, q)

# The config of `kubectl` has the keys of the clusters, and the config of
# `docker` has the logins of the registries.
secret_name(q) if {
	regex.match(`(^|/)(\.kube/(\.?/)*config|\.docker/(\.?/)*config\.json)(/|$)`, q)
	parts := starter.path_parts(q)
	some k, c in parts
	[c, parts[k + 1]] in {[".kube", "config"], [".docker", "config.json"]}
}

secret_name(q) if {
	ssh_key_text(q)
	parts := starter.path_parts(q)
	some k, c in parts
	c == ".ssh"
	startswith(parts[k + 1], "id_")
	not endswith(parts[k + 1], ".pub")
}

secret_name(q) if {
	regex.match(`(^|/)\.aws/(\.?/)*credentials(/|$)`, q)
	parts := starter.path_parts(q)
	some k, c in parts
	c == ".aws"
	parts[k + 1] == "credentials"
}

secret_name(q) if {
	regex.match(`(^|/)\.config/(\.?/)*gcloud(/|$)`, q)
	parts := starter.path_parts(q)
	some k, c in parts
	c == ".config"
	parts[k + 1] == "gcloud"
}

# A secret name is matched in lower case and with `\` as a separator on every
# system. A match on a file that is not the secret costs one refused read.
name_parts(p) := starter.path_parts(plain(p))

basename(p) := file_name(plain(p))

file_name(q) := regex.replace(q, `^.*/`, "")

slashes(p) := lower(replace(p, `\`, "/"))

plain(p) := plain_slashed(slashes(p))

plain_slashed(s) := s if not starter.windows

plain_slashed(s) := windows_plain(s) if starter.windows

# Windows. The stores of Windows and of its browsers. These clauses add to
# `secret_path` and `secret_name`, so each rule above reads them too.

# `AppData`, or a variable that names a folder of it.
windows_app_data := `(appdata/(roaming|local)|%(local)?appdata%|\$\{?(env:)?(local)?appdata\}?)`

# Windows opens the same file for a name with dots or spaces at its end, and for
# the name of its main stream. A part that is `.` or `..` stays.
windows_plain(s) := regex.replace(trim_suffix(s, "::$data"), `([^/. ])[. ]+(/|$)`, "$1$2")

# `.env.example.` opens the example file and `id_rsa.pub.` the public key. Each stays refused as
# it is written.
secret_slashed(s) if {
	starter.windows
	name := file_name(s)
	startswith(name, ".env.")
	not example_file(name)
}

secret_slashed(s) if {
	starter.windows
	ssh_key_text(s)
	parts := starter.path_parts(s)
	some k, c in parts
	c == ".ssh"
	startswith(parts[k + 1], "id_")
	not endswith(parts[k + 1], ".pub")
}

# On Windows `plain` is `windows_plain`.

# The credential stores and the keys that protect them.
secret_name(q) if {
	starter.windows
	regex.match(credential_stores, q)
}

credential_stores := concat("", [`(^|[/=@:])`, windows_app_data, `/microsoft/(credentials|protect)(/|$)`])

# The passwords and the cookies of a browser.
secret_name(q) if {
	starter.windows
	regex.match(browser_stores, q)
}

browser_stores := concat("", [`(^|[/=@:])(appdata|`, windows_app_data, `)/(.*/)?(login data( for account)?|cookies)(-journal)?$`])

# The registry of the user.
secret_name(q) if {
	starter.windows
	file_name(q) == "ntuser.dat"
}

# The registry files that hold the accounts and the passwords of the machine.
secret_name(q) if {
	starter.windows
	regex.match(`(^|/)system32/config/(regback/)?(sam|system|security)$`, q)
}

# The logins that `gcloud` keeps on Windows.
secret_name(q) if {
	starter.windows
	regex.match(gcloud_stores, q)
}

gcloud_stores := concat("", [`(^|[/=@:])`, windows_app_data, `/gcloud/((application_default_credentials\.json|credentials\.db|access_tokens\.db)$|legacy_credentials(/|$))`])

# The passwords that Firefox keeps, and the key that opens them.
secret_name(q) if {
	starter.windows
	regex.match(firefox_stores, q)
}

firefox_stores := concat("", [`(^|[/=@:])(appdata|`, windows_app_data, `)/(.*/)?(logins(-backup)?\.json|key4\.db)$`])

windows_secret_hint := `(?i)microsoft.(credentials|protect)|login data|cookies|logins(-backup)?\.json|key4\.db|ntuser\.dat|system32.config.`

# The words of a command that have one of the texts above.
direct contains hit if {
	starter.windows
	some c in starter.shell_commands
	not c.name in not_readers
	some k, w in array.slice(c.args, 0, min([message_start(c), read_end(c)]))
	not k in names(c)
	regex.match(windows_secret_hint, w.value)
	some p in candidates(w.value)
	secret_path(p)
}

# Windows. A name that does not fit 8 characters and an extension of 3 also has a short
# name, which opens the same file: `ENV~1` for `.env`, `CREDEN~1` for `credentials` and
# `ENV~1.LOC` for `.env.local`. It is the first 6 characters of the name without its
# first dots, its extension, dots or spaces, then `~` and a number, then the first 3
# characters of the extension. After a few names with the same start it is the first 2
# characters, 4 hex digits, `~` and a number. A path is read with each long name that
# each of its short names can stand for.
secret_slashed(s) if {
	starter.windows
	regex.match(`~[0-9]`, s)
	short_secret(short_choices(windows_plain(s)))
}

selects_secret(path, w) if {
	starter.windows
	regex.match(`[*?\[]`, path)
	regex.match(`~[0-9]`, path)
	wildcard_word(w)
	some q in long_paths(short_choices(slashes(path)))
	secret_selector(starter.path_parts(q))
}

# The names that each part of `s` can stand for, the part itself among them.
short_choices(s) := [sort(long_names(part)) | some part in split(s, "/")]

short_secret(choices) if {
	some q in long_paths(choices)
	secret_name(q)
}

# A path with too many short names to read each way is refused.
short_secret(choices) if not long_paths(choices)

# Each path that `choices` can make, when a part has a long name. The choice of part `k`
# for path `i` is digit `k` of `i` written with each part's count of names as its base.
long_paths(choices) := {concat("/", [choices[k][floor(i / scales[k]) % n] |
	some k, n in sizes
]) |
	some i in numbers.range(0, total - 1)
} if {
	sizes := [count(c) | some c in choices]
	total := product(sizes)
	total > 1
	total <= 256
	scales := [product(array.slice(sizes, 0, k)) | some k, _ in sizes]
}

long_paths(choices) := set() if {
	every c in choices {
		count(c) == 1
	}
}

short_shape := `^([^~.]{1,6})~([0-9]+)(?:\.([^~.]{1,3}))?$`

long_names(part) := (({part} | object.get(short_index, short_key(m), set())) | scanned_names(m)) | open_names(m) if {
	m := regex.find_all_string_submatch_n(short_shape, part, 1)[0]
}

long_names(part) := {part} if not regex.match(short_shape, part)

# With a number of one digit, the short name of each name of `short_forms` is its own
# key, so one lookup finds them.
short_key([_, stem, _, ext]) := concat("|", [stem, ext])

short_index := {key: {name | some [name, b, e] in short_forms; first_key(b, e) == key} |
	some [_, base, ext] in short_forms
	key := first_key(base, ext)
}

first_key(base, ext) := concat("|", [substring(base, 0, 6), substring(ext, 0, 3)])

# A longer number or the hash form is matched against each name.
scanned_names(m) := {name | some [name, base, ext] in short_forms; short_name_of(base, ext, m)} if {
	[_, stem, number, _] := m
	scanned_shape(stem, number)
} else := set()

scanned_shape(_, number) if count(number) > 1

scanned_shape(stem, _) if regex.match(`^..[0-9a-f]{4}$`, stem)

short_name_of(base, ext, [_, stem, number, short_ext]) if {
	short_ext == substring(ext, 0, 3)
	short_start(base, stem, number)
}

short_start(base, stem, number) if {
	startswith(base, stem)
	count(stem) == min([count(base), 6, 7 - count(number)])
}

short_start(base, stem, _) if {
	regex.match(`^..[0-9a-f]{4}$`, stem)
	startswith(base, substring(stem, 0, 2))
}

# The names of secrets and of their folders that a short name can stand for, each with
# the text before its extension, with no dots or spaces, and its extension.
short_forms := {[name, base, ext] |
	some name in short_named
	t := trim_left(name, ".")
	[base, ext] := halves(t)
}

halves(t) := [replace(t, " ", ""), ""] if not contains(t, ".")

halves(t) := [replace(replace(substring(t, 0, i), ".", ""), " ", ""), substring(t, i + 1, -1)] if {
	i := max(indexof_n(t, "."))
}

short_named := ((env_names | ssh_keys) | (gcloud_files | (browser_files | firefox_files))) | {
	".ssh", ".aws", ".kube", ".docker", ".config", "credentials", "config", "config.json",
	"gcloud", "legacy_credentials", "microsoft", "protect", "appdata", "roaming",
	"ntuser.dat", "system32", "regback", "mozilla", "firefox", "user data",
}

# `.env.` with any extension, and a key of `ssh` with any name that starts with `id_`.
open_names([_, stem, number, ext]) := env_file_names(stem, number, ext) | ssh_key_names(stem, ext)

env_file_names(stem, number, ext) := {concat("", [".env.", ext])} if {
	ext != ""
	short_start("env", stem, number)
} else := set()

ssh_key_names(stem, ext) := {concat("", [stem, dotted(ext)])} if {
	startswith(stem, "id_")
} else := {concat("", ["id_", dotted(ext)])} if {
	regex.match(`^id[0-9a-f]{4}$`, stem)
} else := set()

dotted(ext) := "" if ext == ""

dotted(ext) := concat("", [".", ext]) if ext != ""

# Windows. A wildcard, a change of folder, a list of files and `xargs -I{}` reach a
# file that no word of the command names. The engine makes each such name once, in
# `opens` of the command, through one meter (`shell/opens.ts` of Arbiter Core): the
# rules below test each name once, so their time grows with the names. When a call
# has more names than the meter allows, the engine does not read it and refuses it.
# PowerShell and the programs of Windows take `*` to select names that start with a
# dot also.

# The words that a command opens as they are written, with no folder: no amount of
# names in `opens` can push them out.
direct contains hit if {
	starter.windows
	some c in starter.shell_commands
	not c.name in opens_nothing
	some k, w in array.slice(c.args, 0, min([message_start(c), read_end(c)]))
	some p in candidates(w.value)
	secret_path(p)
	not k in names(c)
	not startswith(w.value, "--exclude")
}

direct contains hit if {
	starter.windows
	some c in starter.shell_commands
	some r in c.redirections
	r.op in {"<", "<>"}
	some p in candidates(r.target.value)
	secret_path(p)
}

# Each name that the engine made.
deny contains hit if {
	starter.windows
	some c in starter.shell_commands
	some o in object.get(c, "opens", [])
	opened_secret(o)
}

# A word that the command opens or lists, and that word after `=`, `@` or `:`.
opened_secret(o) if {
	o.test == "word"
	some p in candidates(o.value)
	selects_secret(p, o)
}

# A word in a folder that the command runs in. The wildcard test reads the word as written.
opened_secret(o) if {
	o.test == "select"
	selects_secret(o.value, {"value": object.get(o, "word", o.value), "expands": o.expands})
}

# A name that `xargs -I{}` makes of a word that a stage before it prints.
opened_secret(o) if {
	o.test == "path"
	secret_path(o.value)
}

# A search of a home folder, or of a folder above one, for the name of a file of a store reads that
# file, although the command does not name the folder of the store.
deny contains hit if {
	starter.windows
	some c in starter.shell_commands
	c.name in {"find", "gfind"}
	not one_level(c)
	store_named(c)
	some o in object.get(c, "opens", [])
	from_home(o)
}

store_named(c) if {
	some o in c.opens
	o.test == "store"
	names_a_store_file(lower(o.value))
}

from_home(o) if {
	o.test == "home"
	holds_homes(o.value)
}

from_home(o) if {
	o.test == "home_in"
	holds_homes(starter.normalize_path(replace(o.value, `\`, "/")))
}

# A command gets names that its text does not have: `xargs` adds them after the
# last word, and `xargs -I{}` puts each one in the place of `{}`.
takes_names(c) if c.appended

takes_names(c) if {
	some w in c.args
	"placeholder" in w.expands
}

# `xargs cat <<< ~/.ssh/id_rsa` reads the file that the text names.
direct contains hit if {
	starter.windows
	some c in starter.shell_commands
	takes_names(c)
	not c.name in opens_nothing
	some r in c.redirections
	r.op == "<<<"
	secret_path(r.target.value)
}

one_level(c) if {
	some i, option in c.args
	option.value == "-maxdepth"
	c.args[i + 1].value in {"0", "1"}
}

# `*.json` also selects some of them, but it is not written for one.
names_a_store_file(name) if {
	not regex.match(`^\*+\.[a-z0-9]+$`, name)
	names_one_of(name, searched_files)
}

searched_files := ((ssh_keys | gcloud_files) | (browser_files | firefox_files)) | {"credentials", "config", "config.json"}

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

# Each name of a secret has one of these texts in lower case, so one test rules out most names.
# `~` and a digit is the mark of a short name of Windows.
secret_marks := `\.env|\.netrc|\.npmrc|\.git-credentials|\.kube|\.docker|\.ssh|\.aws|\.config|appdata|ntuser\.dat|system32|~[0-9]`

selects_secret(path, _) if secret_path(path)

selects_secret(path, w) if {
	regex.match(`[*?\[]`, path)
	may_select_text(path)
	wildcard_word(w)
	parts := starter.path_parts(lower(replace(path, `\`, "/")))
	may_select(path, parts)
	secret_selector(parts)
}

# Each wildcard that selects a secret has the text of a secret, a wildcard above its
# last part, or a last part with a wildcard that is not only `*`.
# `may_select_text` rules out most of the others without splitting the path: a wildcard
# above the last part comes before a separator, and a last part with a wildcard that is
# not only `*` has `?`, `[`, or a `*` next to a character that is not `*` or a separator.
may_select_text(path) if regex.match(secret_marks, lower(path))

may_select_text(path) if regex.match(`[*?\[].*[/\\]|[?\[]|[^*/\\]\*|\*[^*/\\]`, path)

may_select(path, _) if regex.match(secret_marks, lower(path))

may_select(_, parts) if {
	some part in array.slice(parts, 0, count(parts) - 1)
	wildcard_part(part)
}

may_select(_, parts) if {
	last := parts[count(parts) - 1]
	wildcard_part(last)
	not regex.match(`^\*+$`, last)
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

# A part with no wildcard names and matches only itself, so a test of a set needs no loop.
names_one_of(part, names) if {
	not wildcard_part(part)
	part in names
}

names_one_of(part, names) if {
	wildcard_part(part)
	some name in names
	names_it(part, name)
}

matches_one_of(part, names) if {
	not wildcard_part(part)
	part in names
}

matches_one_of(part, names) if {
	wildcard_part(part)
	some name in names
	matches(part, name)
}

wildcard_part(part) if regex.match(`[*?\[]`, part)

# `*` as a folder selects a store only directly below a home directory. In each
# other place it would select a store in each project.
folder_part(parts, at, name) if names_it(parts[at], name)

folder_part(parts, at, _) if {
	parts[at] == "*"
	home_part(parts, at - 1)
}

home_part(parts, at) if parts[at] in {"~", "%userprofile%", "$userprofile", "$env:userprofile", "${env:userprofile}"}

home_part(parts, at) if parts[at - 1] == "users"

# A part before `at` is `AppData` or a variable that names it. A part has no `/`, so one
# test of the parts joined by `/` finds it.
app_data_above(parts, at) if regex.match(`(^|/)(appdata|%(local)?appdata%|\$\{?(env:)?(local)?appdata\}?)(/|$)`, concat("/", array.slice(parts, 0, at)))

# The first part that is `AppData`, tested part by part only when one is.
first_app_data(parts) := min([k | some k, part in parts; regex.match(`^(appdata|%(local)?appdata%|\$\{?(env:)?(local)?appdata\}?)$`, part)]) if {
	app_data_above(parts, count(parts))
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

secret_selector(parts) if names_one_of(parts[count(parts) - 1], env_names)

secret_selector(parts) if {
	some [folders_of, files] in stores
	at := (count(parts) - count(folders_of)) - 1
	at >= 0
	every k, folder in folders_of {
		folder_part(parts, at + k, folder)
	}
	matches_one_of(parts[count(parts) - 1], files)
}

firefox_files := {"logins.json", "logins-backup.json", "key4.db"}

# A wildcard that is written for a file of `gcloud` below `AppData`.
secret_selector(parts) if {
	last := count(parts) - 1
	app_data_above(parts, last - 1)
	names_it(parts[last - 1], "gcloud")
	matches_one_of(parts[last], gcloud_files)
}

# A wildcard below a folder of Firefox that selects its passwords or their key.
secret_selector(parts) if {
	last := count(parts) - 1
	app_data_above(parts, last)
	firefox_above(parts, last)
	matches_one_of(parts[last], firefox_files)
}

firefox_above(parts, at) if {
	some k, part in parts
	k < at
	names_one_of(part, {"mozilla", "firefox"})
}

secret_selector(parts) if {
	first := first_app_data(parts)
	some at, part in parts
	at > first
	names_it(part, "microsoft")
	below_microsoft(parts, at + 1)
}

below_microsoft(parts, at) if names_one_of(parts[at], {"credentials", "protect"})

below_microsoft(parts, at) if {
	parts[at] == "*"
	at + 1 < count(parts)
}

secret_selector(parts) if {
	last := count(parts) - 1
	app_data_above(parts, last)
	names_one_of(parts[last], browser_files)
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
