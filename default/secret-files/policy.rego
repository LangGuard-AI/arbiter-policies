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
	not too_many_tests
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

# The commands that get names from another command and can open a file.
readers contains k if {
	starter.windows
	some k, c in starter.shell_commands
	takes_names(c)
	not c.name in opens_nothing
}

# The commands of each pipeline before its last stage with a reader. The readings of
# `xargs` copy a pipeline once for each input line, so the rules below test each
# command once, and not once for each pipeline that has it.
before_reader contains k if {
	some p in starter.shell_pipelines
	last := max([b | some b, stage in p; some i, _ in starter.stage_commands(stage); (stage.from + i) in readers])
	some earlier in array.slice(p, 0, last)
	some i, _ in starter.stage_commands(earlier)
	k := earlier.from + i
}

# `gci $HOME\.ssh | gc`, `ls ~/.aws | xargs cat` and `ls ~/.aws | xargs -I{} cat {}`
# open the files that a stage before the reader lists.
deny contains hit if {
	starter.windows
	not too_many_tests
	some k in before_reader
	lists_secret(k, starter.shell_commands[k])
}

# `echo .env | xargs -I{} cat {}` opens the file that a stage before the reader prints,
# and `echo ~/.ssh/id | xargs -I{} cat {}_rsa` the file that the word of the reader names.
deny contains hit if {
	starter.windows
	count(secret_puts) > 0
	some p in starter.shell_pipelines
	some form, last in last_reads(p)
	some earlier in array.slice(p, 0, last)
	some i, _ in starter.stage_commands(earlier)
	form in secret_forms[earlier.from + i]
}

# The word itself, and each word of the reader with the word in the place of `{}`.
put_forms(c) := {"{}"} | {w.value |
	some w in c.args
	"placeholder" in w.expands
	contains(w.value, "{}")
}

reader_forms[k] := put_forms(starter.shell_commands[k]) if some k in readers

# The last stage of `p` with a reader that puts a name in each form.
last_reads(p) := {form: max(at) |
	some form in forms_in(p)
	at := [b | some b, stage in p; some i, _ in starter.stage_commands(stage); form in reader_forms[stage.from + i]]
}

forms_in(p) := {form |
	some b, stage in p
	b > 0
	some i, _ in starter.stage_commands(stage)
	some form in reader_forms[stage.from + i]
}

# The forms of the readers after a stage, and the words that a stage before a reader prints.
put_texts := {form | some p in starter.shell_pipelines; some form in forms_in(p)}

printed_values := {a.value | some k in before_reader; some a in starter.shell_commands[k].args}

# Each form and printed word that make the name of a secret. Each name of a secret has
# one of the texts of `secret_marks` in lower case, so one test rules out most names.
secret_puts contains [form, value] if {
	not too_many_puts
	some form in put_texts
	some value in printed_values
	name := replace(form, "{}", value)
	regex.match(secret_marks, lower(name))
	secret_path(name)
}

# The forms that make the name of a secret with a word of each command.
secret_forms[k] := {form |
	some a in starter.shell_commands[k].args
	some form in forms_of_value[a.value]
} if some k in before_reader

forms_of_value[value] contains form if some [form, value] in secret_puts

secret_marks := `\.env|\.netrc|\.npmrc|\.git-credentials|\.kube|\.docker|\.ssh|\.aws|\.config|appdata|ntuser\.dat|system32`

# Past this many forms and printed words, the text is refused: see `too_many_tests`.
max_puts := 8192

too_many_puts if count(put_texts) * count(printed_values) > max_puts

deny contains too_many if {
	starter.windows
	too_many_puts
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

# `find ~/.ssh -type f -exec cat {} +` opens the files that `find` gives it. Each
# `find` is tested once, also when it gives names to many commands.
deny contains hit if {
	not too_many_tests
	some k in finders
	lists_secret(k, starter.shell_commands[k])
}

finders contains c.finder if {
	starter.windows
	some c in starter.shell_commands
	is_number(c.finder)
	not c.name in opens_nothing
}

# Windows. The rules above test each word that a command opens or lists, in each folder
# that it can be read in. A text with more tests than the engine makes in its time limit
# is refused, and is not tested: past the time limit the engine would only ask. Most tests
# are short, and the tests of a word that has a wildcard or the text of a secret are long.
too_many := {"id": "secret-files", "msg": "names more files than can be checked for a secret"}

deny contains too_many if {
	starter.windows
	too_many_tests
}

max_tests := 65536

max_long_tests := 2048

too_many_tests if {
	starter.windows
	sum([tests | some k, c in starter.shell_commands; tests := spread_tests(k, c)]) > max_tests
}

too_many_tests if {
	starter.windows
	sum([tests |
		some k, c in starter.shell_commands
		long := long_word_tests(k, c) * folder_tests(c)
		long > 0
		tests := long * part_weight(k, c)
	]) > max_long_tests
}

# The opened words of each command, and the listed and printed words of each command that
# gives names to a reader.
word_tests(k, c) := count(opened_words(c)) + list_tests(k, c)

list_tests(k, c) := ((count(listed_folders(c)) + count(listed_names(c))) + count(c.args)) + pair_tests(k, c) if tested_list(k)

list_tests(k, _) := 0 if not tested_list(k)

# The names in folders that `in_folders` makes.
pair_tests(k, c) := count(listed_folders(c)) * count(listed_names(c)) if long_folder(k, c)

pair_tests(k, c) := (count(marked) * count(listed_names(c))) + (count(unmarked) * count(wide_names(c))) if {
	not long_folder(k, c)
	[marked, unmarked] := split_folders(c)
}

tested_list(k) if k in before_reader

tested_list(k) if k in finders

# The word as written, the word after `=`, `@` or `:`, and the word in each folder that
# it can be read in.
folder_tests(c) := 2 + count(cd_targets) if c.cwd.kind == "unknown"

folder_tests(c) := 3 if not c.cwd.kind == "unknown"

# When the folder is unknown, a word without long text is tested only in the folders of
# `cd` with long text, and a word with long text in each folder of `cd`.
spread_tests(k, c) := word_tests(k, c) * 3 if not c.cwd.kind == "unknown"

spread_tests(k, c) := (word_tests(k, c) * (3 + count(long_cd_targets))) + (wide_tests(k, c) * count(cd_targets)) if {
	c.cwd.kind == "unknown"
}

wide_tests(k, c) := count([w | some w in opened_words(c); wide_word(w.value)]) + wide_list_tests(k, c)

wide_list_tests(k, c) := (count(marked) + pair_tests(k, c)) + count([a | some a in c.args; wide_word(a.value)]) if {
	tested_list(k)
	[marked, _] := split_folders(c)
}

wide_list_tests(k, _) := 0 if not tested_list(k)

# A long test walks the parts of its path, so a path of many parts weighs more.
part_weight(k, c) := 1 + (((word_parts(c) * pair_factor(c)) + folder_parts(k, c)) / 4)

word_parts(c) := max(array.concat([0], [parts_in(w.value) | some w in array.concat(c.args, [r.target | some r in c.redirections])]))

parts_in(t) := count(split(replace(t, `\`, "/"), "/"))

# `ls` and `find` join a folder and a name.
pair_factor(c) := 2 if c.name in (folder_listers | {"find", "gfind"})

pair_factor(c) := 1 if not c.name in (folder_listers | {"find", "gfind"})

folder_parts(_, c) := parts_in(c.cwd.path) + 1 if c.cwd.kind in {"absolute", "relative", "home"}

folder_parts(_, c) := max_cd_parts if c.cwd.kind == "unknown"

folder_parts(_, c) := 0 if not c.cwd.kind in {"absolute", "relative", "home", "unknown"}

max_cd_parts := max(array.concat([0], [parts_in(t) | some [_, t] in cd_targets]))

long_word_tests(k, c) := word_tests(k, c) if long_folder(k, c)

long_word_tests(k, c) := count([w | some w in opened_words(c); long_text(w.value)]) + long_list_tests(k, c) if not long_folder(k, c)

long_list_tests(k, c) := (((count(folders_c) * count(names_c)) - (count(short_folders) * count(short_names))) + (count(folders_c) - count(short_folders))) + count([a | some a in c.args; long_text(a.value)]) if {
	tested_list(k)
	folders_c := listed_folders(c)
	names_c := listed_names(c)
	short_folders := [f | some f in folders_c; not long_text(f)]
	short_names := [n | some n in names_c; not long_name(n)]
}

long_list_tests(k, _) := 0 if not tested_list(k)

# A folder that the command can read its words in, with a wildcard or the text of a secret.
long_folder(_, c) if {
	c.cwd.kind in {"absolute", "relative", "home"}
	long_text(c.cwd.path)
}

long_folder(k, c) if {
	c.cwd.kind == "unknown"
	first_long_cd < k
}

# The first command that names a folder with long text for `cd`.
first_long_cd := min({j | some [j, _] in long_cd_targets})

long_text(t) if regex.match(secret_marks, lower(t))

long_text(t) if regex.match(`[*?\[]`, t)

# `*` alone, the name that `ls` lists, selects no secret below a folder that has no
# long text. A name of a file of a store is a long test for each folder of `find`.
long_name(n) if {
	long_text(n)
	not regex.match(`^\*+$`, n)
}

long_name(n) if names_a_store_file(lower(n))

lists_secret(k, c) if {
	some w in listed_words(k, c)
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
	names_one_of(name, searched_files)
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
listed_words(k, c) := array.concat(in_folders(k, c), as_written(c)) if c.name in (folder_listers | {"find", "gfind"})

in_folders(k, c) := in_each(listed_folders(c), listed_names(c)) if long_folder(k, c)

# In a folder without long text, a name is wide only when the name is, and a word that is
# not wide selects no secret when the command is read in no folder with long text.
in_folders(k, c) := array.concat(in_each(marked, listed_names(c)), in_each(unmarked, wide_names(c))) if {
	not long_folder(k, c)
	[marked, unmarked] := split_folders(c)
}

split_folders(c) := [[f | some f in folders; long_text(f)], [f | some f in folders; not long_text(f)]] if {
	folders := listed_folders(c)
}

wide_names(c) := [n | some n in listed_names(c); wide_word(n)]

in_each(folders, names) := [{"value": concat("/", [trim_right(folder, `/\`), name]), "expands": ["glob"]} |
	some folder in folders
	some name in names
]

# A start point can itself be the file that is listed, or a wildcard that selects files:
# `gci ~\.ssh\* | gc`.
as_written(c) := [{"value": folder, "expands": ["glob"]} | some folder in listed_folders(c)]

# The start folders of `find` are before its first option.
listed_folders(c) := folders_or_here([w.value | some w in array.slice(c.args, 0, first_option(c))]) if {
	not c.name in folder_listers
}

first_option(c) := min(array.concat([k | some k, o in c.args; startswith(o.value, "-")], [count(c.args)]))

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
	some folder in tested_folders(k, c, w)
	selects_secret(concat("/", [folder, w.value]), in_folder(folder, w))
}

# The texts of a secret and the wildcards have no `/`, so a path in a folder has one only
# when the folder or the word has it. In a folder without one, a word selects a secret
# only when it is `wide`. A word that is not is tested only in the folders with one.
tested_folders(k, c, w) := folders(k, c) if wide_word(w.value)

tested_folders(k, c, w) := long_folders(k, c) if not wide_word(w.value)

# A word that can select a secret after a folder without long text. Each text of a secret
# and each match of `may_select_text` in such a path is in the word or starts after the
# `/` that ends the folder.
wide_word(t) if may_select_text(concat("/", ["", t]))

long_folders(k, c) := {t | some [j, t] in long_cd_targets; j < k} if c.cwd.kind == "unknown"

long_folders(k, c) := {f | some f in folders(k, c); long_text(f)} if not c.cwd.kind == "unknown"

long_cd_targets := [[j, t] | some [j, t] in cd_targets; long_text(t)]

# A wildcard in the folder makes the whole path a wildcard: `cd ~\.ss*; gc id_rsa`.
in_folder(folder, w) := object.union(w, {"expands": ["glob"]}) if regex.match(`[*?\[]`, folder)

in_folder(folder, w) := w if not regex.match(`[*?\[]`, folder)

folders(_, c) := {c.cwd.path} if c.cwd.kind in {"absolute", "relative"}

folders(_, c) := {concat("/", ["~", c.cwd.path])} if c.cwd.kind == "home"

# `cd $env:LOCALAPPDATA\...` leaves the folder unknown. The `cd` still names it.
folders(k, c) := {t | some [j, t] in cd_targets; j < k} if c.cwd.kind == "unknown"

cd_targets := [[j, t.value] |
	some j, d in starter.shell_commands
	d.name in {"cd", "chdir", "pushd"}
	some t in d.args
	not startswith(t.value, "-")
]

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
