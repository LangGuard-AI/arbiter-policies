# description: Asks before an agent deletes or trashes Google Workspace data through an MCP tool, gwscli, gws, GAM or a direct API call.
package arbiter.custom.google_ask_before_delete

import rego.v1

# The tool part of an MCP tool name: `mcp__<server>__<tool>`. The server part is
# the name the user gave the server in the harness config, so it is not matched.
mcp_tool := t if {
	n := input.tool.sent_name
	is_string(n)
	regex.match(`^mcp(__|:)`, n)
	parts := regex.split(`__|:`, n)
	t := parts[count(parts) - 1]
}

# The commands of a shell call, as the engine parsed them. `name` is the program
# after wrappers such as `sudo` and `env`, and a command inside `sh -c` is listed too.
commands := input.shell.commands if is_array(input.shell.commands)

vals(c) := [w.value | some w in c.args]

# The words that are not options.
words(c) := [v | some v in vals(c); not startswith(v, "-")]

# The words before the first option: `m365 outlook mail send --to x` gives
# `outlook mail send`.
lead(c) := array.slice(vals(c), 0, first_option(c))

first_option(c) := min(idx) if {
	idx := [i | some i, v in vals(c); startswith(v, "-")]
	count(idx) > 0
} else := count(c.args)

# The values of an option, written `--name value` or `--name=value`.
option_values(c, names) := [v |
	some i, s in vals(c)
	v := option_value(vals(c), i, s, names)
]

option_value(vs, i, s, names) := vs[i + 1] if s in names

option_value(_, _, s, names) := substring(s, count(n) + 1, -1) if {
	some n in names
	startswith(n, "--")
	startswith(s, concat("", [n, "="]))
}

# A command that sends an HTTP request: curl, wget, HTTPie, `az rest` and
# `m365 request`.
http_call(c) if c.name in {"curl", "wget", "http", "https"}

http_call(c) if {
	c.name == "az"
	lead(c)[0] == "rest"
}

http_call(c) if {
	c.name == "m365"
	lead(c)[0] == "request"
}

# The HTTP method in upper case. A method the text does not give is the
# program's default. `az rest` with no `--method` is "UNKNOWN".
method(c) := upper(ms[count(ms) - 1]) if {
	ms := explicit_methods(c)
	count(ms) > 0
} else := implied_method(c)

explicit_methods(c) := [m | some i, s in vals(c); m := curl_x(vals(c), i, s)] if c.name == "curl"

explicit_methods(c) := option_values(c, {"--method"}) if c.name == "wget"

explicit_methods(c) := option_values(c, {"--method", "-m"}) if c.name in {"az", "m365"}

# HTTPie: an upper-case method word, or a lower-case one as the first word.
explicit_methods(c) := array.concat([w | w := words(c)[0]; regex.match(`^(get|post|put|patch|delete|head|options)$`, w)], [w | some w in words(c); regex.match(`^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$`, w)]) if c.name in {"http", "https"}

# curl reads short options together, as in `-sX DELETE`, `-sXDELETE` and `-sSd body`.
# These are curl short options that take no value.
curl_flags := `^-[sSvkLifgGINnqjJORlMpZ0-9#]*`

curl_x(vs, i, s) := vs[i + 1] if s == "--request"

curl_x(_, _, s) := substring(s, 10, -1) if startswith(s, "--request=")

curl_x(vs, i, s) := vs[i + 1] if regex.match(concat("", [curl_flags, `X$`]), s)

curl_x(_, _, s) := regex.replace(s, concat("", [curl_flags, `X`]), "") if regex.match(concat("", [curl_flags, `X.`]), s)

curl_body(s) if regex.match(concat("", [curl_flags, `[dFT]`]), s)

curl_body(s) if {
	some f in {"--data", "--json", "--form", "--upload-file"}
	startswith(s, f)
}

implied_method(c) := "POST" if {
	c.name == "curl"
	some s in vals(c)
	curl_body(s)
} else := "POST" if {
	c.name == "wget"
	some s in vals(c)
	some f in {"--post-data", "--post-file"}
	startswith(s, f)
} else := "POST" if {
	c.name in {"http", "https"}
	some s in words(c)
	regex.match(`^[^=:@/]+:?=([^=]|$)`, s)
} else := "POST" if {
	c.name in {"http", "https"}
	some s in vals(c)
	startswith(s, "--raw")
} else := "GET" if {
	c.name in {"curl", "wget", "http", "https", "m365"}
} else := "UNKNOWN"

# A request that can change data.
writes(c) if not method(c) in {"GET", "HEAD", "OPTIONS"}

# An HTTP command with a word that matches the pattern, such as its URL.
http_word(c, pattern) if {
	http_call(c)
	some s in vals(c)
	regex.match(pattern, s)
}

# Google's Calendar, Tasks, Gmail and Drive MCP tools that delete or trash.
delete_tools := {"delete_event", "delete_task", "delete_draft", "delete_label", "trash_message", "trash_thread", "trash_file"}

ask contains {"id": "google-ask-before-delete", "msg": sprintf("%s deletes an item", [mcp_tool])} if {
	mcp_tool in delete_tools
}

# gwscli, Google's Workspace CLI: an action whose name starts with `delete_` or
# `trash_`, such as `gwscli calendar delete_event`.
ask contains {"id": "google-ask-before-delete", "msg": sprintf("gwscli %s %s deletes an item", [ws[0], ws[1]])} if {
	some c in commands
	c.name == "gwscli"
	ws := words(c)
	regex.match(`^(delete|trash)_`, ws[1])
}

# gws (github.com/googleworkspace/cli): an API method that deletes or trashes,
# such as `gws calendar events delete`.
gws_delete_methods := {"delete", "batchDelete", "trash", "emptyTrash"}

ask contains {"id": "google-ask-before-delete", "msg": sprintf("gws %s %s deletes data", [ws[0], m])} if {
	some c in commands
	c.name == "gws"
	ws := words(c)
	some m in array.slice(ws, 1, count(ws))
	m in gws_delete_methods
}

# GAM: the `delete`, `trash` and `wipe` commands, such as
# `gam calendars <calendar> delete event <id>`.
ask contains {"id": "google-ask-before-delete", "msg": sprintf("gam %s deletes data", [lower(v)])} if {
	some c in commands
	c.name == "gam"
	some v in vals(c)
	lower(v) in {"delete", "trash", "wipe"}
}

# A Google API called directly: a DELETE request, or a Gmail trash or
# batchDelete.
ask contains {"id": "google-ask-before-delete", "msg": sprintf("%s sends a DELETE request to a Google API", [c.name])} if {
	some c in commands
	http_word(c, `(?i)googleapis\.com(:\d+)?/`)
	method(c) == "DELETE"
}

ask contains {"id": "google-ask-before-delete", "msg": sprintf("%s trashes or deletes Gmail messages", [c.name])} if {
	some c in commands
	http_word(c, `(?i)googleapis\.com(:\d+)?/gmail/v1/users/[^/]+/(messages|threads)/([^/]+/trash|batchDelete)`)
	writes(c)
}
