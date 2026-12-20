# description: Blocks an anonymous sharing link, and asks before each other sharing link or invitation, through the Work IQ MCP server, the CLI for Microsoft 365 or a direct Microsoft Graph call.
package arbiter.custom.m365_sharing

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

# A Microsoft Graph URL, with or without a port, or the `@graph` and `@graphbeta`
# tokens of `m365 request`, also in `--url=@graph/...`.
graph_host := `(?i)(graph\.microsoft\.com(:\d+)?/(v1\.0|beta)/|(^|=)@graph(beta)?/)`

# An HTTP command with a Graph URL whose path matches the pattern.
graph_call(c, path) if {
	http_call(c)
	some s in vals(c)
	regex.match(graph_host, s)
	regex.match(path, s)
}

# `jsonBody` is JSON text. A body that is not JSON gives no scope.
body := json.unmarshal(input.tool.input.jsonBody) if {
	is_string(input.tool.input.jsonBody)
	json.is_valid(input.tool.input.jsonBody)
}

body := input.tool.input.jsonBody if is_object(input.tool.input.jsonBody)

action := lower(input.tool.input.actionUrl) if {
	mcp_tool == "do_action"
	is_string(input.tool.input.actionUrl)
}

anonymous if {
	is_string(body.scope)
	lower(body.scope) == "anonymous"
}

deny contains {"id": "m365-sharing", "msg": "createLink makes a link that anyone can open"} if {
	regex.match(`/createlink/?(\?.*)?$`, action)
	anonymous
}

ask contains {"id": "m365-sharing", "msg": "createLink makes a sharing link"} if {
	regex.match(`/createlink/?(\?.*)?$`, action)
	not anonymous
}

ask contains {"id": "m365-sharing", "msg": "invite shares a file or folder"} if {
	regex.match(`/invite/?(\?.*)?$`, action)
}

# The CLI for Microsoft 365 (m365): `spo file|folder sharinglink add`. With no
# `--scope`, the link gets the organization's default scope.
m365_link(c) if {
	c.name == "m365"
	concat(" ", lead(c)) in {"spo file sharinglink add", "spo folder sharinglink add"}
}

m365_anonymous(c) if {
	some v in option_values(c, {"--scope"})
	lower(v) == "anonymous"
}

deny contains {"id": "m365-sharing", "msg": "m365 sharinglink add makes a link that anyone can open"} if {
	some c in commands
	m365_link(c)
	m365_anonymous(c)
}

ask contains {"id": "m365-sharing", "msg": "m365 sharinglink add makes a sharing link"} if {
	some c in commands
	m365_link(c)
	not m365_anonymous(c)
}

# Microsoft Graph called directly: curl, wget, HTTPie, `az rest` or `m365 request`.
anonymous_body(c) if {
	some s in vals(c)
	regex.match(`(?i)\bscope["']?\s*(:=|:|=)\s*["']?anonymous\b`, s)
}

graph_link(c) if {
	graph_call(c, `(?i)/createlink/?(\?.*)?$`)
	writes(c)
}

deny contains {"id": "m365-sharing", "msg": sprintf("%s makes a Graph link that anyone can open", [c.name])} if {
	some c in commands
	graph_link(c)
	anonymous_body(c)
}

ask contains {"id": "m365-sharing", "msg": sprintf("%s makes a Graph sharing link", [c.name])} if {
	some c in commands
	graph_link(c)
	not anonymous_body(c)
}

ask contains {"id": "m365-sharing", "msg": sprintf("%s shares a file or folder through Graph", [c.name])} if {
	some c in commands
	graph_call(c, `(?i)/invite/?(\?.*)?$`)
	writes(c)
}
