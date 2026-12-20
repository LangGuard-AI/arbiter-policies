# description: Asks before an agent sends, replies to or forwards a Gmail or Google Chat message through an MCP tool, gwscli, gws, GAM or a direct API call.
package arbiter.custom.google_ask_before_send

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

send_tools := {"send_message", "reply", "forward"}

ask contains {"id": "google-ask-before-send", "msg": sprintf("%s sends a message", [mcp_tool])} if {
	mcp_tool in send_tools
}

# gwscli, Google's Workspace CLI: `gwscli <service> <action>`. Its actions have
# the names of the Google MCP tools.
ask contains {"id": "google-ask-before-send", "msg": sprintf("gwscli %s %s sends a message", [ws[0], ws[1]])} if {
	some c in commands
	c.name == "gwscli"
	ws := words(c)
	ws[1] in send_tools
}

# gws (github.com/googleworkspace/cli): the helpers, and the API methods
# `gmail users messages send`, `gmail users drafts send` and
# `chat spaces messages create`.
gws_send_helpers := {"+send", "+reply", "+reply-all", "+forward"}

ask contains {"id": "google-ask-before-send", "msg": sprintf("gws %s %s sends a message", [ws[0], h])} if {
	some c in commands
	c.name == "gws"
	ws := words(c)
	ws[0] in {"gmail", "chat"}
	some h in ws
	h in gws_send_helpers
}

ask contains {"id": "google-ask-before-send", "msg": "gws gmail sends a message"} if {
	some c in commands
	c.name == "gws"
	ws := words(c)
	ws[0] == "gmail"
	regex.match(`(^| |\.)(messages|drafts)[ .]send( |$)`, concat(" ", ws))
}

ask contains {"id": "google-ask-before-send", "msg": "gws chat posts a message"} if {
	some c in commands
	c.name == "gws"
	ws := words(c)
	ws[0] == "chat"
	regex.match(`(^| |\.)messages[ .]create( |$)`, concat(" ", ws))
}

# GAM: `sendemail`, `sendreply` and `forward message|messages|thread|threads`.
ask contains {"id": "google-ask-before-send", "msg": sprintf("gam %s sends a message", [lower(v)])} if {
	some c in commands
	c.name == "gam"
	some v in vals(c)
	lower(v) in {"sendemail", "sendreply"}
}

ask contains {"id": "google-ask-before-send", "msg": "gam forward sends a message"} if {
	some c in commands
	c.name == "gam"
	vs := vals(c)
	some i, v in vs
	lower(v) == "forward"
	lower(vs[i + 1]) in {"message", "messages", "thread", "threads"}
}

# The Gmail and Google Chat APIs called directly.
ask contains {"id": "google-ask-before-send", "msg": sprintf("%s calls the Gmail send API", [c.name])} if {
	some c in commands
	http_word(c, `(?i)googleapis\.com(:\d+)?/(upload/)?gmail/v1/users/[^/]+/(messages|drafts)/send`)
}

ask contains {"id": "google-ask-before-send", "msg": sprintf("%s posts a Google Chat message", [c.name])} if {
	some c in commands
	http_word(c, `(?i)chat\.googleapis\.com(:\d+)?/v1/spaces/[^/]+/messages`)
	writes(c)
}
