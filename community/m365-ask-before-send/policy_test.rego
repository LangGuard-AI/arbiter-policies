package arbiter.custom.m365_ask_before_send_test

import data.arbiter.custom.m365_ask_before_send as policy
import rego.v1

# example: m365 teams message send  (expect ASK)
test_0_m365_teams_message_send if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "m365 teams message send --teamId T1 --channelId C1 --message hi"}}, "shell": {"commands": [{"name": "m365", "args": [{"value": "teams", "expands": [], "resolution": "literal"}, {"value": "message", "expands": [], "resolution": "literal"}, {"value": "send", "expands": [], "resolution": "literal"}, {"value": "--teamId", "expands": [], "resolution": "literal"}, {"value": "T1", "expands": [], "resolution": "literal"}, {"value": "--channelId", "expands": [], "resolution": "literal"}, {"value": "C1", "expands": [], "resolution": "literal"}, {"value": "--message", "expands": [], "resolution": "literal"}, {"value": "hi", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: curl with a port in the Graph URL  (expect ASK)
test_1_curl_with_a_port_in_the_graph_url if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl -d @m.json https://graph.microsoft.com:443/v1.0/me/sendMail"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "-d", "expands": [], "resolution": "literal"}, {"value": "@m.json", "expands": [], "resolution": "literal"}, {"value": "https://graph.microsoft.com:443/v1.0/me/sendMail", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: m365 request --url=@graph form  (expect ASK)
test_2_m365_request_url_graph_form if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "m365 request --url=@graph/me/sendMail --method post"}}, "shell": {"commands": [{"name": "m365", "args": [{"value": "request", "expands": [], "resolution": "literal"}, {"value": "--url=@graph/me/sendMail", "expands": [], "resolution": "literal"}, {"value": "--method", "expands": [], "resolution": "literal"}, {"value": "post", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: do_action on /me/messages/{id}/send  (expect ASK)
test_3_do_action_on_me_messages_id_send if {
	count(policy.ask) > 0 with input as {"tool": {"name": "mcp__workiq__do_action", "kind": "other", "sent_name": "mcp__workiq__do_action", "input": {"actionUrl": "/me/messages/AAMk1/send"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: do_action on /me/sendMail  (expect ASK)
test_4_do_action_on_me_sendmail if {
	count(policy.ask) > 0 with input as {"tool": {"name": "mcp__workiq__do_action", "kind": "other", "sent_name": "mcp__workiq__do_action", "input": {"actionUrl": "/me/sendMail", "jsonBody": "{}"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: create_entity in a Teams chat  (expect ASK)
test_5_create_entity_in_a_teams_chat if {
	count(policy.ask) > 0 with input as {"tool": {"name": "mcp__workiq__create_entity", "kind": "other", "sent_name": "mcp__workiq__create_entity", "input": {"parentUrl": "/chats/19:abc/messages", "jsonBody": "{}"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: m365 outlook mail send  (expect ASK)
test_6_m365_outlook_mail_send if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "m365 outlook mail send --to chris@contoso.com --subject DG2000 Data Sheets --bodyContents x"}}, "shell": {"commands": [{"name": "m365", "args": [{"value": "outlook", "expands": [], "resolution": "literal"}, {"value": "mail", "expands": [], "resolution": "literal"}, {"value": "send", "expands": [], "resolution": "literal"}, {"value": "--to", "expands": [], "resolution": "literal"}, {"value": "chris@contoso.com", "expands": [], "resolution": "literal"}, {"value": "--subject", "expands": [], "resolution": "literal"}, {"value": "DG2000 Data Sheets", "expands": [], "resolution": "literal"}, {"value": "--bodyContents", "expands": [], "resolution": "literal"}, {"value": "x", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: m365 teams chat message send  (expect ASK)
test_7_m365_teams_chat_message_send if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "m365 teams chat message send --userEmails alexw@contoso.com --message Welcome to Teams"}}, "shell": {"commands": [{"name": "m365", "args": [{"value": "teams", "expands": [], "resolution": "literal"}, {"value": "chat", "expands": [], "resolution": "literal"}, {"value": "message", "expands": [], "resolution": "literal"}, {"value": "send", "expands": [], "resolution": "literal"}, {"value": "--userEmails", "expands": [], "resolution": "literal"}, {"value": "alexw@contoso.com", "expands": [], "resolution": "literal"}, {"value": "--message", "expands": [], "resolution": "literal"}, {"value": "Welcome to Teams", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: curl POST to Graph sendMail  (expect ASK)
test_8_curl_post_to_graph_sendmail if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl -X POST https://graph.microsoft.com/v1.0/me/sendMail -d @mail.json"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "-X", "expands": [], "resolution": "literal"}, {"value": "POST", "expands": [], "resolution": "literal"}, {"value": "https://graph.microsoft.com/v1.0/me/sendMail", "expands": [], "resolution": "literal"}, {"value": "-d", "expands": [], "resolution": "literal"}, {"value": "@mail.json", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: az rest POST to a channel  (expect ASK)
test_9_az_rest_post_to_a_channel if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "az rest --method post --uri https://graph.microsoft.com/v1.0/teams/T1/channels/C1/messages --body {\"body\": {\"content\": \"hi\"}}"}}, "shell": {"commands": [{"name": "az", "args": [{"value": "rest", "expands": [], "resolution": "literal"}, {"value": "--method", "expands": [], "resolution": "literal"}, {"value": "post", "expands": [], "resolution": "literal"}, {"value": "--uri", "expands": [], "resolution": "literal"}, {"value": "https://graph.microsoft.com/v1.0/teams/T1/channels/C1/messages", "expands": [], "resolution": "literal"}, {"value": "--body", "expands": [], "resolution": "literal"}, {"value": "{\"body\": {\"content\": \"hi\"}}", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: m365 request POST to a reply action  (expect ASK)
test_10_m365_request_post_to_a_reply_action if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "m365 request --method post --url @graph/me/messages/AAMk1/reply --body @reply.json"}}, "shell": {"commands": [{"name": "m365", "args": [{"value": "request", "expands": [], "resolution": "literal"}, {"value": "--method", "expands": [], "resolution": "literal"}, {"value": "post", "expands": [], "resolution": "literal"}, {"value": "--url", "expands": [], "resolution": "literal"}, {"value": "@graph/me/messages/AAMk1/reply", "expands": [], "resolution": "literal"}, {"value": "--body", "expands": [], "resolution": "literal"}, {"value": "@reply.json", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: do_action that moves a message  (expect no match)
test_11_do_action_that_moves_a_message if {
	count(policy.ask) == 0 with input as {"tool": {"name": "mcp__workiq__do_action", "kind": "other", "sent_name": "mcp__workiq__do_action", "input": {"actionUrl": "/me/messages/AAMk1/move", "jsonBody": "{}"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: fetch of a message  (expect no match)
test_12_fetch_of_a_message if {
	count(policy.ask) == 0 with input as {"tool": {"name": "mcp__workiq__fetch", "kind": "other", "sent_name": "mcp__workiq__fetch", "input": {"entityUrls": ["/me/messages/AAMk1"]}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: m365 outlook message get  (expect no match)
test_13_m365_outlook_message_get if {
	count(policy.ask) == 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "m365 outlook message get --id AAMk1"}}, "shell": {"commands": [{"name": "m365", "args": [{"value": "outlook", "expands": [], "resolution": "literal"}, {"value": "message", "expands": [], "resolution": "literal"}, {"value": "get", "expands": [], "resolution": "literal"}, {"value": "--id", "expands": [], "resolution": "literal"}, {"value": "AAMk1", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: curl GET of chat messages  (expect no match)
test_14_curl_get_of_chat_messages if {
	count(policy.ask) == 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl https://graph.microsoft.com/v1.0/chats/19:abc/messages"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "https://graph.microsoft.com/v1.0/chats/19:abc/messages", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: az rest GET of messages  (expect no match)
test_15_az_rest_get_of_messages if {
	count(policy.ask) == 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "az rest --method get --uri https://graph.microsoft.com/v1.0/me/messages"}}, "shell": {"commands": [{"name": "az", "args": [{"value": "rest", "expands": [], "resolution": "literal"}, {"value": "--method", "expands": [], "resolution": "literal"}, {"value": "get", "expands": [], "resolution": "literal"}, {"value": "--uri", "expands": [], "resolution": "literal"}, {"value": "https://graph.microsoft.com/v1.0/me/messages", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}
