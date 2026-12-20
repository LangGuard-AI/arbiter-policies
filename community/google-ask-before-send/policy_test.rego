package arbiter.custom.google_ask_before_send_test

import data.arbiter.custom.google_ask_before_send as policy
import rego.v1

# example: curl with a port in the Gmail URL  (expect ASK)
test_0_curl_with_a_port_in_the_gmail_url if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl -d @m.json https://gmail.googleapis.com:443/gmail/v1/users/me/messages/send"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "-d", "expands": [], "resolution": "literal"}, {"value": "@m.json", "expands": [], "resolution": "literal"}, {"value": "https://gmail.googleapis.com:443/gmail/v1/users/me/messages/send", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: Gmail send_message  (expect ASK)
test_1_gmail_send_message if {
	count(policy.ask) > 0 with input as {"tool": {"name": "mcp__gmail__send_message", "kind": "other", "sent_name": "mcp__gmail__send_message", "input": {"to": ["a@example.com"], "subject": "x", "body": "y"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: Gmail forward  (expect ASK)
test_2_gmail_forward if {
	count(policy.ask) > 0 with input as {"tool": {"name": "mcp__claude_ai_Gmail__forward", "kind": "other", "sent_name": "mcp__claude_ai_Gmail__forward", "input": {"messageId": "m1", "to": ["a@example.com"]}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: Google Chat send_message  (expect ASK)
test_3_google_chat_send_message if {
	count(policy.ask) > 0 with input as {"tool": {"name": "mcp__google_chat__send_message", "kind": "other", "sent_name": "mcp__google_chat__send_message", "input": {"text": "hi"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: gwscli gmail send_message --to=a@example.com  (expect ASK)
test_4_gwscli_gmail_send_message_to_a_example_com if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gwscli gmail send_message --to=a@example.com"}}, "shell": {"commands": [{"name": "gwscli", "args": [{"value": "gmail", "expands": [], "resolution": "literal"}, {"value": "send_message", "expands": [], "resolution": "literal"}, {"value": "--to=a@example.com", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: gws gmail +send --to a@example.com --subject hi  (expect ASK)
test_5_gws_gmail_send_to_a_example_com_subject_hi if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gws gmail +send --to a@example.com --subject hi"}}, "shell": {"commands": [{"name": "gws", "args": [{"value": "gmail", "expands": [], "resolution": "literal"}, {"value": "+send", "expands": [], "resolution": "literal"}, {"value": "--to", "expands": [], "resolution": "literal"}, {"value": "a@example.com", "expands": [], "resolution": "literal"}, {"value": "--subject", "expands": [], "resolution": "literal"}, {"value": "hi", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: gws gmail users messages send  (expect ASK)
test_6_gws_gmail_users_messages_send if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gws gmail users messages send --params {\"userId\": \"me\"} --json {\"raw\": \"abc\"}"}}, "shell": {"commands": [{"name": "gws", "args": [{"value": "gmail", "expands": [], "resolution": "literal"}, {"value": "users", "expands": [], "resolution": "literal"}, {"value": "messages", "expands": [], "resolution": "literal"}, {"value": "send", "expands": [], "resolution": "literal"}, {"value": "--params", "expands": [], "resolution": "literal"}, {"value": "{\"userId\": \"me\"}", "expands": [], "resolution": "literal"}, {"value": "--json", "expands": [], "resolution": "literal"}, {"value": "{\"raw\": \"abc\"}", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: gws chat +send  (expect ASK)
test_7_gws_chat_send if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gws chat +send --space spaces/AAA --text hi"}}, "shell": {"commands": [{"name": "gws", "args": [{"value": "chat", "expands": [], "resolution": "literal"}, {"value": "+send", "expands": [], "resolution": "literal"}, {"value": "--space", "expands": [], "resolution": "literal"}, {"value": "spaces/AAA", "expands": [], "resolution": "literal"}, {"value": "--text", "expands": [], "resolution": "literal"}, {"value": "hi", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: gam user sendemail  (expect ASK)
test_8_gam_user_sendemail if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gam user bob@example.com sendemail to a@example.com subject hi"}}, "shell": {"commands": [{"name": "gam", "args": [{"value": "user", "expands": [], "resolution": "literal"}, {"value": "bob@example.com", "expands": [], "resolution": "literal"}, {"value": "sendemail", "expands": [], "resolution": "literal"}, {"value": "to", "expands": [], "resolution": "literal"}, {"value": "a@example.com", "expands": [], "resolution": "literal"}, {"value": "subject", "expands": [], "resolution": "literal"}, {"value": "hi", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: gam user forward messages  (expect ASK)
test_9_gam_user_forward_messages if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gam user bob@example.com forward messages to a@example.com ids m1"}}, "shell": {"commands": [{"name": "gam", "args": [{"value": "user", "expands": [], "resolution": "literal"}, {"value": "bob@example.com", "expands": [], "resolution": "literal"}, {"value": "forward", "expands": [], "resolution": "literal"}, {"value": "messages", "expands": [], "resolution": "literal"}, {"value": "to", "expands": [], "resolution": "literal"}, {"value": "a@example.com", "expands": [], "resolution": "literal"}, {"value": "ids", "expands": [], "resolution": "literal"}, {"value": "m1", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: curl POST to Gmail messages send  (expect ASK)
test_10_curl_post_to_gmail_messages_send if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl -X POST https://gmail.googleapis.com/gmail/v1/users/me/messages/send -d @msg.json"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "-X", "expands": [], "resolution": "literal"}, {"value": "POST", "expands": [], "resolution": "literal"}, {"value": "https://gmail.googleapis.com/gmail/v1/users/me/messages/send", "expands": [], "resolution": "literal"}, {"value": "-d", "expands": [], "resolution": "literal"}, {"value": "@msg.json", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: curl POST to a Chat space  (expect ASK)
test_11_curl_post_to_a_chat_space if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl https://chat.googleapis.com/v1/spaces/AAA/messages --json {\"text\": \"hi\"}"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "https://chat.googleapis.com/v1/spaces/AAA/messages", "expands": [], "resolution": "literal"}, {"value": "--json", "expands": [], "resolution": "literal"}, {"value": "{\"text\": \"hi\"}", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: Gmail create_draft  (expect no match)
test_12_gmail_create_draft if {
	count(policy.ask) == 0 with input as {"tool": {"name": "mcp__gmail__create_draft", "kind": "other", "sent_name": "mcp__gmail__create_draft", "input": {"to": ["a@example.com"]}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: Gmail search_threads  (expect no match)
test_13_gmail_search_threads if {
	count(policy.ask) == 0 with input as {"tool": {"name": "mcp__gmail__search_threads", "kind": "other", "sent_name": "mcp__gmail__search_threads", "input": {"query": "invoice"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: gwscli gmail create_draft  (expect no match)
test_14_gwscli_gmail_create_draft if {
	count(policy.ask) == 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gwscli gmail create_draft --to=a@example.com"}}, "shell": {"commands": [{"name": "gwscli", "args": [{"value": "gmail", "expands": [], "resolution": "literal"}, {"value": "create_draft", "expands": [], "resolution": "literal"}, {"value": "--to=a@example.com", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: gws gmail users messages list  (expect no match)
test_15_gws_gmail_users_messages_list if {
	count(policy.ask) == 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gws gmail users messages list --params {\"maxResults\": 3}"}}, "shell": {"commands": [{"name": "gws", "args": [{"value": "gmail", "expands": [], "resolution": "literal"}, {"value": "users", "expands": [], "resolution": "literal"}, {"value": "messages", "expands": [], "resolution": "literal"}, {"value": "list", "expands": [], "resolution": "literal"}, {"value": "--params", "expands": [], "resolution": "literal"}, {"value": "{\"maxResults\": 3}", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: curl GET of Chat space messages  (expect no match)
test_16_curl_get_of_chat_space_messages if {
	count(policy.ask) == 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl https://chat.googleapis.com/v1/spaces/AAA/messages"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "https://chat.googleapis.com/v1/spaces/AAA/messages", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}
