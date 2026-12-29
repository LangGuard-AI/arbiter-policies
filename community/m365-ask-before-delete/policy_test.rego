package arbiter.custom.m365_ask_before_delete_test

import data.arbiter.custom.m365_ask_before_delete as policy
import rego.v1

# example: curl -sX DELETE of a message  (expect ASK)
test_0_curl_sx_delete_of_a_message if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl -sX DELETE https://graph.microsoft.com/v1.0/me/messages/AAMk1"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "-sX", "expands": [], "resolution": "literal"}, {"value": "DELETE", "expands": [], "resolution": "literal"}, {"value": "https://graph.microsoft.com/v1.0/me/messages/AAMk1", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: delete_entity on a message  (expect ASK)
test_1_delete_entity_on_a_message if {
	count(policy.ask) > 0 with input as {"tool": {"name": "mcp__workiq__delete_entity", "kind": "other", "sent_name": "mcp__workiq__delete_entity", "input": {"entityUrl": "/me/messages/AAMk1"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: m365 spo file remove  (expect ASK)
test_2_m365_spo_file_remove if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "m365 spo file remove --webUrl https://contoso.sharepoint.com/sites/x --url /sites/x/Shared Documents/a.docx --force"}}, "shell": {"commands": [{"name": "m365", "args": [{"value": "spo", "expands": [], "resolution": "literal"}, {"value": "file", "expands": [], "resolution": "literal"}, {"value": "remove", "expands": [], "resolution": "literal"}, {"value": "--webUrl", "expands": [], "resolution": "literal"}, {"value": "https://contoso.sharepoint.com/sites/x", "expands": [], "resolution": "literal"}, {"value": "--url", "expands": [], "resolution": "literal"}, {"value": "/sites/x/Shared Documents/a.docx", "expands": [], "resolution": "literal"}, {"value": "--force", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: curl DELETE of a message  (expect ASK)
test_3_curl_delete_of_a_message if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl -X DELETE https://graph.microsoft.com/v1.0/me/messages/AAMk1"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "-X", "expands": [], "resolution": "literal"}, {"value": "DELETE", "expands": [], "resolution": "literal"}, {"value": "https://graph.microsoft.com/v1.0/me/messages/AAMk1", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: m365 request DELETE of an event  (expect ASK)
test_4_m365_request_delete_of_an_event if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "m365 request --method delete --url @graph/me/events/AAMk2"}}, "shell": {"commands": [{"name": "m365", "args": [{"value": "request", "expands": [], "resolution": "literal"}, {"value": "--method", "expands": [], "resolution": "literal"}, {"value": "delete", "expands": [], "resolution": "literal"}, {"value": "--url", "expands": [], "resolution": "literal"}, {"value": "@graph/me/events/AAMk2", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: update_entity on an event  (expect no match)
test_5_update_entity_on_an_event if {
	count(policy.ask) == 0 with input as {"tool": {"name": "mcp__workiq__update_entity", "kind": "other", "sent_name": "mcp__workiq__update_entity", "input": {"entityUrl": "/me/events/AAMk2", "jsonBody": "{}"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: curl GET of a message  (expect no match)
test_6_curl_get_of_a_message if {
	count(policy.ask) == 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl https://graph.microsoft.com/v1.0/me/messages/AAMk1"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "https://graph.microsoft.com/v1.0/me/messages/AAMk1", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: m365 spo file get  (expect no match)
test_7_m365_spo_file_get if {
	count(policy.ask) == 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "m365 spo file get --webUrl https://contoso.sharepoint.com/sites/x --url /sites/x/Shared Documents/a.docx"}}, "shell": {"commands": [{"name": "m365", "args": [{"value": "spo", "expands": [], "resolution": "literal"}, {"value": "file", "expands": [], "resolution": "literal"}, {"value": "get", "expands": [], "resolution": "literal"}, {"value": "--webUrl", "expands": [], "resolution": "literal"}, {"value": "https://contoso.sharepoint.com/sites/x", "expands": [], "resolution": "literal"}, {"value": "--url", "expands": [], "resolution": "literal"}, {"value": "/sites/x/Shared Documents/a.docx", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}
