package arbiter.custom.google_ask_before_delete_test

import data.arbiter.custom.google_ask_before_delete as policy
import rego.v1

# example: Gmail trash_thread  (expect ASK)
test_0_gmail_trash_thread if {
	count(policy.ask) > 0 with input as {"tool": {"name": "mcp__Gmail__trash_thread", "kind": "other", "sent_name": "mcp__Gmail__trash_thread", "input": {"threadId": "t1"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: Drive trash_file  (expect ASK)
test_1_drive_trash_file if {
	count(policy.ask) > 0 with input as {"tool": {"name": "mcp__Google_Drive__trash_file", "kind": "other", "sent_name": "mcp__Google_Drive__trash_file", "input": {"fileId": "f1"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: curl -sXDELETE of an event  (expect ASK)
test_2_curl_sxdelete_of_an_event if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl -sXDELETE https://www.googleapis.com/calendar/v3/calendars/primary/events/e1"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "-sXDELETE", "expands": [], "resolution": "literal"}, {"value": "https://www.googleapis.com/calendar/v3/calendars/primary/events/e1", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: HTTPie DELETE after an option  (expect ASK)
test_3_httpie_delete_after_an_option if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "http -a u:p DELETE https://tasks.googleapis.com/tasks/v1/lists/L1/tasks/T1"}}, "shell": {"commands": [{"name": "http", "args": [{"value": "-a", "expands": [], "resolution": "literal"}, {"value": "u:p", "expands": [], "resolution": "literal"}, {"value": "DELETE", "expands": [], "resolution": "literal"}, {"value": "https://tasks.googleapis.com/tasks/v1/lists/L1/tasks/T1", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: Calendar delete_event  (expect ASK)
test_4_calendar_delete_event if {
	count(policy.ask) > 0 with input as {"tool": {"name": "mcp__google_calendar__delete_event", "kind": "other", "sent_name": "mcp__google_calendar__delete_event", "input": {"eventId": "e1"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: Tasks delete_task  (expect ASK)
test_5_tasks_delete_task if {
	count(policy.ask) > 0 with input as {"tool": {"name": "mcp__google_tasks__delete_task", "kind": "other", "sent_name": "mcp__google_tasks__delete_task", "input": {"taskId": "t1"}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: gwscli calendar delete_event  (expect ASK)
test_6_gwscli_calendar_delete_event if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gwscli calendar delete_event --calendarId=primary --eventId=e1"}}, "shell": {"commands": [{"name": "gwscli", "args": [{"value": "calendar", "expands": [], "resolution": "literal"}, {"value": "delete_event", "expands": [], "resolution": "literal"}, {"value": "--calendarId=primary", "expands": [], "resolution": "literal"}, {"value": "--eventId=e1", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: gws calendar events delete  (expect ASK)
test_7_gws_calendar_events_delete if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gws calendar events delete --params {\"calendarId\": \"primary\", \"eventId\": \"e1\"}"}}, "shell": {"commands": [{"name": "gws", "args": [{"value": "calendar", "expands": [], "resolution": "literal"}, {"value": "events", "expands": [], "resolution": "literal"}, {"value": "delete", "expands": [], "resolution": "literal"}, {"value": "--params", "expands": [], "resolution": "literal"}, {"value": "{\"calendarId\": \"primary\", \"eventId\": \"e1\"}", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: gam calendars delete event  (expect ASK)
test_8_gam_calendars_delete_event if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gam calendars bob@example.com delete event e1"}}, "shell": {"commands": [{"name": "gam", "args": [{"value": "calendars", "expands": [], "resolution": "literal"}, {"value": "bob@example.com", "expands": [], "resolution": "literal"}, {"value": "delete", "expands": [], "resolution": "literal"}, {"value": "event", "expands": [], "resolution": "literal"}, {"value": "e1", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: gam user trash messages  (expect ASK)
test_9_gam_user_trash_messages if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gam user bob@example.com trash messages query older_than:1y doit"}}, "shell": {"commands": [{"name": "gam", "args": [{"value": "user", "expands": [], "resolution": "literal"}, {"value": "bob@example.com", "expands": [], "resolution": "literal"}, {"value": "trash", "expands": [], "resolution": "literal"}, {"value": "messages", "expands": [], "resolution": "literal"}, {"value": "query", "expands": [], "resolution": "literal"}, {"value": "older_than:1y", "expands": [], "resolution": "literal"}, {"value": "doit", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: curl DELETE of a task  (expect ASK)
test_10_curl_delete_of_a_task if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl -X DELETE https://tasks.googleapis.com/tasks/v1/lists/L1/tasks/T1"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "-X", "expands": [], "resolution": "literal"}, {"value": "DELETE", "expands": [], "resolution": "literal"}, {"value": "https://tasks.googleapis.com/tasks/v1/lists/L1/tasks/T1", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: curl POST of a Gmail trash  (expect ASK)
test_11_curl_post_of_a_gmail_trash if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl -XPOST https://gmail.googleapis.com/gmail/v1/users/me/messages/m1/trash"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "-XPOST", "expands": [], "resolution": "literal"}, {"value": "https://gmail.googleapis.com/gmail/v1/users/me/messages/m1/trash", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: Calendar list_events  (expect no match)
test_12_calendar_list_events if {
	count(policy.ask) == 0 with input as {"tool": {"name": "mcp__google_calendar__list_events", "kind": "other", "sent_name": "mcp__google_calendar__list_events", "input": {}}, "harness": "claude-code", "phase": "enforce", "os": "darwin"}
}

# example: gws calendar events list  (expect no match)
test_13_gws_calendar_events_list if {
	count(policy.ask) == 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "gws calendar events list --params {\"calendarId\": \"primary\"}"}}, "shell": {"commands": [{"name": "gws", "args": [{"value": "calendar", "expands": [], "resolution": "literal"}, {"value": "events", "expands": [], "resolution": "literal"}, {"value": "list", "expands": [], "resolution": "literal"}, {"value": "--params", "expands": [], "resolution": "literal"}, {"value": "{\"calendarId\": \"primary\"}", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: curl DELETE to another API  (expect no match)
test_14_curl_delete_to_another_api if {
	count(policy.ask) == 0 with input as {"tool": {"name": "Bash", "kind": "shell", "sent_name": "Bash", "input": {"command": "curl -X DELETE https://api.example.com/items/1"}}, "shell": {"commands": [{"name": "curl", "args": [{"value": "-X", "expands": [], "resolution": "literal"}, {"value": "DELETE", "expands": [], "resolution": "literal"}, {"value": "https://api.example.com/items/1", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}
