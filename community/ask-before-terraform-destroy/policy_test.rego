package arbiter.custom.ask_before_terraform_destroy_test

import data.arbiter.custom.ask_before_terraform_destroy as policy
import rego.v1

# example: terraform destroy  (expect ASK)
test_terraform_destroy if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "input": {"command": "terraform destroy"}}, "shell": {"commands": [{"name": "terraform", "args": [{"value": "destroy", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: terraform -chdir=infra apply -auto-approve  (expect ASK)
test_terraform_chdir_infra_apply_auto_approve if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "input": {"command": "terraform -chdir=infra apply -auto-approve"}}, "shell": {"commands": [{"name": "terraform", "args": [{"value": "-chdir=infra", "expands": [], "resolution": "literal"}, {"value": "apply", "expands": [], "resolution": "literal"}, {"value": "-auto-approve", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: sudo tofu apply -destroy  (expect ASK)
test_sudo_tofu_apply_destroy if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "input": {"command": "sudo tofu apply -destroy"}}, "shell": {"commands": [{"name": "tofu", "args": [{"value": "apply", "expands": [], "resolution": "literal"}, {"value": "-destroy", "expands": [], "resolution": "literal"}], "wrappers": ["sudo"], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": true}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: cd infra && terraform destroy -target=aws_instance.web  (expect ASK)
test_cd_infra_terraform_destroy_target_aws_instance_web if {
	count(policy.ask) > 0 with input as {"tool": {"name": "Bash", "kind": "shell", "input": {"command": "cd infra && terraform destroy -target=aws_instance.web"}}, "shell": {"commands": [{"name": "cd", "args": [{"value": "infra", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}, {"name": "terraform", "args": [{"value": "destroy", "expands": [], "resolution": "literal"}, {"value": "-target=aws_instance.web", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app/infra"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: terraform plan  (expect no match)
test_terraform_plan if {
	count(policy.ask) == 0 with input as {"tool": {"name": "Bash", "kind": "shell", "input": {"command": "terraform plan"}}, "shell": {"commands": [{"name": "terraform", "args": [{"value": "plan", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}

# example: terraform apply  (expect no match)
test_terraform_apply if {
	count(policy.ask) == 0 with input as {"tool": {"name": "Bash", "kind": "shell", "input": {"command": "terraform apply"}}, "shell": {"commands": [{"name": "terraform", "args": [{"value": "apply", "expands": [], "resolution": "literal"}], "wrappers": [], "appended": false, "assignments": [], "redirections": [], "cwd": {"kind": "absolute", "path": "/work/app"}, "opaque": null, "use": null, "inline": null, "remote": false, "program": null, "writes": [], "targets": [], "names": [], "finder": null, "parent": null}], "pipelines": [], "rehomed": false}, "workspace": {"root": "/work/app"}, "os": "linux"}
}
