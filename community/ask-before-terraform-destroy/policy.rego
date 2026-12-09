# description: Asks before terraform or tofu destroys infrastructure, or applies a plan with no review.
package arbiter.custom.ask_before_terraform_destroy

import rego.v1

clients := {"terraform", "tofu"}

# The subcommand is the first word that is not an option: "terraform -chdir=infra apply".
subcommand(c) := [w.value | some w in c.args; not startswith(w.value, "-")][0]

flag(c, name) if {
	some w in c.args
	regex.match(sprintf("^--?%s(=true)?$", [name]), w.value)
}

ask contains {"id": "ask-before-terraform-destroy", "msg": sprintf("%s destroy removes infrastructure", [c.name])} if {
	some c in input.shell.commands
	c.name in clients
	subcommand(c) == "destroy"
}

ask contains {"id": "ask-before-terraform-destroy", "msg": sprintf("%s apply -destroy removes infrastructure", [c.name])} if {
	some c in input.shell.commands
	c.name in clients
	subcommand(c) == "apply"
	flag(c, "destroy")
}

ask contains {"id": "ask-before-terraform-destroy", "msg": sprintf("%s apply -auto-approve changes infrastructure with no review of the plan", [c.name])} if {
	some c in input.shell.commands
	c.name in clients
	subcommand(c) == "apply"
	flag(c, "auto-approve")
}
