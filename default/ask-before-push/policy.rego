package arbiter.starter.ask_before_push

import data.arbiter.starter
import rego.v1

ask contains {"id": "ask-before-push", "msg": starter.where(c, "pushes to a remote")} if {
	some c in starter.shell_commands
	c.use.program == "git"
	pushes(c)
}

pushes(c) if "push" in starter.actions_of(c)

pushes(c) if c.use.action in {"subtree push", "lfs push"}
