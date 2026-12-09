package arbiter.starter.package_installs

import data.arbiter.starter
import rego.v1

ask contains {"id": "package-installs", "msg": starter.where(c, "installs a package")} if {
	some c in starter.shell_commands
	some action in starter.actions_of(c)
	action in install_actions[c.use.program]
}

install_actions := {
	"npm": {"install"},
	"pnpm": {"add", "install"},
	"yarn": {"add", "install", "global add"},
	"bun": {"add", "install"},
	"pip": {"install"},
	"python": {"install", "pip install"},
	"pipx": {"install"},
	"uv": {"add", "pip install", "tool install"},
	"poetry": {"add"},
	"brew": {"install"},
	"cargo": {"add", "install"},
	"go": {"get", "install"},
	"gem": {"install"},
	"apt": {"install"},
	"dnf": {"install"},
}
