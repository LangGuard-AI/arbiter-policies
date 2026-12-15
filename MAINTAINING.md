# Maintain the library

No workflow runs in this repository. The maintainer runs the check on each proposed change before approval. A merge to `main` is the publication: the Arbiter Core service reads `main` and shows the change in the Policy library.

## Check a proposed change

Run the copy of `tools/check.mjs` from `main`, not the copy in the proposed change. A proposed change can edit `tools/`, and its own copy can skip a rule.

1. Update your clone of `main`:

	```sh
	git switch main
	git pull --ff-only
	```

2. Put the head of the proposed change in a separate directory. Replace `<n>` with its number:

	```sh
	git fetch origin pull/<n>/head:review-<n>
	git worktree add ../review-<n> review-<n>
	```

3. From the clone of `main`, run the check on that directory:

	```sh
	OPA=/path/to/opa node tools/check.mjs --tree ../review-<n> --base . --community-pr --review-out ../review-<n>.md
	```

	`--community-pr` refuses a change that touches more than one directory below `community/`, or a file outside `community/`. Leave it out only for a maintainer change to `tools/`, `schema/` or `default/`.

4. If the check fails, `../review-<n>.md` has the problems in words that the contributor can read. Use that text in a "changes requested" review.
5. Remove the directory when you are done:

	```sh
	git worktree remove ../review-<n>
	```

The Arbiter Core service checks a policy before it sends it from the portal, and checks each policy again when it reads `main`. These checks do not replace your check before approval.

## Review a community policy

The check must pass before you review. Then read the Rego and the examples:

- The policy does what its title and description say.
- The examples include a call that must match and a call that must not match. They use real input: `input.shell.commands[_].name` and `args[_].value`.
- The policy does not ASK or BLOCK common, safe calls.
- `author` is a display name only.

## Write a review that the contributor can read

The Arbiter Core portal shows the text of a "changes requested" review to the contributor as a note. The contributor may not know how the library is stored. Obey these rules in the review text:

- Write what to change in the policy, the examples or the description.
- Do not use the words GitHub, repository, pull request, branch or commit.
- Do not write an account name, an email address or a link to a user profile.

To accept a policy, approve and merge the change. To refuse it, close the change with a short comment that says why.

## Change a default policy

The directory `default/` is the source of the default policies. A merge to `main` that changes it changes what connected machines enforce, with no new release of Arbiter Core: the Arbiter Core service reads `main`, checks the default policies as one set, and each engine takes the new set at its next check-in. Review such a change as a change to enforcement on every connected machine.

1. Change `policy.rego`. Add 1 to `version` in `policy.json`, and add an entry with the new version and SHA-256 to `history.json`.
2. If the change needs input that only a later engine sends, set `min_engine` in `policy.json` to the first version of that engine. If a change to `default/_engine/` needs a later engine, set `min_engine` in `library.json`. An engine with a lower version keeps the set that it has.
3. Run `tools/check.mjs` on the tree. It compiles the default policies together and runs their tests.

The service refuses a set that does not pass its check, and an engine refuses a set that does not compile with its own OPA. In both cases the last good set stays in force.

Arbiter Core has a vendored copy of `default/` for an engine that never connected. Tell the Arbiter Core developers after the merge, so that they move the vendored copy to the new commit.

## Withdraw a policy

Set `"status": "withdrawn"` in `policy.json`. Do not delete the directory. Users who have the policy keep it and see a warning.

## Change the OPA version

1. Set `opa` in `library.json`.
2. Make `capabilities.json` again with the new binary:

	```sh
	opa capabilities --current \
		| jq --sort-keys '.builtins |= map(select(.name as $n | ["http.send", "net.lookup_ip_addr", "opa.runtime"] | index($n) | not)) | .allow_net = []' \
		> capabilities.json
	```

3. Run `tools/check.mjs` and the tool tests with the new binary.
4. Tell the Arbiter Core developers. The service compiles community policies with its own OPA version.
