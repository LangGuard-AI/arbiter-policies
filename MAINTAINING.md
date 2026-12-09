# Maintain the library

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

Default policies come from Arbiter Core. Change the Rego in Arbiter Core first and copy it here byte for byte, or change it here and update the vendored copy in Arbiter Core. Add 1 to `version` when `policy.rego` changes.

## Withdraw a policy

Set `status: withdrawn` in `policy.yaml`. Do not delete the directory. Users who have the policy keep it and see a warning.

## Change the OPA version

1. Set `opa` in `library.yaml`.
2. Make `capabilities.json` again with the new binary:

	```sh
	opa capabilities --current \
		| jq --sort-keys '.builtins |= map(select(.name as $n | ["http.send", "net.lookup_ip_addr", "opa.runtime"] | index($n) | not)) | .allow_net = []' \
		> capabilities.json
	```

3. Set `OPA_SHA256` in `.github/workflows/check.yml` to the SHA-256 of `opa_linux_amd64_static` of the new version.
4. Run `tools/check.mjs` and the tool tests with the new binary.
