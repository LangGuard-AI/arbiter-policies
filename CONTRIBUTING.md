# Contribute a policy

You can send a new policy, or a new version of a community policy, in two ways. Both ways give the same result: a proposed change that adds or changes one directory below `community/`. A maintainer runs the check and reviews the change.

## Send a policy from the Arbiter Core portal

1. Write the policy as a custom policy in the portal, and test it there.
2. On the policy, select **Submit to the library**.
3. Give a title, a description and the name to show as the author.
4. Give at least two examples: one tool call that the policy must match, and one tool call that it must not match.
5. Send it.

Arbiter Core checks the policy before it sends it. If a rule below fails, the portal tells you what to change.

**My submissions** shows the state: **In review**, **Changes requested**, **Accepted** or **Not accepted**. For **Changes requested**, the note tells you what to change.

## Send a policy directly

1. Fork this repository.
2. Add the directory `community/<id>/` with `policy.rego`, `policy_test.rego`, `policy.json` and `history.json`. Copy `community/ask-before-terraform-destroy` as a start.
3. Run the check (see "Check a policy on your computer" in [README.md](README.md)).
4. Open a pull request that changes only that directory.

## Rules for a community policy

`tools/check.mjs` applies these rules. A maintainer does not merge a change that breaks one.

- The id is the directory name. It has 1 to 63 characters from `a-z`, `0-9` and `-`, and starts with a letter or a digit. No other policy has the same id. The id `submissions` is reserved.
- The package is `arbiter.custom.<id>`, with each `-` written as `_`.
- The first lines of `policy.rego` have a `# description:` comment with the same text as `description` in `policy.json`.
- The module defines a `deny` rule, an `ask` rule, or both. It does not define an `allow` rule.
- The module compiles alone with `capabilities.json`. It cannot use the network.
- The module reads no `data` other than `data.arbiter.config`.
- `policy.rego` is 64 KiB or smaller. Its only control characters are tab, line feed and carriage return.
- `policy.json` is a JSON object with `"schema": 1`, `title` (1 to 80 printable ASCII characters), `description` (1 to 200 characters), `version`, `min_engine`, `author` and `"status": "active"`. `author` is a display name with no `@` and no web address.
- A new policy has `"version": 1`. A change to `policy.rego` adds 1 to `version`.
- `history.json` is a JSON list with one entry for each version, from version 1 to the current version. Each entry is `{"version": <n>, "sha256": "<hex>"}`, where `sha256` is the SHA-256 of the bytes of `policy.rego` at that version. The last entry is the current version and the SHA-256 of the current `policy.rego`. A change keeps each earlier entry as it is.
- A proposed change touches one directory below `community/` and no other file.

To get the SHA-256 of `policy.rego`, run `shasum -a 256 policy.rego` (macOS) or `sha256sum policy.rego` (Linux).

## Write the examples

`policy_test.rego` has the package `arbiter.custom.<id>_test`. Put a comment line before each example test, in this form:

```rego
# example: terraform destroy  (expect ASK)
test_terraform_destroy if {
	count(policy.ask) > 0 with input as {...}
}

# example: terraform plan  (expect no match)
test_terraform_plan if {
	count(policy.ask) == 0 with input as {...}
}
```

The text after `expect` is `ASK`, `BLOCK` or `no match`. You need at least one example that expects a match and one that expects no match, and every test must pass.
