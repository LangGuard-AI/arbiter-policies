# Contribute a policy

You can send a new policy, or a new version of a community policy. You open a pull request from your own fork, with your own GitHub account. The pull request adds or changes one directory below `community/`. A maintainer runs the check and reviews the change.

## Send a policy

You need a GitHub account, Git and the tools in "Check a policy on your computer" in [README.md](README.md). In the commands below, replace `<your-account>` with your GitHub user name and `<id>` with the name of your policy.

1. Fork this repository: select **Fork** at the top of its page on GitHub. The fork is a copy of the library under your own account.
2. Copy your fork to your computer and make a branch:

   ```sh
   git clone https://github.com/<your-account>/arbiter-policies.git
   cd arbiter-policies
   git switch -c add-<id>
   ```

3. Add the files. A new policy is the directory `community/<id>/` with `policy.rego`, `policy_test.rego`, `policy.json` and `history.json`. Start from a copy of an example:

   ```sh
   cp -r community/ask-before-terraform-destroy community/<id>
   ```

   Change all four files to describe your policy. Replace the package name in both `.rego` files. In `history.json`, keep one entry, for version 1, with the SHA-256 of your `policy.rego`. The rules are below. For a new version of a community policy, change its directory and do not copy the example.
4. Run the check (see "Check a policy on your computer" in [README.md](README.md)).
5. Commit and send the branch to your fork:

   ```sh
   git add community/<id>
   git commit -m "Add the <id> policy"
   git push -u origin add-<id>
   ```

   GitHub links the commit to you only if the email address that Git uses is an address of your GitHub account. To see it, run `git config user.email`.
6. Open the pull request. Go to [the compare page of this repository](https://github.com/LangGuard-AI/arbiter-policies/compare) and select **compare across forks**. Set the base repository to `LangGuard-AI/arbiter-policies` and the base branch to `main`. Set the head repository to your fork and the compare branch to `add-<id>`. Then select **Create pull request**, give a title and a short description, and select **Create pull request** again. The pull request changes only your directory below `community/`.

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
