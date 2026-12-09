# Arbiter policies

This repository holds the policy library of Arbiter Core. Arbiter Core checks each tool call of an AI coding agent with Rego policies, and gives ALLOW, ASK or BLOCK.

The library has two tiers:

- `default/` has the default policies. Arbiter Core includes them, and each user can turn each one on or off.
- `community/` has policies that users wrote and that a maintainer accepted. A user adds one from the Policy library in the Arbiter Core portal. After that, it is an ordinary custom policy of that user.

## How a policy is stored

Each policy is one directory with three files. The directory name is the policy id.

| File | Content |
| --- | --- |
| `policy.rego` | The Rego module. The package is `arbiter.starter.<id>` for a default policy and `arbiter.custom.<id>` for a community policy, with each `-` of the id written as `_`. |
| `policy_test.rego` | Tests for the module. |
| `policy.json` | The title, the description, the version, the first engine version that reads the input correctly (`min_engine`), the author and the status. `schema/policy.schema.json` gives each field. |

`default/_engine/decision.rego` is the engine code that combines the default policies into one decision. It is not a policy.

`library.json` gives the OPA version that every policy must compile and pass its tests with. `capabilities.json` is the OPA capabilities file of that version without `http.send`, `net.lookup_ip_addr` and `opa.runtime`. A policy that calls one of them does not compile.

## The verdict of a policy

A policy that defines a `deny` rule, or no `ask` rule, has the verdict BLOCK. Each other policy has the verdict ASK. A community policy must not define an `allow` rule, because an `allow` rule changes the ASK of a default policy to ALLOW.

## The input document

Each policy reads the same input: the tool call and, for a shell call, the parsed commands in `input.shell.commands`. Each command has `name` (the program that runs, after wrappers such as `sudo`, in lower case) and `args` (a list of words, each with a `value`). `community/ask-before-terraform-destroy` is a complete example.

## Check a policy on your computer

You need Node.js 24 or later and the OPA binary of the version in `library.json`.

```sh
OPA=/path/to/opa node tools/check.mjs
OPA=/path/to/opa node --test tools/*.test.mjs
```

`tools/check.mjs` applies every rule of [CONTRIBUTING.md](CONTRIBUTING.md) to the tree. The same check runs on each proposed change.

## The catalog

On each change to `main`, `tools/build-catalog.mjs` writes `catalog.json`: each policy with its Rego, its verdict, its SHA-256 and the SHA-256 of each earlier version. The catalog is published at https://langguard-ai.github.io/arbiter-policies/catalog.json. `schema/catalog.schema.json` describes it.

## License

Apache License 2.0. See [LICENSE](LICENSE).
