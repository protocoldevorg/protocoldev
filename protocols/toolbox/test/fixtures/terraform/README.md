# Terraform fixtures

The fixtures hold a plan and a state that the real Terraform wrote. The
configuration behind them is small, but it holds every case that a developer
meets in the field.

## The scenario

The configuration declares:

- A **sensitive variable** `admin_password`, whose value Terraform writes in
  clear text into the plan file, because the plan has to carry it to the
  apply.
- A variable `plain_token` that holds a token and that the configuration does
  **not** mark as sensitive.
- A resource `local_file.unmasked` whose content holds that token, so that the
  secret travels in an attribute whose name says nothing about it.
- A resource `local_sensitive_file.secret` whose content Terraform marks as
  sensitive.
- A resource `tls_private_key.key`, whose private key is marked as sensitive.
- The resources that the plan creates, updates in place, replaces, destroys,
  and leaves untouched.

The change that follows the first apply produces a plan with every kind of
action: one creation, one update in place, four replacements, one
destruction, and four resources that do not change.

## Sources

| Part | Source | Independent reading |
| --- | --- | --- |
| `plan` | `terraform plan -out=plan.out` followed by `terraform show -json plan.out`, with Terraform 1.9.8 and the providers `local`, `tls`, and `random`. | The summary of the command line of Terraform itself, for example `Plan: 5 to add, 1 to change, 5 to destroy.` |
| `state` | `terraform show -json` after the first apply. | The number of the resources that the document holds. |

## Generation

```sh
TF_BIN=/path/to/terraform node protocols/toolbox/test/fixtures/terraform/gen_terraform.mjs
```

The script needs the command line of Terraform and the network, because it
downloads the providers of the configuration. It writes `fixtures.json` and
`expectations.json` next to itself.
