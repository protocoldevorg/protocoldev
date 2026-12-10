#!/usr/bin/env node
/**
 * Generates the fixtures of the inspector of the plans of Terraform.
 *
 * The script builds a real configuration, applies it with the real Terraform,
 * changes the configuration, and lets Terraform write the plan and the state.
 * The summary of the plan comes from the output of the command line of
 * Terraform, so that the engine is checked against the reading of Terraform
 * itself.
 *
 * The script needs the command line of Terraform. It reads the path from the
 * environment variable TF_BIN, and it falls back to the command of the path.
 *
 * The script writes the files fixtures.json and expectations.json into the
 * folder of the fixtures.
 */

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const terraform = process.env.TF_BIN ?? "terraform";

const INITIAL = `terraform {
  required_providers {
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "local" {}
provider "tls" {}
provider "random" {}

variable "admin_password" {
  type      = string
  sensitive = true
  default   = "s3cr3t-admin-password"
}

variable "plain_token" {
  type    = string
  default = "ghp_EXAMPLEplainToken1234567890"
}

resource "local_file" "created" {
  filename        = "\${path.module}/out/created.txt"
  content         = "the file that the plan creates\\n"
  file_permission = "0644"
}

resource "local_file" "updated" {
  filename        = "\${path.module}/out/updated.txt"
  content         = "the file that the plan replaces\\n"
  file_permission = "0644"
}

resource "local_file" "replaced" {
  filename        = "\${path.module}/out/replaced-old.txt"
  content         = "the file that the plan replaces\\n"
  file_permission = "0644"
}

resource "local_file" "removed" {
  filename        = "\${path.module}/out/removed.txt"
  content         = "the file that the plan destroys\\n"
  file_permission = "0644"
}

resource "local_sensitive_file" "secret" {
  filename        = "\${path.module}/out/secret.txt"
  content         = "the password of the account is \${var.admin_password}\\n"
  file_permission = "0600"
}

resource "local_file" "unmasked" {
  filename        = "\${path.module}/out/unmasked.txt"
  content         = "token: \${var.plain_token}\\n"
  file_permission = "0644"
}

resource "tls_private_key" "key" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "certificate" {
  private_key_pem       = tls_private_key.key.private_key_pem
  validity_period_hours = 8760

  subject {
    common_name  = "service.internal"
    organization = "Example Ltd"
  }

  dns_names = ["service.internal", "alt.service.internal"]

  allowed_uses = ["key_encipherment", "digital_signature", "server_auth"]
}

resource "random_id" "identifier" {
  byte_length = 16

  keepers = {
    purpose = "the first purpose of the identifier"
  }
}

resource "terraform_data" "settings" {
  input = {
    mode    = "staging"
    retries = 3
  }
}
`;

/** The configuration after the change, which the plan describes. */
const CHANGED = INITIAL.replace(
  `resource "local_file" "updated" {
  filename        = "\${path.module}/out/updated.txt"
  content         = "the file that the plan replaces\\n"
  file_permission = "0644"
}`,
  `resource "local_file" "updated" {
  filename        = "\${path.module}/out/updated.txt"
  content         = "the file that the plan replaces\\n"
  file_permission = "0600"
}`
)
  .replace('"${path.module}/out/replaced-old.txt"', '"${path.module}/out/replaced-new.txt"')
  .replace(
    `resource "local_file" "removed" {
  filename        = "\${path.module}/out/removed.txt"
  content         = "the file that the plan destroys\\n"
  file_permission = "0644"
}`,
    `resource "local_file" "added" {
  filename        = "\${path.module}/out/added.txt"
  content         = "the file that the plan adds\\n"
  file_permission = "0644"
}`
  )
  .replace(
    'dns_names = ["service.internal", "alt.service.internal"]',
    'dns_names = ["service.internal", "alt.service.internal", "third.service.internal"]'
  )
  .replace('purpose = "the first purpose of the identifier"', 'purpose = "the second purpose of the identifier"')
  .replace("retries = 3", "retries = 5");

/** Runs a command of Terraform in the folder of the scenario. */
function run(folder, args) {
  return execFileSync(terraform, args, { cwd: folder, encoding: "utf8", env: { ...process.env, TF_IN_AUTOMATION: "1" } });
}

function main() {
  const folder = mkdtempSync(join(tmpdir(), "protocoldev-terraform-"));
  try {
    writeFileSync(join(folder, "main.tf"), INITIAL, "utf8");
    run(folder, ["init", "-no-color"]);
    run(folder, ["apply", "-auto-approve", "-no-color"]);
    writeFileSync(join(folder, "main.tf"), CHANGED, "utf8");
    const summary = run(folder, ["plan", "-out=plan.out", "-no-color"]);
    const plan = run(folder, ["show", "-json", "plan.out"]);
    const state = run(folder, ["show", "-json"]);

    const planDocument = JSON.parse(plan);
    const stateDocument = JSON.parse(state);
    const actions = {};
    for (const change of planDocument.resource_changes ?? []) {
      const key = change.change.actions.join(",");
      actions[key] = (actions[key] ?? 0) + 1;
    }

    const fixtures = {
      plan: planDocument,
      planText: plan,
      state: stateDocument,
      stateText: state,
      reference: {
        summary: summary.split("\n").find((line) => line.startsWith("Plan:"))?.trim() ?? "",
        actions,
        resources: (planDocument.resource_changes ?? []).map((change) => ({
          address: change.address,
          actions: change.change.actions
        })),
        sensitive: Object.keys(planDocument.resource_changes?.[0]?.change?.after_sensitive ?? {}),
        variables: Object.keys(planDocument.variables ?? {}),
        stateResources: (stateDocument.values?.root_module?.resources ?? []).length
      }
    };

    const expectations = {
      terraformVersion: planDocument.terraform_version,
      formatVersion: planDocument.format_version,
      resources: fixtures.reference.resources.length,
      actions,
      summary: fixtures.reference.summary,
      sensitiveAttributes: ["content", "content_base64", "private_key_pem"],
      unmaskedSecrets: ["admin_password", "plain_token"]
    };

    writeFileSync(resolve(here, "fixtures.json"), `${JSON.stringify(fixtures, null, 2)}\n`, "utf8");
    writeFileSync(resolve(here, "expectations.json"), `${JSON.stringify(expectations, null, 2)}\n`, "utf8");
    process.stdout.write(`Wrote the plan of ${fixtures.reference.resources.length} resources and the state.\n`);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

main();
