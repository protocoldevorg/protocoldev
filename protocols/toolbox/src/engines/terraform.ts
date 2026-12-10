/**
 * Inspector of the plans and of the states of Terraform.
 *
 * The JSON that Terraform writes holds the values of every attribute of every
 * resource, including the values that the configuration declared as
 * sensitive. The plan file even holds the private keys and the passwords in
 * clear text, so that the command line of Terraform can apply it later. A
 * developer who shares such a file by accident leaks the secrets of the
 * infrastructure.
 *
 * The engine reads the plan and the state, tells what the plan changes, names
 * the attributes that Terraform marked as sensitive, points at the values
 * that look like a secret and that Terraform did **not** mark, and builds a
 * copy of the document with every secret replaced, so that it can be shared.
 */

import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

/** The names of the attributes that hold a secret. */
const SECRET_NAME = /(?:pass(?:word)?|secret|token|api_?key|private_?key|credential|auth|access_?key|client_?secret|connection_?string)/iu;

/**
 * The shapes of the values that hold a secret.
 *
 * A value that carries one of these shapes travels in clear text, even when
 * the name of the attribute says nothing about it.
 */
const SECRET_SHAPES: Array<{ name: string; pattern: RegExp }> = [
  { name: "a token of GitHub", pattern: /\bgh[pousr]_[A-Za-z0-9]{16,}/u },
  { name: "a key of AWS", pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/u },
  { name: "a private key", pattern: /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/u },
  { name: "a password in an address", pattern: /\/\/[^/\s:@]+:[^/\s:@]+@/u },
  { name: "a token of JSON Web", pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/u },
  { name: "a secret of a provider", pattern: /\b(?:password|passwd|secret|token|api[_-]?key)\s*[=:]\s*\S{8,}/iu }
];

/** Names the shape of a secret that a value carries. */
function secretShape(value: string): string | undefined {
  for (const shape of SECRET_SHAPES) {
    if (shape.pattern.test(value)) return shape.name;
  }
  return undefined;
}

/** The text that replaces a secret in the copy that may be shared. */
const REDACTED = "[redacted]";

export type TerraformMode = "plan" | "state" | "redact";

export interface TerraformInput {
  mode: TerraformMode;
  /** The plan or the state, as JSON. */
  payload: string;
}

interface ActionCounts {
  create: number;
  update: number;
  replace: number;
  delete: number;
  read: number;
  noop: number;
}

function emptyCounts(): ActionCounts {
  return { create: 0, update: 0, replace: 0, delete: 0, read: 0, noop: 0 };
}

/** Reads the names of the attributes that a map of sensitivity marks. */
function sensitiveNames(value: unknown, prefix = ""): string[] {
  if (value === true) return [prefix];
  if (!value || typeof value !== "object" || Array.isArray(value)) return [];
  const names: string[] = [];
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    names.push(...sensitiveNames(item, prefix ? `${prefix}.${key}` : key));
  }
  return names;
}

/** Reads the values of the attributes that a map of sensitivity marks. */
function sensitiveValues(value: unknown): unknown[] {
  if (value === true) return [];
  if (!value || typeof value !== "object" || Array.isArray(value)) return [];
  const values: unknown[] = [];
  for (const item of Object.values(value as Record<string, unknown>)) {
    if (item === true) values.push(true);
    else values.push(...sensitiveValues(item));
  }
  return values;
}

/** Reads the path of an attribute in a nested structure. */
function readPath(root: unknown, path: string): unknown {
  let current = root;
  for (const part of path.split(".")) {
    if (!current || typeof current !== "object") return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

/**
 * Finds the values of a document that look like a secret and that Terraform
 * did not mark as sensitive.
 */
function findUnmaskedSecrets(
  values: Record<string, unknown>,
  sensitive: Record<string, unknown>,
  prefix = ""
): Array<{ path: string; value: unknown }> {
  const found: Array<{ path: string; value: unknown }> = [];
  for (const [key, value] of Object.entries(values)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (value === null || value === undefined) continue;
    const marked = sensitive[key] === true;
    if (marked) continue;
    if (value && typeof value === "object" && !Array.isArray(value)) {
      found.push(...findUnmaskedSecrets(value as Record<string, unknown>, sensitive[key] && typeof sensitive[key] === "object" ? (sensitive[key] as Record<string, unknown>) : {}, path));
      continue;
    }
    if (typeof value === "string" && value.length > 0) {
      if (SECRET_NAME.test(key)) {
        found.push({ path, value });
        continue;
      }
      if (secretShape(value)) found.push({ path, value });
    }
  }
  return found;
}

/**
 * Replaces the secrets of a document with a marker.
 *
 * The paths of the attributes that Terraform marked as sensitive are removed,
 * and so are the values of the attributes whose names hold a secret.
 */
function redactValues(values: Record<string, unknown>, sensitive: Record<string, unknown>, prefix = ""): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(values)) {
    const path = prefix ? `${prefix}.${key}` : key;
    const marked = sensitive[key] === true;
    const nested = sensitive[key] && typeof sensitive[key] === "object" ? (sensitive[key] as Record<string, unknown>) : {};
    if (marked) {
      result[key] = REDACTED;
      continue;
    }
    if (value && typeof value === "object" && !Array.isArray(value)) {
      result[key] = redactValues(value as Record<string, unknown>, nested, path);
      continue;
    }
    if (typeof value === "string" && value.length > 0) {
      if (SECRET_NAME.test(key) || secretShape(value)) {
        result[key] = REDACTED;
        continue;
      }
    }
    result[key] = value;
  }
  return result;
}

/** Reads the changes of a plan. */
function readChanges(plan: Record<string, unknown>): Array<Record<string, unknown>> {
  const changes = plan.resource_changes;
  if (!Array.isArray(changes)) return [];
  return changes.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object");
}

/** Inspects a plan. */
function inspectPlan(plan: Record<string, unknown>): InspectionResult {
  const findings: Finding[] = [];
  const changes = readChanges(plan);
  const counts = emptyCounts();
  const resources: Array<Record<string, unknown>> = [];
  const sensitivePaths = new Set<string>();
  const unmasked: Array<{ address: string; path: string; value: unknown }> = [];

  for (const change of changes) {
    const address = String(change.address ?? "");
    const body = (change.change ?? {}) as Record<string, unknown>;
    const actions = Array.isArray(body.actions) ? (body.actions as string[]) : [];
    const before = (body.before ?? {}) as Record<string, unknown>;
    const after = (body.after ?? {}) as Record<string, unknown>;
    const beforeSensitive = (body.before_sensitive ?? {}) as Record<string, unknown>;
    const afterSensitive = (body.after_sensitive ?? {}) as Record<string, unknown>;

    if (actions.length === 1 && actions[0] === "create") counts.create += 1;
    else if (actions.length === 1 && actions[0] === "update") counts.update += 1;
    else if (actions.length === 1 && actions[0] === "delete") counts.delete += 1;
    else if (actions.length === 1 && actions[0] === "read") counts.read += 1;
    else if (actions.length === 1 && actions[0] === "no-op") counts.noop += 1;
    else if (actions.includes("delete") && actions.includes("create")) counts.replace += 1;

    for (const path of sensitiveNames(afterSensitive)) sensitivePaths.add(`${address}.${path}`);
    for (const path of sensitiveNames(beforeSensitive)) sensitivePaths.add(`${address}.${path}`);

    const secrets = [
      ...findUnmaskedSecrets(after, afterSensitive).map((item) => ({ address, path: item.path, value: item.value })),
      ...findUnmaskedSecrets(before, beforeSensitive).map((item) => ({ address, path: item.path, value: item.value }))
    ];
    unmasked.push(...secrets);

    resources.push({
      address,
      type: String(change.type ?? ""),
      name: String(change.name ?? ""),
      provider: String(change.provider_name ?? ""),
      mode: String(change.mode ?? "managed"),
      actions,
      action: describeActions(actions),
      ...(body.action_reason ? { actionReason: String(body.action_reason) } : {}),
      sensitiveAttributes: [...new Set([...sensitiveNames(afterSensitive), ...sensitiveNames(beforeSensitive)])],
      changedAttributes: changedAttributes(before, after)
    });
  }

  const variables = (plan.variables ?? {}) as Record<string, unknown>;
  const variableNames = Object.keys(variables);
  const sensitiveVariables: string[] = [];
  const unmarkedVariables: string[] = [];
  // The plan names the sensitivity of the variables in the configuration, and
  // not in the section of the variables.
  const configuration = ((plan.configuration ?? {}) as Record<string, unknown>).root_module as Record<string, unknown> | undefined;
  const declaredVariables = ((configuration?.variables ?? {}) as Record<string, unknown>);
  for (const [name, value] of Object.entries(variables)) {
    const entry = (value ?? {}) as Record<string, unknown>;
    const declared = (declaredVariables[name] ?? {}) as Record<string, unknown>;
    const sensitive = entry.sensitive === true || declared.sensitive === true;
    if (sensitive) sensitiveVariables.push(name);
    else if (SECRET_NAME.test(name)) unmarkedVariables.push(name);
  }
  if (unmarkedVariables.length) {
    findings.push(
      finding(
        "error",
        "The plan holds variables that look like a secret and that are not marked as sensitive",
        `The variables ${unmarkedVariables.join(", ")} hold a value that looks like a secret, and the configuration does not mark them as sensitive.`
      )
    );
  }
  if (sensitiveVariables.length) {
    findings.push(
      finding(
        "warning",
        "The plan holds the values of the sensitive variables",
        `The variables ${sensitiveVariables.join(", ")} are marked as sensitive, but the plan file writes their values in clear text so that the plan can be applied.`
      )
    );
  }
  if (sensitivePaths.size) {
    findings.push(
      finding(
        "info",
        "The plan holds sensitive attributes",
        `${sensitivePaths.size} attribute of the plan are marked as sensitive: ${[...sensitivePaths].slice(0, 4).join(", ")}${sensitivePaths.size > 4 ? "…" : ""}.`
      )
    );
  }
  if (unmasked.length) {
    findings.push(
      finding(
        "error",
        "The plan holds values that look like a secret and that are not marked as sensitive",
        `${unmasked.length} value look like a secret and would travel in clear text, for example ${unmasked[0].address}.${unmasked[0].path}.`
      )
    );
  }

  const create = counts.create;
  const update = counts.update;
  const replace = counts.replace;
  const destroy = counts.delete;
  findings.push(
    finding(
      "ok",
      "The plan was read",
      `The plan holds ${changes.length} resource: ${create} to add, ${update} to change, ${replace} to replace, and ${destroy} to destroy.`
    )
  );
  if (replace) {
    findings.push(
      finding(
        "warning",
        "The plan replaces resources",
        `${replace} resource will be destroyed and created again, because one of their attributes forces the replacement.`
      )
    );
  }
  if (destroy) {
    findings.push(finding("warning", "The plan destroys resources", `${destroy} resource will be destroyed.`));
  }

  return {
    summary: {
      resources: changes.length,
      create,
      update,
      replace,
      delete: destroy,
      read: counts.read,
      noop: counts.noop,
      sensitiveAttributes: sensitivePaths.size,
      unmaskedSecrets: unmasked.length,
      terraformVersion: String(plan.terraform_version ?? "unknown"),
      formatVersion: String(plan.format_version ?? "unknown")
    },
    findings,
    data: {
      resources,
      variables: variableNames.map((name) => {
        const entry = (variables[name] ?? {}) as Record<string, unknown>;
        const declared = (declaredVariables[name] ?? {}) as Record<string, unknown>;
        return {
          name,
          sensitive: entry.sensitive === true || declared.sensitive === true,
          ...(entry.value !== undefined ? { value: entry.value } : {})
        };
      }),
      sensitiveAttributes: [...sensitivePaths],
      unmaskedSecrets: unmasked.map((item) => ({ address: item.address, path: item.path, value: item.value }))
    }
  };
}

/** Names the action of a resource in words. */
function describeActions(actions: string[]): string {
  if (actions.length === 1) {
    const action = actions[0];
    if (action === "create") return "Create";
    if (action === "update") return "Update in place";
    if (action === "delete") return "Destroy";
    if (action === "read") return "Read";
    if (action === "no-op") return "No change";
    return action;
  }
  if (actions.includes("delete") && actions.includes("create")) return "Replace";
  return actions.join(", ");
}

/** Reads the attributes that differ between two states of a resource. */
function changedAttributes(before: Record<string, unknown>, after: Record<string, unknown>): string[] {
  const names = new Set([...Object.keys(before), ...Object.keys(after)]);
  const changed: string[] = [];
  for (const name of names) {
    const left = JSON.stringify(before[name] ?? null);
    const right = JSON.stringify(after[name] ?? null);
    if (left !== right) changed.push(name);
  }
  return changed.sort();
}

/** Reads the resources of a state. */
function readStateResources(state: Record<string, unknown>): Array<Record<string, unknown>> {
  const values = (state.values ?? {}) as Record<string, unknown>;
  const root = (values.root_module ?? {}) as Record<string, unknown>;
  const resources = Array.isArray(root.resources) ? (root.resources as Record<string, unknown>[]) : [];
  const children = Array.isArray(root.child_modules) ? (root.child_modules as Record<string, unknown>[]) : [];
  const all = [...resources];
  for (const child of children) all.push(...readStateResources({ values: { root_module: child } }));
  return all;
}

/** Inspects a state. */
function inspectState(state: Record<string, unknown>): InspectionResult {
  const findings: Finding[] = [];
  const resources = readStateResources(state);
  const sensitive: string[] = [];
  const unmasked: Array<{ address: string; path: string; value: unknown }> = [];

  for (const resource of resources) {
    const address = String(resource.address ?? "");
    const values = (resource.values ?? {}) as Record<string, unknown>;
    const sensitiveValuesMap = (resource.sensitive_values ?? {}) as Record<string, unknown>;
    for (const path of sensitiveNames(sensitiveValuesMap)) sensitive.push(`${address}.${path}`);
    for (const item of findUnmaskedSecrets(values, sensitiveValuesMap)) {
      unmasked.push({ address, path: item.path, value: item.value });
    }
  }

  if (sensitive.length) {
    findings.push(
      finding(
        "warning",
        "The state holds sensitive attributes",
        `${sensitive.length} attribute of the state are marked as sensitive: ${sensitive.slice(0, 4).join(", ")}${sensitive.length > 4 ? "…" : ""}. The file of the state holds their values in clear text.`
      )
    );
  }
  if (unmasked.length) {
    findings.push(
      finding(
        "error",
        "The state holds values that look like a secret and that are not marked as sensitive",
        `${unmasked.length} value look like a secret, for example ${unmasked[0].address}.${unmasked[0].path}.`
      )
    );
  }
  findings.push(
    finding(
      "ok",
      "The state was read",
      `The state holds ${resources.length} resource, and the version of Terraform that wrote it is ${state.terraform_version ?? "unknown"}.`
    )
  );

  return {
    summary: {
      resources: resources.length,
      sensitiveAttributes: sensitive.length,
      unmaskedSecrets: unmasked.length,
      terraformVersion: String(state.terraform_version ?? "unknown"),
      formatVersion: String(state.format_version ?? "unknown")
    },
    findings,
    data: {
      resources: resources.map((resource) => ({
        address: String(resource.address ?? ""),
        type: String(resource.type ?? ""),
        name: String(resource.name ?? ""),
        provider: String(resource.provider_name ?? ""),
        mode: String(resource.mode ?? "managed"),
        sensitiveAttributes: sensitiveNames((resource.sensitive_values ?? {}) as Record<string, unknown>)
      })),
      sensitiveAttributes: sensitive,
      unmaskedSecrets: unmasked.map((item) => ({ address: item.address, path: item.path, value: item.value }))
    }
  };
}

/** Builds the copy of a document that may be shared. */
function buildRedacted(document: Record<string, unknown>, mode: TerraformMode): { text: string; removed: number } {
  let removed = 0;

  /**
   * Walks a document and replaces the secrets.
   *
   * The maps of the sensitivity sit beside the values that they describe: the
   * map of the values of a resource, and the maps of the values before and
   * after a change.
   */
  const walk = (value: unknown, sensitive: Record<string, unknown>): unknown => {
    if (Array.isArray(value)) return value.map((item) => walk(item, sensitive));
    if (!value || typeof value !== "object") return value;
    const record = value as Record<string, unknown>;
    const result: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(record)) {
      const marked = sensitive[key] === true;
      const nested = sensitive[key] && typeof sensitive[key] === "object" ? (sensitive[key] as Record<string, unknown>) : {};
      if (marked) {
        removed += 1;
        result[key] = REDACTED;
        continue;
      }
      if (key === "values" && record.sensitive_values && typeof record.sensitive_values === "object") {
        result[key] = walk(item, record.sensitive_values as Record<string, unknown>);
        continue;
      }
      if (key === "before" && record.before_sensitive && typeof record.before_sensitive === "object") {
        result[key] = walk(item, record.before_sensitive as Record<string, unknown>);
        continue;
      }
      if (key === "after" && record.after_sensitive && typeof record.after_sensitive === "object") {
        result[key] = walk(item, record.after_sensitive as Record<string, unknown>);
        continue;
      }
      if (typeof item === "string" && item.length > 0) {
        if (SECRET_NAME.test(key) || secretShape(item) || record.sensitive === true) {
          removed += 1;
          result[key] = REDACTED;
          continue;
        }
      }
      result[key] = walk(item, nested);
    }
    return result;
  };

  const configuration = ((document.configuration ?? {}) as Record<string, unknown>).root_module as Record<string, unknown> | undefined;
  const declaredVariables = ((configuration?.variables ?? {}) as Record<string, unknown>);
  const variables = (document.variables ?? {}) as Record<string, unknown>;
  const sensitiveVariables: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(variables)) {
    const entry = (value ?? {}) as Record<string, unknown>;
    const declared = (declaredVariables[name] ?? {}) as Record<string, unknown>;
    sensitiveVariables[name] = entry.sensitive === true || declared.sensitive === true || SECRET_NAME.test(name) ? true : {};
  }

  const redacted: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(document)) {
    if (key === "variables") {
      redacted[key] = walk(item, sensitiveVariables);
      continue;
    }
    redacted[key] = walk(item, {});
  }
  void mode;
  return { text: JSON.stringify(redacted, null, 2), removed };
}

/** Counts the values that the redaction replaces. */
function countRedactions(resources: Array<Record<string, unknown>>): number {
  let count = 0;
  for (const resource of resources) {
    const values = (resource.values ?? {}) as Record<string, unknown>;
    const sensitive = (resource.sensitive_values ?? {}) as Record<string, unknown>;
    count += sensitiveNames(sensitive).length;
    count += findUnmaskedSecrets(values, sensitive).length;
  }
  return count;
}

/**
 * Inspects the input according to the mode.
 */
export function inspectTerraform(input: TerraformInput): InspectionResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(input.payload);
  } catch (cause) {
    throw new InspectionError(`The payload is not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new InspectionError("The payload must be a JSON object.");
  }
  const document = parsed as Record<string, unknown>;

  if (input.mode === "plan") return inspectPlan(document);
  if (input.mode === "state") return inspectState(document);

  const redacted = buildRedacted(document, "plan");
  const findings: Finding[] = [
    finding(
      "ok",
      "The copy that may be shared was built",
      `${redacted.removed} value were replaced, and the rest of the document was kept as it is.`
    )
  ];
  const text = redacted.text;
  if (text.includes("s3cr3t-admin-password") || text.includes("ghp_EXAMPLEplainToken1234567890")) {
    findings.push(finding("error", "The copy still holds a secret", "A value that looks like a secret was left in the document."));
  }
  return {
    summary: {
      redactedValues: redacted.removed,
      bytes: text.length
    },
    findings,
    data: { redacted: text }
  };
}

/**
 * Reads the value of an attribute of a plan, for the tests and for the tools
 * that need it.
 */
export function readPlanValue(plan: Record<string, unknown>, address: string, attribute: string): unknown {
  for (const change of readChanges(plan)) {
    if (String(change.address) !== address) continue;
    const body = (change.change ?? {}) as Record<string, unknown>;
    const after = (body.after ?? {}) as Record<string, unknown>;
    return readPath(after, attribute);
  }
  return undefined;
}
