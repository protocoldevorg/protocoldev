import { CspEvaluator } from "csp_evaluator/dist/evaluator.js";
import { CspParser } from "csp_evaluator/dist/parser.js";
import { finding, type Finding, type InspectionResult, type Severity } from "./common";

function evaluatorSeverity(value: number): Severity {
  if (value <= 20) return "error";
  if (value <= 40) return "warning";
  if (value < 100) return "info";
  return "ok";
}

function cleanPolicy(value: string): string {
  return value.replace(/^\s*content-security-policy\s*:\s*/i, "").trim();
}

function inspectPermissionsPolicy(raw: string, findings: Finding[]): Record<string, string[]> {
  const directives: Record<string, string[]> = {};
  for (const source of raw.split(/[\n;]+/)) {
    const entry = source.trim();
    if (!entry) continue;
    const separator = entry.indexOf("=");
    if (separator < 1) {
      findings.push(finding("error", "Invalid Permissions-Policy directive", `Could not parse “${entry}”.`, "Permissions-Policy"));
      continue;
    }
    const name = entry.slice(0, separator).trim().toLowerCase();
    const values = entry.slice(separator + 1).split(",").map((value) => value.trim()).filter(Boolean);
    directives[name] = values;
    if (values.includes("*")) findings.push(finding("warning", "Feature allowlist is unrestricted", `The ${name} feature allows every origin.`, `Permissions-Policy:${name}`));
    for (const value of values) {
      if (/^https?:$/i.test(value)) findings.push(finding("warning", "Feature allows any HTTP origin", `The ${name} feature allows plaintext HTTP origins.`, `Permissions-Policy:${name}`));
      if (/^\*$/i.test(value)) findings.push(finding("warning", "Feature allowlist contains a wildcard", `The ${name} feature contains an unrestricted wildcard.`, `Permissions-Policy:${name}`));
    }
  }
  return directives;
}

export function inspectWebPolicies(cspInput: string, permissionsInput = "", trustedTypesInput = ""): InspectionResult {
  const findings: Finding[] = [];
  const policies = cspInput.split(/\n+/).map(cleanPolicy).filter(Boolean);
  const evaluated = policies.map((policy) => {
    const parsed = new CspParser(policy).csp;
    const evaluatorFindings = new CspEvaluator(parsed).evaluate();
    for (const item of evaluatorFindings) {
      findings.push(finding(
        evaluatorSeverity(item.severity),
        item.description,
        item.value ? `Value: ${item.value}` : `Directive: ${item.directive}`,
        `CSP:${item.directive}`
      ));
    }
    return {
      policy,
      directives: parsed.directives,
      findings: evaluatorFindings.map((item) => ({ type: item.type, severity: item.severity, directive: item.directive, description: item.description, value: item.value }))
    };
  });

  const permissionsPolicy = inspectPermissionsPolicy(permissionsInput, findings);
  const trustedTypes = trustedTypesInput.trim();
  if (trustedTypes) {
    if (!/require-trusted-types-for\s+['"]script['"]/i.test(trustedTypes)) {
      findings.push(finding("warning", "Trusted Types does not require script sinks", "Add require-trusted-types-for 'script' to prevent DOM XSS sinks from receiving strings.", "Trusted Types"));
    }
    const trustedTypesNames = /trusted-types\s+([^;]+)/i.exec(trustedTypes)?.[1]?.trim();
    if (!trustedTypesNames) findings.push(finding("info", "No Trusted Types allowlist found", "The policy does not name the allowed Trusted Types policy names.", "Trusted Types"));
  }

  const scriptSource = evaluated.flatMap((item) => item.directives["script-src"] ?? []);
  if (scriptSource.includes("'unsafe-inline'")) findings.push(finding("warning", "script-src allows unsafe-inline", "Inline script execution weakens the policy. Prefer nonces or hashes.", "CSP:script-src"));
  if (scriptSource.includes("'unsafe-eval'")) findings.push(finding("warning", "script-src allows unsafe-eval", "String-to-code evaluation is permitted by this policy.", "CSP:script-src"));
  if (scriptSource.includes("*")) findings.push(finding("warning", "script-src contains a wildcard", "A wildcard source allows scripts from any origin.", "CSP:script-src"));

  return {
    summary: {
      cspPolicyCount: policies.length,
      permissionsPolicyDirectiveCount: Object.keys(permissionsPolicy).length,
      trustedTypesConfigured: Boolean(trustedTypes),
      errorCount: findings.filter((item) => item.severity === "error").length,
      warningCount: findings.filter((item) => item.severity === "warning").length
    },
    findings,
    data: { csp: evaluated, permissionsPolicy, trustedTypes }
  };
}
