import type { SchemaValidationResult, ValidationIssue } from "./types";

const VERSION_RE = /^[0-9]+\.[0-9]+$/;
const HTTPS_URL_RE = /^https:\/\/[^\s/?#]+/;
const LOOPBACK_URL_RE = /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:[0-9]+)?([/?#]|$)/i;
const LOOPBACK_DOMAIN_RE = /^(localhost|127\.0\.0\.1|\[::1\])(:[1-9][0-9]{0,4})?$/i;
const DOMAIN_RE =
  /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+(:[1-9][0-9]{0,4})?$/;
const SCOPE_RE = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const THUMBPRINT_RE = /^[A-Za-z0-9_-]{43}$/;
const SID_RE = /^[A-Za-z0-9_-]{22,256}$/;

const RESERVED_MEDIATED_FIELDS = new Set([
  "grant_type",
  "scope",
  "client_id",
  "client_secret",
  "client_assertion",
  "client_assertion_type",
  "resource",
  "sign_in_id",
  "one_time_code",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isHttpsUrl(value: unknown): value is string {
  if (typeof value !== "string" || !HTTPS_URL_RE.test(value)) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function isLoopbackUrl(value: unknown): value is string {
  if (typeof value !== "string" || !LOOPBACK_URL_RE.test(value)) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:";
  } catch {
    return false;
  }
}

function isSecureUrl(value: unknown, allowHttpLoopback = false): value is string {
  return isHttpsUrl(value) || (allowHttpLoopback && isLoopbackUrl(value));
}

function isAllowedSessionHtu(value: unknown, allowHttpLoopback = false): value is string {
  if (typeof value !== "string") return false;
  if (/^https:\/\/[^?#]+$/.test(value)) return true;
  if (!allowHttpLoopback || !isLoopbackUrl(value)) return false;
  try {
    const url = new URL(value);
    return !url.search && !url.hash;
  } catch {
    return false;
  }
}

function finalize(issues: ValidationIssue[]): SchemaValidationResult {
  return {
    valid: issues.every((i) => i.level !== "error"),
    issues,
  };
}

export function validatePoppyJson(
  doc: unknown,
  options?: { expectedHost?: string; allowHttpLoopback?: boolean },
): SchemaValidationResult {
  const issues: ValidationIssue[] = [];
  if (!isRecord(doc)) {
    issues.push({
      level: "error",
      code: "poppy.object",
      path: "$",
      message: "poppy.json must be a JSON object.",
    });
    return finalize(issues);
  }

  if (typeof doc.protocol_version !== "string" || !VERSION_RE.test(doc.protocol_version)) {
    issues.push({
      level: "error",
      code: "poppy.protocol_version",
      path: "$.protocol_version",
      message: 'protocol_version is required and must match MAJOR.MINOR (e.g. "1.0").',
    });
  }

  if (doc.supported_versions !== undefined) {
    if (!isRecord(doc.supported_versions)) {
      issues.push({
        level: "error",
        code: "poppy.supported_versions",
        path: "$.supported_versions",
        message: "supported_versions must be an object mapping version strings to HTTPS URLs.",
      });
    } else {
      for (const [ver, url] of Object.entries(doc.supported_versions)) {
        if (!VERSION_RE.test(ver)) {
          issues.push({
            level: "error",
            code: "poppy.supported_versions.key",
            path: `$.supported_versions["${ver}"]`,
            message: `Version key "${ver}" must match MAJOR.MINOR.`,
          });
        }
        if (!isSecureUrl(url, options?.allowHttpLoopback)) {
          issues.push({
            level: "error",
            code: "poppy.supported_versions.url",
            path: `$.supported_versions["${ver}"]`,
            message: "Version URL must be a valid https:// URL.",
          });
        } else if (options?.expectedHost) {
          const parsed = new URL(url);
          if (parsed.host.toLowerCase() !== options.expectedHost.toLowerCase()) {
            issues.push({
              level: "error",
              code: "poppy.supported_versions.host",
              path: `$.supported_versions["${ver}"]`,
              message: `Version URL host (${parsed.host}) must match serving host (${options.expectedHost}).`,
            });
          }
        }
      }
    }
  }

  if (!isRecord(doc.organization)) {
    issues.push({
      level: "error",
      code: "poppy.organization",
      path: "$.organization",
      message: "organization object is required.",
    });
  } else {
    if (typeof doc.organization.name !== "string" || doc.organization.name.length < 1) {
      issues.push({
        level: "error",
        code: "poppy.organization.name",
        path: "$.organization.name",
        message: "organization.name must be a non-empty string.",
      });
    }
    if (
      typeof doc.organization.domain !== "string" ||
      (!DOMAIN_RE.test(doc.organization.domain) &&
        !(options?.allowHttpLoopback && LOOPBACK_DOMAIN_RE.test(doc.organization.domain)))
    ) {
      issues.push({
        level: "error",
        code: "poppy.organization.domain",
        path: "$.organization.domain",
        message: "organization.domain must be a valid domain (optionally with :port).",
      });
    } else if (
      options?.expectedHost &&
      doc.organization.domain.toLowerCase() !== options.expectedHost.toLowerCase()
    ) {
      issues.push({
        level: "error",
        code: "poppy.organization.domain_mismatch",
        path: "$.organization.domain",
        message: `organization.domain (${doc.organization.domain}) must match the host serving poppy.json (${options.expectedHost}).`,
      });
    }
    if (
      doc.organization.logo_uri !== undefined &&
      !isSecureUrl(doc.organization.logo_uri, options?.allowHttpLoopback)
    ) {
      issues.push({
        level: "error",
        code: "poppy.organization.logo_uri",
        path: "$.organization.logo_uri",
        message: "organization.logo_uri must be an https:// URL.",
      });
    }
  }

  // Must provide at least one of agent, apis, web
  if (doc.agent === undefined && doc.apis === undefined && doc.web === undefined) {
    issues.push({
      level: "error",
      code: "poppy.interface_present",
      path: "$",
      message: "poppy.json must declare at least one channel: agent, apis, or web.",
    });
  }

  if (doc.auth !== undefined) {
    if (!isRecord(doc.auth)) {
      issues.push({
        level: "error",
        code: "poppy.auth",
        path: "$.auth",
        message: "auth must be an object.",
      });
    } else {
      if (
        doc.auth.issuer !== undefined &&
        !isSecureUrl(doc.auth.issuer, options?.allowHttpLoopback)
      ) {
        issues.push({
          level: "error",
          code: "poppy.auth.issuer",
          path: "$.auth.issuer",
          message: "auth.issuer must be an https:// URL.",
        });
      }
      if (doc.auth.disabled !== undefined && typeof doc.auth.disabled !== "boolean") {
        issues.push({
          level: "error",
          code: "poppy.auth.disabled",
          path: "$.auth.disabled",
          message: "auth.disabled must be a boolean.",
        });
      }
      if (doc.auth.scopes !== undefined) {
        if (!isRecord(doc.auth.scopes)) {
          issues.push({
            level: "error",
            code: "poppy.auth.scopes",
            path: "$.auth.scopes",
            message: "auth.scopes must be an object mapping scope names to descriptions.",
          });
        } else {
          for (const [scope, desc] of Object.entries(doc.auth.scopes)) {
            if (!SCOPE_RE.test(scope)) {
              issues.push({
                level: "error",
                code: "poppy.auth.scope_name",
                path: `$.auth.scopes["${scope}"]`,
                message: `Invalid OAuth scope token "${scope}".`,
              });
            }
            if (typeof desc !== "string" || desc.length < 1) {
              issues.push({
                level: "error",
                code: "poppy.auth.scope_desc",
                path: `$.auth.scopes["${scope}"]`,
                message: "Scope description must be a non-empty string.",
              });
            }
          }
        }
      }
      if (doc.auth.scope_hints !== undefined) {
        if (!isRecord(doc.auth.scope_hints)) {
          issues.push({
            level: "error",
            code: "poppy.auth.scope_hints",
            path: "$.auth.scope_hints",
            message: "auth.scope_hints must be an object.",
          });
        } else {
          for (const [scope, hint] of Object.entries(doc.auth.scope_hints)) {
            if (!isRecord(hint)) {
              issues.push({
                level: "error",
                code: "poppy.auth.scope_hint",
                path: `$.auth.scope_hints["${scope}"]`,
                message: "Each scope hint must be an object.",
              });
              continue;
            }
            if (!["none", "reversible", "irreversible"].includes(String(hint.changes))) {
              issues.push({
                level: "error",
                code: "poppy.auth.scope_hint.changes",
                path: `$.auth.scope_hints["${scope}"].changes`,
                message: 'changes must be "none", "reversible", or "irreversible".',
              });
            }
            if (typeof hint.personal_data !== "boolean") {
              issues.push({
                level: "error",
                code: "poppy.auth.scope_hint.personal_data",
                path: `$.auth.scope_hints["${scope}"].personal_data`,
                message: "personal_data must be a boolean.",
              });
            }
          }
        }
      }
    }
  }

  if (doc.agent !== undefined) {
    if (!isRecord(doc.agent) || !Array.isArray(doc.agent.protocols) || doc.agent.protocols.length < 1) {
      issues.push({
        level: "error",
        code: "poppy.agent.protocols",
        path: "$.agent.protocols",
        message: "agent.protocols must be a non-empty array.",
      });
    } else {
      doc.agent.protocols.forEach((proto, idx) => {
        if (!isRecord(proto)) {
          issues.push({
            level: "error",
            code: "poppy.agent.protocol",
            path: `$.agent.protocols[${idx}]`,
            message: "Protocol entry must be an object.",
          });
          return;
        }
        if (typeof proto.type !== "string" || proto.type.length < 1) {
          issues.push({
            level: "error",
            code: "poppy.agent.protocol.type",
            path: `$.agent.protocols[${idx}].type`,
            message: "type is required.",
          });
        }
        if (!isSecureUrl(proto.endpoint, options?.allowHttpLoopback)) {
          issues.push({
            level: "error",
            code: "poppy.agent.protocol.endpoint",
            path: `$.agent.protocols[${idx}].endpoint`,
            message: "endpoint must be an https:// URL.",
          });
        }
        if (typeof proto.description !== "string" || proto.description.length < 1) {
          issues.push({
            level: "error",
            code: "poppy.agent.protocol.description",
            path: `$.agent.protocols[${idx}].description`,
            message: "description is required.",
          });
        }
        if (
          isRecord(doc.auth) &&
          doc.auth.disabled === true &&
          proto.access === "signed_in"
        ) {
          issues.push({
            level: "error",
            code: "poppy.sign_in_disabled_conflict",
            path: `$.agent.protocols[${idx}].access`,
            message: 'access: "signed_in" cannot be combined with auth.disabled: true.',
          });
        }
      });
    }
  }

  if (doc.apis !== undefined) {
    if (!Array.isArray(doc.apis)) {
      issues.push({
        level: "error",
        code: "poppy.apis",
        path: "$.apis",
        message: "apis must be an array.",
      });
    } else {
      doc.apis.forEach((api, idx) => {
        if (!isRecord(api)) {
          issues.push({
            level: "error",
            code: "poppy.apis.entry",
            path: `$.apis[${idx}]`,
            message: "API entry must be an object.",
          });
          return;
        }
        if (typeof api.type !== "string" || api.type.length < 1) {
          issues.push({
            level: "error",
            code: "poppy.apis.type",
            path: `$.apis[${idx}].type`,
            message: "API type is required (e.g. openapi, mcp).",
          });
        }
        if (!isSecureUrl(api.url, options?.allowHttpLoopback)) {
          issues.push({
            level: "error",
            code: "poppy.apis.url",
            path: `$.apis[${idx}].url`,
            message: "API url must be an https:// URL.",
          });
        }
        if (typeof api.description !== "string" || api.description.length < 1) {
          issues.push({
            level: "error",
            code: "poppy.apis.description",
            path: `$.apis[${idx}].description`,
            message: "API description is required.",
          });
        }
      });
    }
  }

  if (doc.web !== undefined) {
    if (!isRecord(doc.web)) {
      issues.push({
        level: "error",
        code: "poppy.web",
        path: "$.web",
        message: "web must be an object.",
      });
    } else {
      if (
        doc.web.browser_session_endpoint !== undefined &&
        !isSecureUrl(doc.web.browser_session_endpoint, options?.allowHttpLoopback)
      ) {
        issues.push({
          level: "error",
          code: "poppy.web.browser_session_endpoint",
          path: "$.web.browser_session_endpoint",
          message: "web.browser_session_endpoint must be an https:// URL.",
        });
      }
      if (doc.web.disabled === true && doc.web.browser_session_endpoint !== undefined) {
        issues.push({
          level: "error",
          code: "poppy.web.disabled_conflict",
          path: "$.web",
          message: "web.disabled: true cannot be combined with web.browser_session_endpoint.",
        });
      }
      if (doc.web.disabled === true && doc.agent === undefined && doc.apis === undefined) {
        issues.push({
          level: "error",
          code: "poppy.web.disabled_needs_channel",
          path: "$.web.disabled",
          message: "web.disabled: true requires agent or apis to be declared.",
        });
      }
      if (doc.web.unscoped === true && doc.web.browser_session_endpoint === undefined) {
        issues.push({
          level: "error",
          code: "poppy.web.unscoped_needs_endpoint",
          path: "$.web.unscoped",
          message: "web.unscoped: true requires web.browser_session_endpoint.",
        });
      }
    }
  }

  if (doc.tasks !== undefined) {
    if (!isRecord(doc.tasks) || !isSecureUrl(doc.tasks.endpoint, options?.allowHttpLoopback)) {
      issues.push({
        level: "error",
        code: "poppy.tasks.endpoint",
        path: "$.tasks.endpoint",
        message: "tasks.endpoint must be an https:// URL.",
      });
    }
  }

  if (doc.extensions !== undefined) {
    if (!isRecord(doc.extensions)) {
      issues.push({
        level: "error",
        code: "poppy.extensions",
        path: "$.extensions",
        message: "extensions must be an object keyed by extension name.",
      });
    } else {
      for (const [extName, entries] of Object.entries(doc.extensions)) {
        if (!Array.isArray(entries) || entries.length < 1) {
          issues.push({
            level: "error",
            code: "poppy.extensions.entries",
            path: `$.extensions["${extName}"]`,
            message: "Extension entry must be a non-empty array of version objects.",
          });
          continue;
        }
        entries.forEach((entry, idx) => {
          if (!isRecord(entry) || typeof entry.version !== "string" || entry.version.length < 1) {
            issues.push({
              level: "error",
              code: "poppy.extensions.version",
              path: `$.extensions["${extName}"][${idx}].version`,
              message: "Each extension version entry requires a non-empty version string.",
            });
            return;
          }
          if (
            entry.endpoint !== undefined &&
            !isSecureUrl(entry.endpoint, options?.allowHttpLoopback)
          ) {
            issues.push({
              level: "error",
              code: "poppy.extensions.endpoint",
              path: `$.extensions["${extName}"][${idx}].endpoint`,
              message: "Extension endpoint must be an https:// URL.",
            });
          }
          if (extName === "mediated-sign-in" && entry.version === "1") {
            if (isRecord(doc.auth) && doc.auth.disabled === true) {
              issues.push({
                level: "error",
                code: "poppy.mediated_disabled_conflict",
                path: `$.extensions["mediated-sign-in"][${idx}]`,
                message: "mediated-sign-in cannot be combined with auth.disabled: true.",
              });
            }
            if (!Array.isArray(entry.fields) || entry.fields.length < 1) {
              issues.push({
                level: "error",
                code: "poppy.mediated.fields",
                path: `$.extensions["mediated-sign-in"][${idx}].fields`,
                message: "mediated-sign-in v1 requires a non-empty fields array.",
              });
            } else {
              entry.fields.forEach((field, fIdx) => {
                if (!isRecord(field)) return;
                if (typeof field.name !== "string" || RESERVED_MEDIATED_FIELDS.has(field.name)) {
                  issues.push({
                    level: "error",
                    code: "poppy.mediated.field_name",
                    path: `$.extensions["mediated-sign-in"][${idx}].fields[${fIdx}].name`,
                    message: `Invalid or reserved field name "${String(field.name)}".`,
                  });
                }
                if (typeof field.label !== "string" || field.label.length < 1) {
                  issues.push({
                    level: "error",
                    code: "poppy.mediated.field_label",
                    path: `$.extensions["mediated-sign-in"][${idx}].fields[${fIdx}].label`,
                    message: "Field label is required.",
                  });
                }
                if (typeof field.secret !== "boolean") {
                  issues.push({
                    level: "error",
                    code: "poppy.mediated.field_secret",
                    path: `$.extensions["mediated-sign-in"][${idx}].fields[${fIdx}].secret`,
                    message: "Field secret must be a boolean.",
                  });
                }
              });
            }
            if (!Array.isArray(entry.scopes) || entry.scopes.length < 1) {
              issues.push({
                level: "error",
                code: "poppy.mediated.scopes",
                path: `$.extensions["mediated-sign-in"][${idx}].scopes`,
                message: "mediated-sign-in v1 requires a non-empty scopes array.",
              });
            }
          }
        });
      }
    }
  }

  return finalize(issues);
}

export function validateClientMetadata(
  doc: unknown,
  fetchedUrl?: string,
  options?: { allowHttpLoopback?: boolean },
): SchemaValidationResult {
  const issues: ValidationIssue[] = [];
  if (!isRecord(doc)) {
    issues.push({
      level: "error",
      code: "cimd.object",
      path: "$",
      message: "Client metadata must be a JSON object.",
    });
    return finalize(issues);
  }

  if (!isSecureUrl(doc.client_id, options?.allowHttpLoopback)) {
    issues.push({
      level: "error",
      code: "cimd.client_id",
      path: "$.client_id",
      message: "client_id must be an https:// URL.",
    });
  } else if (fetchedUrl && doc.client_id !== fetchedUrl) {
    issues.push({
      level: "error",
      code: "cimd.client_id_match",
      path: "$.client_id",
      message: `client_id (${doc.client_id}) must exactly equal the URL it was fetched from (${fetchedUrl}).`,
    });
  }

  if (typeof doc.client_name !== "string" || doc.client_name.length < 1) {
    issues.push({
      level: "error",
      code: "cimd.client_name",
      path: "$.client_name",
      message: "client_name is required.",
    });
  }

  if (!isSecureUrl(doc.jwks_uri, options?.allowHttpLoopback)) {
    issues.push({
      level: "error",
      code: "cimd.jwks_uri",
      path: "$.jwks_uri",
      message: "jwks_uri must be an https:// URL.",
    });
  } else if (isSecureUrl(doc.client_id, options?.allowHttpLoopback)) {
    const cHost = new URL(doc.client_id).host.toLowerCase();
    const jHost = new URL(doc.jwks_uri).host.toLowerCase();
    if (cHost !== jHost) {
      issues.push({
        level: "error",
        code: "cimd.jwks_same_domain",
        path: "$.jwks_uri",
        message: `jwks_uri host (${jHost}) must match client_id host (${cHost}).`,
      });
    }
  }

  if (!Array.isArray(doc.redirect_uris)) {
    issues.push({
      level: "error",
      code: "cimd.redirect_uris",
      path: "$.redirect_uris",
      message: "redirect_uris must be an array.",
    });
  } else {
    const cHost = isSecureUrl(doc.client_id, options?.allowHttpLoopback)
      ? new URL(doc.client_id).host.toLowerCase()
      : null;
    doc.redirect_uris.forEach((uri, idx) => {
      if (isLoopbackUrl(uri)) return;
      if (!isHttpsUrl(uri) && !isLoopbackUrl(uri)) {
        issues.push({
          level: "error",
          code: "cimd.redirect_uri",
          path: `$.redirect_uris[${idx}]`,
          message: "Each redirect_uri must be an https:// URL or RFC 8252 loopback URL.",
        });
        return;
      }
      if (cHost && new URL(uri).host.toLowerCase() !== cHost) {
        issues.push({
          level: "error",
          code: "cimd.redirect_uri_same_domain",
          path: `$.redirect_uris[${idx}]`,
          message: `Non-loopback redirect_uri host must match client_id host (${cHost}).`,
        });
      }
    });
  }

  if (doc.token_endpoint_auth_method !== "private_key_jwt") {
    issues.push({
      level: "error",
      code: "cimd.auth_method",
      path: "$.token_endpoint_auth_method",
      message: 'token_endpoint_auth_method must be "private_key_jwt".',
    });
  }

  if (
    doc.logo_uri !== undefined &&
    !isSecureUrl(doc.logo_uri, options?.allowHttpLoopback)
  ) {
    issues.push({
      level: "error",
      code: "cimd.logo_uri",
      path: "$.logo_uri",
      message: "logo_uri must be an https:// URL.",
    });
  }

  return finalize(issues);
}

export function validateAuthorizationServerMetadata(
  doc: unknown,
  options?: { allowHttpLoopback?: boolean; requirePoppyExtensions?: boolean },
): SchemaValidationResult {
  const issues: ValidationIssue[] = [];
  const requirePoppyExtensions = options?.requirePoppyExtensions === true;
  if (!isRecord(doc)) {
    issues.push({
      level: "error",
      code: "as.object",
      path: "$",
      message: "Authorization server metadata must be a JSON object.",
    });
    return finalize(issues);
  }

  if (!isSecureUrl(doc.issuer, options?.allowHttpLoopback)) {
    issues.push({
      level: "error",
      code: "as.issuer",
      path: "$.issuer",
      message: "issuer must be an HTTPS URL.",
    });
  }

  for (const field of [
    "authorization_endpoint",
    "token_endpoint",
    "device_authorization_endpoint",
    "revocation_endpoint",
  ] as const) {
    if (
      (doc[field] !== undefined ||
        (requirePoppyExtensions && (field === "token_endpoint" || field === "revocation_endpoint"))) &&
      !isSecureUrl(doc[field], options?.allowHttpLoopback)
    ) {
      issues.push({
        level: "error",
        code: `as.${field}`,
        path: `$.${field}`,
        message: `${field} must be an HTTPS URL${requirePoppyExtensions ? " for the Poppy profile" : " when present"}.`,
      });
    }
  }

  for (const field of ["scopes_supported", "response_types_supported", "response_modes_supported", "grant_types_supported"] as const) {
    const value = doc[field];
    if (value !== undefined && Array.isArray(value) && value.some((entry) => typeof entry !== "string")) {
      issues.push({
        level: "error",
        code: `as.${field}_item`,
        path: `$.${field}`,
        message: `${field} must contain only strings.`,
      });
    }
  }

  if (doc.grant_types_supported === undefined && requirePoppyExtensions) {
    issues.push({
      level: "error",
      code: "as.grant_types_supported",
      path: "$.grant_types_supported",
      message: "grant_types_supported is required for the Poppy authorization-server profile.",
    });
  } else if (doc.grant_types_supported !== undefined && !Array.isArray(doc.grant_types_supported)) {
    issues.push({
      level: "error",
      code: "as.grant_types_supported",
      path: "$.grant_types_supported",
      message: "grant_types_supported must be an array when present.",
    });
  } else if (Array.isArray(doc.grant_types_supported)) {
    if (doc.grant_types_supported.some((grant) => typeof grant !== "string")) {
      issues.push({
        level: "error",
        code: "as.grant_types_supported_item",
        path: "$.grant_types_supported",
        message: "grant_types_supported must contain only strings.",
      });
    }
    if (requirePoppyExtensions && !doc.grant_types_supported.includes("refresh_token")) {
      issues.push({
        level: "error",
        code: "as.refresh_token_required",
        path: "$.grant_types_supported",
        message: 'grant_types_supported must include "refresh_token".',
      });
    }
    if (
      doc.grant_types_supported.includes("authorization_code") &&
      (!isSecureUrl(doc.authorization_endpoint, options?.allowHttpLoopback) ||
        !isSecureUrl(doc.token_endpoint, options?.allowHttpLoopback))
    ) {
      issues.push({
        level: "error",
        code: "as.authorization_code_endpoints",
        path: "$.authorization_endpoint",
        message: "authorization_endpoint and token_endpoint must be HTTPS URLs when authorization_code is supported.",
      });
    }
    if (
      doc.grant_types_supported.includes("urn:ietf:params:oauth:grant-type:device_code") &&
      !isSecureUrl(doc.device_authorization_endpoint, options?.allowHttpLoopback)
    ) {
      issues.push({
        level: "error",
        code: "as.device_authorization_endpoint",
        path: "$.device_authorization_endpoint",
        message: "device_authorization_endpoint is required when device_code grant is supported.",
      });
    }
  }

  if (doc.protected_resources === undefined && requirePoppyExtensions) {
    issues.push({
      level: "error",
      code: "as.protected_resources",
      path: "$.protected_resources",
      message: "protected_resources is required for the Poppy authorization-server profile.",
    });
  } else if (doc.protected_resources !== undefined && !Array.isArray(doc.protected_resources)) {
    issues.push({
      level: "error",
      code: "as.protected_resources",
      path: "$.protected_resources",
      message: "protected_resources must be an array when present.",
    });
  } else if (Array.isArray(doc.protected_resources)) {
    if (requirePoppyExtensions && doc.protected_resources.length === 0) {
      issues.push({
        level: "error",
        code: "as.protected_resources_empty",
        path: "$.protected_resources",
        message: "protected_resources must contain at least one HTTPS URL.",
      });
    }
    doc.protected_resources.forEach((res, idx) => {
      if (!isSecureUrl(res, options?.allowHttpLoopback)) {
        issues.push({
          level: "error",
          code: "as.protected_resource_url",
          path: `$.protected_resources[${idx}]`,
          message: "Each protected_resources entry must be an https:// URL.",
        });
      }
    });
  }

  if (requirePoppyExtensions && doc.token_endpoint_auth_signing_alg_values_supported !== undefined) {
    if (
      !Array.isArray(doc.token_endpoint_auth_signing_alg_values_supported) ||
      !doc.token_endpoint_auth_signing_alg_values_supported.includes("ES256") ||
      !doc.token_endpoint_auth_signing_alg_values_supported.includes("PS384")
    ) {
      issues.push({
        level: "warning",
        code: "as.signing_algs",
        path: "$.token_endpoint_auth_signing_alg_values_supported",
        message: "Poppy requires ES256 and PS384 for client assertions.",
      });
    }
  }

  return finalize(issues);
}

export function validateOpenIDProviderMetadata(
  doc: unknown,
  options?: { expectedIssuer?: string; allowHttpLoopback?: boolean },
): SchemaValidationResult {
  const issues: ValidationIssue[] = [];
  if (!isRecord(doc)) {
    issues.push({
      level: "error",
      code: "oidc.object",
      path: "$",
      message: "OpenID Provider metadata must be a JSON object.",
    });
    return finalize(issues);
  }

  for (const field of ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"] as const) {
    if (!isSecureUrl(doc[field], options?.allowHttpLoopback)) {
      issues.push({
        level: "error",
        code: `oidc.${field}`,
        path: `$.${field}`,
        message: `${field} must be an HTTPS URL (HTTP is allowed only for a local loopback issuer).`,
      });
    }
  }

  if (typeof doc.issuer === "string") {
    try {
      const issuerUrl = new URL(doc.issuer);
      if (issuerUrl.search || issuerUrl.hash) {
        issues.push({
          level: "error",
          code: "oidc.issuer_query_or_fragment",
          path: "$.issuer",
          message: "OpenID Provider issuer identifiers cannot contain a query or fragment.",
        });
      }
    } catch {
      // The secure URL check above reports malformed issuer URLs.
    }
  }

  if (
    typeof doc.issuer === "string" &&
    options?.expectedIssuer !== undefined &&
    doc.issuer !== options.expectedIssuer
  ) {
    issues.push({
      level: "error",
      code: "oidc.issuer_mismatch",
      path: "$.issuer",
      message: `Provider issuer (${doc.issuer}) must exactly match the expected issuer (${options.expectedIssuer}).`,
    });
  }

  for (const field of [
    "response_types_supported",
    "subject_types_supported",
    "id_token_signing_alg_values_supported",
  ] as const) {
    const value = doc[field];
    if (!Array.isArray(value) || value.length === 0 || value.some((entry) => typeof entry !== "string" || !entry)) {
      issues.push({
        level: "error",
        code: `oidc.${field}`,
        path: `$.${field}`,
        message: `${field} must be a non-empty array of strings.`,
      });
    }
  }

  if (Array.isArray(doc.response_types_supported) && !doc.response_types_supported.includes("code")) {
    issues.push({
      level: "warning",
      code: "oidc.authorization_code_unsupported",
      path: "$.response_types_supported",
      message: 'The provider does not advertise the "code" response type used by Poppy’s OIDC demo flow.',
    });
  }

  for (const field of [
    "scopes_supported",
    "claims_supported",
    "grant_types_supported",
    "acr_values_supported",
  ] as const) {
    const value = doc[field];
    if (value !== undefined && (!Array.isArray(value) || value.some((entry) => typeof entry !== "string"))) {
      issues.push({
        level: "error",
        code: `oidc.${field}`,
        path: `$.${field}`,
        message: `${field} must be an array of strings when present.`,
      });
    }
  }

  for (const field of [
    "userinfo_endpoint",
    "registration_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
    "check_session_iframe",
    "end_session_endpoint",
  ] as const) {
    if (doc[field] !== undefined && !isSecureUrl(doc[field], options?.allowHttpLoopback)) {
      issues.push({
        level: "error",
        code: `oidc.${field}`,
        path: `$.${field}`,
        message: `${field} must be an HTTPS URL when present.`,
      });
    }
  }

  return finalize(issues);
}

export function validateProtectedResourceMetadata(
  doc: unknown,
  options?: { allowHttpLoopback?: boolean },
): SchemaValidationResult {
  const issues: ValidationIssue[] = [];
  if (!isRecord(doc)) {
    issues.push({
      level: "error",
      code: "prm.object",
      path: "$",
      message: "Protected resource metadata must be a JSON object.",
    });
    return finalize(issues);
  }
  if (!isSecureUrl(doc.resource, options?.allowHttpLoopback)) {
    issues.push({
      level: "error",
      code: "prm.resource",
      path: "$.resource",
      message: "resource must be an https:// URL.",
    });
  }
  if (doc.authorization_servers !== undefined) {
    if (!Array.isArray(doc.authorization_servers)) {
      issues.push({
        level: "error",
        code: "prm.authorization_servers",
        path: "$.authorization_servers",
        message: "authorization_servers must be an array of https:// URLs.",
      });
    } else {
      doc.authorization_servers.forEach((srv, idx) => {
        if (!isSecureUrl(srv, options?.allowHttpLoopback)) {
          issues.push({
            level: "error",
            code: "prm.authorization_server_url",
            path: `$.authorization_servers[${idx}]`,
            message: "Each authorization server must be an https:// URL.",
          });
        }
      });
    }
  }
  return finalize(issues);
}

export function validateSessionJwtStructure(
  header: unknown,
  payload: unknown,
  options?: { allowHttpLoopback?: boolean },
): SchemaValidationResult {
  const issues: ValidationIssue[] = [];
  if (!isRecord(header)) {
    issues.push({
      level: "error",
      code: "session.header.object",
      path: "$.header",
      message: "Session JWT header must be an object.",
    });
  } else {
    if (header.typ !== "poppy-session+jwt") {
      issues.push({
        level: "error",
        code: "session.header.typ",
        path: "$.header.typ",
        message: 'typ must be "poppy-session+jwt".',
      });
    }
    if (header.alg !== "ES256") {
      issues.push({
        level: "error",
        code: "session.header.alg",
        path: "$.header.alg",
        message: 'alg must be "ES256".',
      });
    }
    if (typeof header.kid !== "string" || !THUMBPRINT_RE.test(header.kid)) {
      issues.push({
        level: "error",
        code: "session.header.kid",
        path: "$.header.kid",
        message: "kid must be a 43-char base64url JWK SHA-256 thumbprint.",
      });
    }
    if (typeof header.poppy_dlg !== "string" || header.poppy_dlg.length < 1) {
      issues.push({
        level: "error",
        code: "session.header.poppy_dlg",
        path: "$.header.poppy_dlg",
        message: "poppy_dlg delegation JWT string is required.",
      });
    }
  }

  if (!isRecord(payload)) {
    issues.push({
      level: "error",
      code: "session.payload.object",
      path: "$.payload",
      message: "Session JWT payload must be an object.",
    });
  } else {
    if (!isSecureUrl(payload.iss, options?.allowHttpLoopback)) {
      issues.push({
        level: "error",
        code: "session.payload.iss",
        path: "$.payload.iss",
        message: "iss must be the Personal Agent's https:// client_id URL.",
      });
    }
    if (!isSecureUrl(payload.aud, options?.allowHttpLoopback)) {
      issues.push({
        level: "error",
        code: "session.payload.aud",
        path: "$.payload.aud",
        message: "aud must be an https:// Company identifier.",
      });
    }
    if (typeof payload.sid !== "string" || !SID_RE.test(payload.sid)) {
      issues.push({
        level: "error",
        code: "session.payload.sid",
        path: "$.payload.sid",
        message: "sid must be 22..256 URL-safe base64 characters.",
      });
    }
    if (typeof payload.sub !== "string" || payload.sub.length < 1) {
      issues.push({
        level: "error",
        code: "session.payload.sub",
        path: "$.payload.sub",
        message: "sub must be a non-empty string.",
      });
    }
    if (typeof payload.htm !== "string" || !/^[A-Z]+$/.test(payload.htm)) {
      issues.push({
        level: "error",
        code: "session.payload.htm",
        path: "$.payload.htm",
        message: "htm must be an uppercase HTTP method (e.g. GET, POST).",
      });
    }
    if (!isAllowedSessionHtu(payload.htu, options?.allowHttpLoopback)) {
      issues.push({
        level: "error",
        code: "session.payload.htu",
        path: "$.payload.htu",
        message: "htu must be an https:// URL without query or fragment.",
      });
    }
    if (typeof payload.iat !== "number" || !Number.isInteger(payload.iat) || payload.iat < 0) {
      issues.push({
        level: "error",
        code: "session.payload.iat",
        path: "$.payload.iat",
        message: "iat must be a non-negative integer Unix timestamp.",
      });
    }
    if (typeof payload.jti !== "string" || payload.jti.length < 22) {
      issues.push({
        level: "error",
        code: "session.payload.jti",
        path: "$.payload.jti",
        message: "jti must be at least 22 characters.",
      });
    }
    if (payload.ath !== undefined && (typeof payload.ath !== "string" || !THUMBPRINT_RE.test(payload.ath))) {
      issues.push({
        level: "error",
        code: "session.payload.ath",
        path: "$.payload.ath",
        message: "ath must be a 43-char base64url SHA-256 hash.",
      });
    }
  }

  return finalize(issues);
}

export function validateDelegationJwtStructure(
  header: unknown,
  payload: unknown,
  options?: { allowHttpLoopback?: boolean },
): SchemaValidationResult {
  const issues: ValidationIssue[] = [];
  if (!isRecord(header)) {
    issues.push({
      level: "error",
      code: "dlg.header.object",
      path: "$.header",
      message: "Delegation header must be an object.",
    });
  } else {
    if (header.typ !== "poppy-delegation+jwt") {
      issues.push({
        level: "error",
        code: "dlg.header.typ",
        path: "$.header.typ",
        message: 'typ must be "poppy-delegation+jwt".',
      });
    }
    if (header.alg !== "ES256" && header.alg !== "PS384") {
      issues.push({
        level: "error",
        code: "dlg.header.alg",
        path: "$.header.alg",
        message: 'alg must be "ES256" or "PS384".',
      });
    }
    if (typeof header.kid !== "string" || header.kid.length < 1) {
      issues.push({
        level: "error",
        code: "dlg.header.kid",
        path: "$.header.kid",
        message: "kid is required.",
      });
    }
  }

  if (!isRecord(payload)) {
    issues.push({
      level: "error",
      code: "dlg.payload.object",
      path: "$.payload",
      message: "Delegation payload must be an object.",
    });
  } else {
    if (!isSecureUrl(payload.iss, options?.allowHttpLoopback)) {
      issues.push({
        level: "error",
        code: "dlg.payload.iss",
        path: "$.payload.iss",
        message: "iss must be an https:// URL.",
      });
    }
    if (!isRecord(payload.cnf) || !isRecord(payload.cnf.jwk) || typeof payload.cnf.jwk.kty !== "string") {
      issues.push({
        level: "error",
        code: "dlg.payload.cnf",
        path: "$.payload.cnf.jwk",
        message: "cnf.jwk must be a public JWK object.",
      });
    } else {
      for (const priv of ["d", "p", "q", "dp", "dq", "qi", "k"]) {
        if (priv in payload.cnf.jwk) {
          issues.push({
            level: "error",
            code: "dlg.payload.cnf_private_field",
            path: `$.payload.cnf.jwk.${priv}`,
            message: `cnf.jwk must not include private key parameter "${priv}".`,
          });
        }
      }
    }
    if (typeof payload.iat !== "number" || !Number.isInteger(payload.iat)) {
      issues.push({
        level: "error",
        code: "dlg.payload.iat",
        path: "$.payload.iat",
        message: "iat must be an integer.",
      });
    }
    if (typeof payload.exp !== "number" || !Number.isInteger(payload.exp)) {
      issues.push({
        level: "error",
        code: "dlg.payload.exp",
        path: "$.payload.exp",
        message: "exp must be an integer.",
      });
    } else if (typeof payload.iat === "number" && payload.exp - payload.iat > 86400) {
      issues.push({
        level: "error",
        code: "dlg.payload.max_lifetime",
        path: "$.payload.exp",
        message: "Delegation lifetime (exp - iat) must be at most 86400 seconds (24 hours).",
      });
    }
    if (typeof payload.jti !== "string" || payload.jti.length < 22) {
      issues.push({
        level: "error",
        code: "dlg.payload.jti",
        path: "$.payload.jti",
        message: "jti must be at least 22 characters.",
      });
    }
    for (const forbidden of ["sub", "aud", "agent_id"] as const) {
      if (forbidden in payload) {
        issues.push({
          level: "error",
          code: `dlg.payload.forbidden_${forbidden}`,
          path: `$.payload.${forbidden}`,
          message: `Delegations must NOT contain "${forbidden}".`,
        });
      }
    }
  }

  return finalize(issues);
}
