// Secret references: a credential field whose whole value is
// "<scheme>://<secret>[?option=value][#json-key]" is fetched from a secret
// store at run time (Enterprise, feature secrets.external). These checks
// mirror `gitlab-fleet-governor validate`, which checks syntax offline.

export const SECRET_SCHEMES = ['aws-secrets', 'aws-ssm', 'vault'] as const;
export type SecretScheme = (typeof SECRET_SCHEMES)[number];

/** Schemes the current release can resolve. */
export const RESOLVABLE_SCHEMES: SecretScheme[] = ['aws-secrets', 'aws-ssm', 'vault'];

// Options each backend accepts; at most one of them may be set.
const ALLOWED_OPTIONS: Partial<Record<SecretScheme, string[]>> = {
  'aws-secrets': ['version-stage', 'version-id'],
  'aws-ssm': ['version', 'label'],
};

// Options that may be combined (the AWS ones are "one of").
const COMBINABLE_OPTIONS: Partial<Record<SecretScheme, string[]>> = {
  vault: ['version', 'mount'],
};

// Near-misses that are not references, so their text would be sent to GitLab as it is.
const LOOKALIKE_SCHEMES = ['aws-secret', 'aws-secretsmanager', 'secretsmanager', 'aws-ssm-parameter', 'ssm', 'aws-parameter-store', 'hashicorp-vault', 'gcp-secrets', 'azure-keyvault'];

export interface SecretFieldIssue {
  severity: 'error' | 'warning';
  message: string;
}

/** True when v (trimmed) starts with a known secret reference scheme. */
export function isSecretReference(v: unknown): v is string {
  if (typeof v !== 'string') return false;
  const i = v.trim().indexOf('://');
  return i > 0 && (SECRET_SCHEMES as readonly string[]).includes(v.trim().slice(0, i).toLowerCase());
}

/** Checks one field value. Returns nothing for plain values. */
export function checkSecretValue(v: unknown): SecretFieldIssue[] {
  if (typeof v !== 'string') return [];
  const raw = v.trim();
  const sep = raw.indexOf('://');
  if (sep <= 0) return [];
  const scheme = raw.slice(0, sep).toLowerCase();

  if (!(SECRET_SCHEMES as readonly string[]).includes(scheme)) {
    if (LOOKALIKE_SCHEMES.includes(scheme)) {
      return [{
        severity: 'warning',
        message: `'${scheme}://' is not a secret reference scheme, so this text would be used as the literal value. Use ${RESOLVABLE_SCHEMES.map((s) => s + '://').join(' or ')}.`,
      }];
    }
    return [];
  }

  const issues: SecretFieldIssue[] = [];
  let rest = raw.slice(sep + 3);
  const hash = rest.indexOf('#');
  let jsonKey = '';
  if (hash >= 0) {
    jsonKey = rest.slice(hash + 1);
    if (jsonKey === '') issues.push({ severity: 'error', message: "Empty JSON key after '#'." });
    rest = rest.slice(0, hash);
  }
  let query = '';
  const q = rest.indexOf('?');
  if (q >= 0) {
    query = rest.slice(q + 1);
    rest = rest.slice(0, q);
  }
  if (rest.trim() === '') issues.push({ severity: 'error', message: 'Missing secret name or ARN.' });
  if (/\s/.test(rest)) issues.push({ severity: 'error', message: 'Whitespace in secret name.' });

  const combinable = COMBINABLE_OPTIONS[scheme as SecretScheme];
  if (combinable) {
    const params = new URLSearchParams(query);
    for (const k of new Set(params.keys())) {
      if (!combinable.includes(k)) {
        issues.push({ severity: 'error', message: `Unknown option '${k}' (allowed: ${combinable.join(', ')}).` });
      } else if (params.getAll(k).length !== 1 || params.get(k)!.trim() === '') {
        issues.push({ severity: 'error', message: `Option '${k}' needs exactly one non-empty value.` });
      }
    }
    const ver = params.get('version');
    if (ver !== null && ver.trim() !== '' && !/^[1-9][0-9]*$/.test(ver)) {
      issues.push({ severity: 'error', message: `version must be a positive number, got '${ver}'.` });
    }
    if (scheme === 'vault') {
      const mount = params.get('mount');
      const segs = rest.split('/');
      if (!mount && segs.length < 2) {
        issues.push({ severity: 'error', message: 'Want vault://<mount>/<path>, e.g. vault://secret/gitlab#token.' });
      } else if ([...segs, ...(mount ? mount.split('/') : [])].some((x) => x === '' || x === '.' || x === '..')) {
        issues.push({ severity: 'error', message: "No empty, '.' or '..' segments in the Vault mount or path (no leading, trailing or double slashes)." });
      }
      if (hash < 0) {
        issues.push({ severity: 'error', message: 'Name the key to read after #, e.g. vault://secret/gitlab#token (a Vault secret holds key/value pairs).' });
      }
    }
  }

  const allowed = ALLOWED_OPTIONS[scheme as SecretScheme];
  if (allowed) {
    const params = new URLSearchParams(query);
    const keys = [...new Set([...params.keys()])];
    for (const k of keys) {
      if (!allowed.includes(k)) {
        issues.push({ severity: 'error', message: `Unknown option '${k}' (allowed: ${allowed.join(', ')}).` });
      } else if (params.getAll(k).length !== 1 || params.get(k)!.trim() === '') {
        issues.push({ severity: 'error', message: `Option '${k}' needs exactly one non-empty value.` });
      }
    }
    if (keys.filter((k) => allowed.includes(k)).length > 1) {
      issues.push({ severity: 'error', message: `Use only one of ${allowed.join(', ')}.` });
    }
    if (scheme === 'aws-ssm') {
      const ver = params.get('version');
      if (ver !== null && ver.trim() !== '' && !/^[1-9][0-9]*$/.test(ver)) {
        issues.push({ severity: 'error', message: `version must be a positive number, got '${ver}'.` });
      }
      if (rest.includes(':') && !/^arn:[^:]+:ssm:/.test(rest)) {
        issues.push({ severity: 'error', message: "Use ?version= or ?label= rather than a ':' selector in the parameter name." });
      }
    }
  }

  if (!RESOLVABLE_SCHEMES.includes(scheme as SecretScheme)) {
    issues.push({ severity: 'warning', message: `${scheme}:// references are reserved for an upcoming backend; this release cannot resolve them and the run will stop.` });
  }
  return issues;
}

/** One policy field that may hold a secret reference. */
export interface SecretField {
  path: string;
  value: unknown;
}

function listFields(prefix: string, policies: any): SecretField[] {
  const out: SecretField[] = [];
  if (!policies || typeof policies !== 'object') return out;
  const items = (list: unknown): any[] => {
    if (Array.isArray(list)) return list;
    if (list && typeof list === 'object' && Array.isArray((list as any).$replace)) return (list as any).$replace;
    return [];
  };
  items(policies.variables).forEach((v, i) => out.push({ path: `${prefix}.variables[${i}].value`, value: v?.value }));
  items(policies.webhooks).forEach((w, i) => out.push({ path: `${prefix}.webhooks[${i}].secret_token`, value: w?.secret_token }));
  return out;
}

/** Every field the governor resolves secret references in (same list as the CLI). */
export function secretFields(parsed: any): SecretField[] {
  const out: SecretField[] = [];
  const s = parsed?.settings ?? {};
  out.push({ path: 'settings.gitlab.token', value: s.gitlab?.token });
  out.push({ path: 'settings.license.key', value: s.license?.key });
  const n = s.notifications ?? {};
  for (const ch of ['slack', 'teams', 'google_chat'] as const) {
    out.push({ path: `settings.notifications.${ch}.webhook_url`, value: n[ch]?.webhook_url });
  }
  out.push({ path: 'settings.notifications.webhook.url', value: n.webhook?.url });
  out.push(...listFields('policies', parsed?.policies));
  (Array.isArray(parsed?.instances) ? parsed.instances : []).forEach((inst: any, i: number) => {
    out.push({ path: `instances[${i}].token`, value: inst?.token });
    out.push(...listFields(`instances[${i}].policies`, inst?.policies));
  });
  return out.filter((f) => f.value !== undefined && f.value !== null);
}
