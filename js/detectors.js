// Spillkit's key detector. Plain functions over plain text: no DOM, no network.
// The page, the bridge and the Node tests all import this same file.
//
// A rule matches one kind of credential. "provider" names the playbook in playbooks.js.
// "prefix" is the part of the value that is the same for every key of that kind, so the
// mask can show it without showing anything secret.

export const RULES = [
  { id: "pem-private-key", provider: "private_key", label: "Private key (PEM block)", severity: "critical",
    regex: /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?)-----/g, whole: true },
  { id: "gcp-service-account", provider: "gcp_service_account", label: "Google Cloud service account key (JSON)", severity: "critical",
    regex: /"private_key_id"\s*:\s*"([a-f0-9]{40})"/g, prefix: 0 },
  { id: "aws-access-key", provider: "aws", label: "AWS access key ID", severity: "critical",
    regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g, prefix: 4 },
  { id: "aws-secret-key", provider: "aws", label: "AWS secret access key", severity: "critical",
    regex: /aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi },
  { id: "anthropic-key", provider: "anthropic", label: "Anthropic API key", severity: "high",
    regex: /\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})/g, prefix: 14 },
  { id: "openrouter-key", provider: "openrouter", label: "OpenRouter API key", severity: "high",
    regex: /\b(sk-or-v1-[a-f0-9]{64})\b/g, prefix: 10 },
  { id: "openai-key", provider: "openai", label: "OpenAI API key", severity: "high",
    regex: /\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})/g, prefix: 8 },
  { id: "groq-key", provider: "groq", label: "Groq API key", severity: "high",
    regex: /\b(gsk_[A-Za-z0-9]{52})\b/g, prefix: 4 },
  { id: "huggingface-token", provider: "huggingface", label: "Hugging Face access token", severity: "high",
    regex: /\b(hf_[A-Za-z0-9]{34,})\b/g, prefix: 3 },
  { id: "google-api-key", provider: "google_api_key", label: "Google API key", severity: "high",
    regex: /\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])/g, prefix: 4 },
  { id: "github-token", provider: "github", label: "GitHub token", severity: "critical",
    regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})(?![A-Za-z0-9_])/g, prefix: 4 },
  { id: "gitlab-token", provider: "gitlab", label: "GitLab personal access token", severity: "critical",
    regex: /\b(glpat-[A-Za-z0-9_-]{20,})/g, prefix: 6 },
  { id: "npm-token", provider: "npm", label: "npm access token", severity: "critical",
    regex: /\b(npm_[A-Za-z0-9]{36})\b/g, prefix: 4 },
  { id: "pypi-token", provider: "pypi", label: "PyPI API token", severity: "critical",
    regex: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})/g, prefix: 5 },
  { id: "slack-token", provider: "slack", label: "Slack token", severity: "high",
    regex: /\b(xox[baprse]-[A-Za-z0-9-]{10,})/g, prefix: 5 },
  { id: "slack-webhook", provider: "slack_webhook", label: "Slack incoming webhook URL", severity: "medium",
    regex: /(https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]+)/g, prefix: 33 },
  { id: "discord-webhook", provider: "discord_webhook", label: "Discord webhook URL", severity: "medium",
    regex: /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{60,})/g, prefix: 33 },
  { id: "discord-bot-token", provider: "discord_bot", label: "Discord bot token", severity: "high",
    regex: /\b([MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40})\b/g },
  { id: "telegram-bot-token", provider: "telegram_bot", label: "Telegram bot token", severity: "high",
    regex: /\b(\d{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])/g },
  { id: "stripe-secret", provider: "stripe", label: "Stripe live secret or restricted key", severity: "critical",
    regex: /\b((?:sk|rk)_live_[A-Za-z0-9]{20,})/g, prefix: 8 },
  { id: "stripe-test", provider: "stripe", label: "Stripe test-mode secret key", severity: "low",
    regex: /\b((?:sk|rk)_test_[A-Za-z0-9]{20,})/g, prefix: 8 },
  { id: "stripe-publishable", provider: "stripe", label: "Stripe publishable key", severity: "public",
    regex: /\b(pk_(?:live|test)_[A-Za-z0-9]{20,})/g, prefix: 8 },
  { id: "twilio-api-key", provider: "twilio", label: "Twilio API key SID", severity: "medium",
    regex: /\b(SK[0-9a-f]{32})\b/g, prefix: 2 },
  { id: "twilio-auth-token", provider: "twilio", label: "Twilio auth token", severity: "critical",
    regex: /twilio[\w-]*?(?:auth)?[_-]?token["']?\s*[:=]\s*["']?([0-9a-f]{32})\b/gi },
  { id: "sendgrid-key", provider: "sendgrid", label: "SendGrid API key", severity: "high",
    regex: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])/g, prefix: 3 },
  { id: "mailgun-key", provider: "mailgun", label: "Mailgun API key", severity: "high",
    regex: /\b(key-[0-9a-f]{32})\b/g, prefix: 4 },
  { id: "digitalocean-token", provider: "digitalocean", label: "DigitalOcean token", severity: "critical",
    regex: /\b(do[opr]_v1_[a-f0-9]{64})\b/g, prefix: 7 },
  { id: "shopify-token", provider: "shopify", label: "Shopify access token", severity: "critical",
    regex: /\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b/g, prefix: 6 },
  { id: "notion-token", provider: "notion", label: "Notion integration secret", severity: "high",
    regex: /\b((?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{46}))\b/g, prefix: 4 },
  { id: "linear-key", provider: "linear", label: "Linear API key", severity: "high",
    regex: /\b(lin_api_[A-Za-z0-9]{40})\b/g, prefix: 8 },
  { id: "atlassian-token", provider: "atlassian", label: "Atlassian API token", severity: "critical",
    regex: /\b(ATATT[A-Za-z0-9_\-=]{60,})/g, prefix: 5 },
  { id: "azure-storage", provider: "azure_storage", label: "Azure storage account key", severity: "critical",
    regex: /AccountKey=([A-Za-z0-9+/]{86}==)/g },
  { id: "supabase-secret", provider: "supabase", label: "Supabase secret key", severity: "critical",
    regex: /\b(sb_secret_[A-Za-z0-9_-]{20,})/g, prefix: 10 },
  { id: "supabase-publishable", provider: "supabase", label: "Supabase publishable key", severity: "public",
    regex: /\b(sb_publishable_[A-Za-z0-9_-]{20,})/g, prefix: 15 },
  { id: "jwt", provider: "jwt", label: "JSON Web Token", severity: "medium",
    regex: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g, prefix: 3 },
  { id: "database-url", provider: "database_url", label: "Database URL with a password", severity: "critical",
    regex: /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:/@'"]+:([^\s@/'"]{3,})@[^\s'"<>]+)/gi },
  { id: "assigned-secret", provider: "generic", label: "Secret assigned in code or config", severity: "medium",
    regex: /\b[\w.-]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)[\w.-]*["']?\s*[:=]\s*["']?([^\s"'`,;]{12,})/gi },
];

// Values that only look like secrets.
const PLACEHOLDER = /^(?:x{4,}.*|\*+.*|<.*>|\$\{.*\}|\{\{.*\}\}|\$[A-Z_]+|process\.env.*|os\.environ.*|changeme.*|your[_-].*|example.*|dummy.*|placeholder.*|redacted.*|replace[_-]?me.*|(?:test|fake|sample)[_-].*|none|null|undefined|true|false)$/i;
const ALREADY_MASKED = /[*•…]{3,}|…/;

/**
 * Show what a value is without showing the secret part.
 *
 * :param value: The matched credential.
 * :param prefix: How many leading characters are the same for every key of its kind.
 * :return: Such as "sk-proj-…Q7xA". Short values show nothing but their length.
 */
export function maskValue(value, prefix = 0) {
  const text = String(value);
  if (text.length < 16) {
    return `[${text.length} characters hidden]`;
  }
  const head = text.slice(0, Math.min(prefix, text.length - 8));
  return `${head}…${text.slice(-4)}`;
}

/**
 * Read the claims of a JSON Web Token that say what it is, never who it belongs to.
 *
 * :param token: The token text.
 * :return: {issuer, role, expires, expired} or null when it cannot be read.
 */
export function readJwt(token, now = Date.now()) {
  try {
    const part = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = part + "=".repeat((4 - (part.length % 4)) % 4);
    const json = typeof atob === "function" ? atob(padded) : Buffer.from(padded, "base64").toString("binary");
    const claims = JSON.parse(json);
    const expires = typeof claims.exp === "number" ? new Date(claims.exp * 1000).toISOString() : null;
    let issuer = typeof claims.iss === "string" ? claims.iss.slice(0, 80) : null;
    // An issuer can be a URL with a path that names a person; keep only its host.
    if (issuer && /^https?:\/\//.test(issuer)) {
      issuer = new URL(issuer).host;
    }
    return {
      issuer,
      role: typeof claims.role === "string" ? claims.role.slice(0, 40) : null,
      expires,
      expired: expires ? claims.exp * 1000 < now : null,
    };
  } catch {
    return null;
  }
}

/**
 * Find credentials in a block of text.
 *
 * :param text: Any text: code, a log, a chat message, a .env file.
 * :param options: {now} for tests that pin the clock.
 * :return: {findings, lines}. Each finding has id, provider, label, severity, line,
 *   column, length, masked, and, for tokens, what the token says about itself. The
 *   raw value is never part of a finding.
 */
export function detect(text, options = {}) {
  const source = typeof text === "string" ? text : "";
  const lines = source.split(/\r?\n/);
  const findings = [];
  const taken = [];
  lines.forEach((line, index) => {
    for (const rule of RULES) {
      rule.regex.lastIndex = 0;
      let match;
      while ((match = rule.regex.exec(line)) !== null) {
        const value = rule.whole ? match[0] : (match[1] || match[0]);
        const start = match.index + match[0].indexOf(value);
        const end = start + value.length;
        if (rule.provider === "generic" && (PLACEHOLDER.test(value) || /^[a-z]+$/i.test(value))) {
          continue;
        }
        if (ALREADY_MASKED.test(value)) {
          continue;
        }
        // A specific rule that already matched these characters wins over a general one.
        if (taken.some((t) => t.line === index && start < t.end && end > t.start)) {
          continue;
        }
        taken.push({ line: index, start, end });
        findings.push(makeFinding(rule, value, index + 1, start + 1, options));
      }
    }
  });
  return { findings: findings.sort(byPosition), lines: lines.length };
}

function makeFinding(rule, value, line, column, options) {
  const finding = {
    id: rule.id,
    provider: rule.provider,
    label: rule.label,
    severity: rule.severity,
    line,
    column,
    length: value.length,
    masked: rule.whole ? value : maskValue(value, rule.prefix || 0),
  };
  if (rule.id === "database-url") {
    // Show the scheme and host, hide the user name and the password.
    const at = value.lastIndexOf("@");
    const scheme = value.slice(0, value.indexOf("://") + 3);
    finding.masked = `${scheme}…:…@${value.slice(at + 1).split(/[/?]/)[0]}`;
  }
  if (rule.id === "jwt") {
    const claims = readJwt(value, options.now);
    if (claims) {
      finding.token = claims;
      if (claims.role === "service_role") {
        finding.provider = "supabase";
        finding.label = "Supabase service_role key (JWT)";
        finding.severity = "critical";
      } else if (claims.role === "anon") {
        finding.provider = "supabase";
        finding.label = "Supabase anon key (JWT)";
        finding.severity = "public";
      } else if (claims.expired) {
        finding.severity = "low";
      }
    }
  }
  return finding;
}

function byPosition(a, b) {
  return a.line - b.line || a.column - b.column;
}

/**
 * Replace every credential in a text with its mask, so the text can be shown or sent on.
 *
 * :param text: The text to clean.
 * :return: {text, replaced}: the cleaned text and how many values were hidden.
 */
export function redact(text) {
  const source = typeof text === "string" ? text : "";
  let replaced = 0;
  const out = source.split(/(\r?\n)/).map((line) => {
    if (line === "\n" || line === "\r\n") {
      return line;
    }
    const { findings } = detect(line);
    // Right to left, so earlier columns stay valid.
    let result = line;
    for (const f of [...findings].sort((a, b) => b.column - a.column)) {
      if (f.severity === "public") {
        continue;
      }
      result = result.slice(0, f.column - 1) + `[${f.masked}]` + result.slice(f.column - 1 + f.length);
      replaced += 1;
    }
    return result;
  });
  return { text: out.join(""), replaced };
}

/**
 * A short, stable fingerprint of a value, so two scans can tell it is the same key
 * without either one keeping the key.
 *
 * :param value: The credential.
 * :return: A promise of the first 12 hex digits of its SHA-256.
 */
export async function fingerprint(value) {
  const bytes = new TextEncoder().encode(String(value));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].slice(0, 6).map((b) => b.toString(16).padStart(2, "0")).join("");
}

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "public"];
