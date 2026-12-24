// What to do about each kind of leaked credential. Plain data, read by the page, the
// bridge and the agents (through website_get_playbook). Every link goes to the
// provider's own console or documentation.
//
// Each playbook has three phases, in the order they should happen:
//   stop    - make the leaked value useless
//   check   - find out whether someone used it
//   replace - put a new value in place without leaking it again

const ENV_REPLACE = {
  id: "store",
  title: "Keep the new value out of the code",
  detail: "Put it in an environment variable or your host's secret settings, add the file that holds it (such as .env) to .gitignore, and keep a .env.example with empty values instead.",
};

export const PLAYBOOKS = {
  openai: {
    name: "OpenAI",
    stop: [
      { id: "revoke", title: "Delete the key", detail: "Open API keys, find the key that ends in the same four characters, and delete it. Deleting stops it at once; there is no undo.", link: "https://platform.openai.com/api-keys" },
    ],
    check: [
      { id: "usage", title: "Look at usage since the leak", detail: "Compare spend and requests per day with your normal pattern. A jump right after the leak time is the usual sign of abuse.", link: "https://platform.openai.com/usage" },
      { id: "limits", title: "Set a monthly budget", detail: "Under Limits, set a budget and an alert email, so a future leak costs at most that much.", link: "https://platform.openai.com/settings/organization/limits" },
    ],
    replace: [
      { id: "new", title: "Create a new key with the least access it needs", detail: "Make a project key, and use restricted permissions if the app only calls one or two endpoints.", link: "https://platform.openai.com/api-keys" },
      ENV_REPLACE,
    ],
    note: "OpenAI scans public GitHub for its keys, so a key pushed to a public repository may already be disabled. Delete it anyway.",
  },
  anthropic: {
    name: "Anthropic",
    stop: [
      { id: "revoke", title: "Delete the key", detail: "In the Console, open API keys, find the key by its name and last characters, and delete it.", link: "https://console.anthropic.com/settings/keys" },
    ],
    check: [
      { id: "usage", title: "Look at usage since the leak", detail: "Filter usage by API key and compare with your normal days.", link: "https://console.anthropic.com/settings/usage" },
      { id: "limits", title: "Set a spend limit", detail: "Set a monthly spend limit for the workspace the key belonged to.", link: "https://console.anthropic.com/settings/limits" },
    ],
    replace: [
      { id: "new", title: "Create a new key in a separate workspace", detail: "A workspace per app keeps one leak from reaching the others.", link: "https://console.anthropic.com/settings/keys" },
      ENV_REPLACE,
    ],
  },
  openrouter: {
    name: "OpenRouter",
    stop: [
      { id: "revoke", title: "Delete the key", detail: "Open Keys and delete the key with the same last characters.", link: "https://openrouter.ai/settings/keys" },
    ],
    check: [
      { id: "usage", title: "Look at the activity log", detail: "Check requests and spend since the leak, by key.", link: "https://openrouter.ai/activity" },
    ],
    replace: [
      { id: "new", title: "Create a new key with a credit limit", detail: "OpenRouter lets you set a credit limit per key. Use one.", link: "https://openrouter.ai/settings/keys" },
      ENV_REPLACE,
    ],
  },
  groq: {
    name: "Groq",
    stop: [
      { id: "revoke", title: "Delete the key", detail: "Open API Keys and delete the leaked key.", link: "https://console.groq.com/keys" },
    ],
    check: [
      { id: "usage", title: "Look at usage since the leak", detail: "Compare requests and tokens with your normal days.", link: "https://console.groq.com/dashboard/usage" },
    ],
    replace: [
      { id: "new", title: "Create a new key", detail: "Name it after the app that uses it, so the next leak is easy to trace.", link: "https://console.groq.com/keys" },
      ENV_REPLACE,
    ],
  },
  huggingface: {
    name: "Hugging Face",
    stop: [
      { id: "revoke", title: "Invalidate the token", detail: "Open Access Tokens, find the token and invalidate or delete it.", link: "https://huggingface.co/settings/tokens" },
    ],
    check: [
      { id: "repos", title: "Check your repositories and Spaces", detail: "A write token can push to every model, dataset and Space you own. Look at recent commits on each, and at the Spaces' settings and secrets.", link: "https://huggingface.co/settings/tokens" },
    ],
    replace: [
      { id: "new", title: "Create a fine-grained token", detail: "Give it read access, or write access to only the repositories the app needs.", link: "https://huggingface.co/settings/tokens" },
      ENV_REPLACE,
    ],
  },
  google_api_key: {
    name: "Google API key (Google Cloud, Gemini, Maps or Firebase)",
    stop: [
      { id: "identify", title: "Find which project the key belongs to", detail: "Search for the key in the Credentials page of each of your Google Cloud projects, or in Google AI Studio if it is a Gemini key.", link: "https://console.cloud.google.com/apis/credentials" },
      { id: "revoke", title: "Delete or regenerate the key", detail: "In Credentials, open the key and choose Regenerate key, or delete it. A Gemini key from AI Studio is deleted on the API keys page.", link: "https://aistudio.google.com/app/apikey" },
    ],
    check: [
      { id: "usage", title: "Look at API traffic and billing", detail: "Under APIs & Services > Metrics, filter by credential. Check Billing for charges since the leak.", link: "https://console.cloud.google.com/apis/dashboard" },
    ],
    replace: [
      { id: "restrict", title: "Restrict the new key", detail: "Limit it to the APIs it calls, and to your app's websites, IP addresses or Android/iOS apps.", link: "https://console.cloud.google.com/apis/credentials" },
      ENV_REPLACE,
    ],
    note: "A key in a Firebase web config is meant to be public: Firebase security rules protect the data, not the key. If that is what leaked, check that the key is restricted to the Firebase APIs and that your security rules are not open, instead of rotating it.",
  },
  gcp_service_account: {
    name: "Google Cloud service account key",
    stop: [
      { id: "revoke", title: "Delete the key from the service account", detail: "Open IAM & Admin > Service accounts, open the account named in the JSON file's client_email, then Keys, and delete the key whose ID matches private_key_id.", link: "https://console.cloud.google.com/iam-admin/serviceaccounts" },
    ],
    check: [
      { id: "audit", title: "Read the audit logs for that service account", detail: "In Logs Explorer, filter by the service account's email and look at activity since the leak: new VMs, new keys, IAM changes, storage reads.", link: "https://console.cloud.google.com/logs/query" },
      { id: "billing", title: "Check billing for new resources", detail: "Leaked service accounts are most often used to start crypto-mining machines.", link: "https://console.cloud.google.com/billing" },
    ],
    replace: [
      { id: "keyless", title: "Prefer no key at all", detail: "On Google Cloud, attach the service account to the workload. Elsewhere, use Workload Identity Federation instead of a downloaded JSON key.", link: "https://cloud.google.com/iam/docs/workload-identity-federation" },
      ENV_REPLACE,
    ],
  },
  aws: {
    name: "Amazon Web Services",
    stop: [
      { id: "deactivate", title: "Deactivate the access key", detail: "In IAM, open the user that owns the key ID, then Security credentials, and set the key to Inactive. Delete it once nothing of yours still uses it.", link: "https://console.aws.amazon.com/iam/home#/users" },
    ],
    check: [
      { id: "cloudtrail", title: "Search CloudTrail for the key ID", detail: "In CloudTrail Event history, filter by Access key and paste the key ID (the AKIA… part is not secret). Look for calls you did not make, in every region.", link: "https://console.aws.amazon.com/cloudtrail/home#/events" },
      { id: "resources", title: "Look for new users, keys and machines", detail: "Attackers usually create IAM users or access keys to stay in, and start EC2 instances in regions you never use. Check IAM and EC2 in each region, and Billing.", link: "https://console.aws.amazon.com/billing/home" },
    ],
    replace: [
      { id: "roles", title: "Use a role instead of a long-lived key", detail: "On AWS, give the workload an IAM role. From CI, use OIDC federation. If you must use a key, scope its policy to what the app does.", link: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html" },
      ENV_REPLACE,
    ],
    note: "When AWS finds a key in public, it may attach a quarantine policy to the user and email the account owner. That limits some actions; it does not replace deactivating the key.",
  },
  github: {
    name: "GitHub",
    stop: [
      { id: "revoke", title: "Revoke the token", detail: "Personal access tokens: Settings > Developer settings. Tokens that start with gho_, ghu_ or ghs_ belong to an OAuth or GitHub App: revoke the app's access in Settings > Applications.", link: "https://github.com/settings/tokens" },
    ],
    check: [
      { id: "security-log", title: "Read your security log", detail: "Look for token use, new SSH or deploy keys, new OAuth apps and repository changes since the leak.", link: "https://github.com/settings/security-log" },
      { id: "repos", title: "Check the repositories the token could write to", detail: "Look at recent pushes, new branches, workflow changes and releases.", link: "https://github.com/settings/repositories" },
    ],
    replace: [
      { id: "new", title: "Create a fine-grained token", detail: "Limit it to the repositories and permissions the job needs, with an expiry date.", link: "https://github.com/settings/personal-access-tokens/new" },
      ENV_REPLACE,
    ],
    note: "GitHub revokes some token types it finds in public repositories on its own. Revoke it yourself anyway, then check the security log.",
  },
  gitlab: {
    name: "GitLab",
    stop: [
      { id: "revoke", title: "Revoke the token", detail: "Open Access tokens in your user settings and revoke it. For a project or group token, revoke it in that project's or group's settings.", link: "https://gitlab.com/-/user_settings/personal_access_tokens" },
    ],
    check: [
      { id: "audit", title: "Check recent activity", detail: "Look at your activity and the projects the token could reach for pushes, new tokens and CI changes.", link: "https://gitlab.com/dashboard/activity" },
    ],
    replace: [
      { id: "new", title: "Create a token with fewer scopes and an expiry", detail: "Use a project access token if only one project needs it.", link: "https://gitlab.com/-/user_settings/personal_access_tokens" },
      ENV_REPLACE,
    ],
  },
  npm: {
    name: "npm",
    stop: [
      { id: "revoke", title: "Delete the token", detail: "On npmjs.com, open your account menu > Access Tokens and delete it.", link: "https://docs.npmjs.com/revoking-access-tokens" },
    ],
    check: [
      { id: "versions", title: "Check every package you can publish", detail: "Look for versions you did not publish. A stolen publish token is how most npm supply-chain attacks start. Deprecate and report any you find.", link: "https://docs.npmjs.com/deprecating-and-undeprecating-packages-or-package-versions" },
    ],
    replace: [
      { id: "new", title: "Use a granular token or trusted publishing", detail: "Limit the token to the packages it publishes, or publish from CI with trusted publishing so there is no token to leak.", link: "https://docs.npmjs.com/trusted-publishers" },
      ENV_REPLACE,
    ],
  },
  pypi: {
    name: "PyPI",
    stop: [
      { id: "revoke", title: "Remove the token", detail: "Open Account settings > API tokens and remove it.", link: "https://pypi.org/manage/account/token/" },
    ],
    check: [
      { id: "releases", title: "Check your projects' release history", detail: "Look for releases you did not upload, and yank any you find.", link: "https://pypi.org/manage/projects/" },
    ],
    replace: [
      { id: "new", title: "Use a project-scoped token or trusted publishing", detail: "Trusted publishing from CI needs no token at all.", link: "https://docs.pypi.org/trusted-publishers/" },
      ENV_REPLACE,
    ],
    note: "PyPI is a GitHub secret scanning partner and may already have removed a token pushed to a public repository.",
  },
  slack: {
    name: "Slack",
    stop: [
      { id: "revoke", title: "Revoke the token", detail: "Open the app in Your Apps. Under OAuth & Permissions, revoke tokens, or rotate them if token rotation is on. Reinstall the app to get a new one.", link: "https://api.slack.com/apps" },
    ],
    check: [
      { id: "logs", title: "Check the workspace's access logs", detail: "Workspace owners can see app and integration activity. Look for messages or file reads you did not expect.", link: "https://slack.com/help/articles/360002084807" },
    ],
    replace: [ENV_REPLACE],
  },
  slack_webhook: {
    name: "Slack incoming webhook",
    stop: [
      { id: "revoke", title: "Remove the webhook", detail: "In the app's Incoming Webhooks page, remove the webhook URL and add a new one. Anyone with the old URL can post into the channel.", link: "https://api.slack.com/apps" },
    ],
    check: [
      { id: "channel", title: "Read the channel", detail: "Look for messages the webhook posted that you did not send, such as phishing links.", link: "https://api.slack.com/messaging/webhooks" },
    ],
    replace: [ENV_REPLACE],
  },
  discord_webhook: {
    name: "Discord webhook",
    stop: [
      { id: "revoke", title: "Delete the webhook", detail: "Server Settings > Integrations > Webhooks: delete it and make a new one.", link: "https://support.discord.com/hc/en-us/articles/228383668" },
    ],
    check: [
      { id: "channel", title: "Read the channel", detail: "Look for posts you did not make, especially links.", link: "https://support.discord.com/hc/en-us/articles/228383668" },
    ],
    replace: [ENV_REPLACE],
  },
  discord_bot: {
    name: "Discord bot",
    stop: [
      { id: "revoke", title: "Reset the bot token", detail: "Developer Portal > your application > Bot > Reset Token. The old token stops working at once.", link: "https://discord.com/developers/applications" },
    ],
    check: [
      { id: "audit", title: "Read the audit log of each server the bot is in", detail: "Look for bans, role changes, mass messages or deleted channels.", link: "https://support.discord.com/hc/en-us/articles/360046057772" },
    ],
    replace: [ENV_REPLACE],
  },
  telegram_bot: {
    name: "Telegram bot",
    stop: [
      { id: "revoke", title: "Revoke the token with BotFather", detail: "Message @BotFather, send /revoke, and pick the bot. It gives you a new token.", link: "https://core.telegram.org/bots/features#botfather" },
    ],
    check: [
      { id: "webhook", title: "Check the bot's webhook", detail: "Someone with the token can point the bot's webhook at their own server and read every message sent to it. Set your webhook again after revoking.", link: "https://core.telegram.org/bots/api#setwebhook" },
    ],
    replace: [ENV_REPLACE],
  },
  stripe: {
    name: "Stripe",
    stop: [
      { id: "revoke", title: "Roll the key", detail: "Developers > API keys: roll the secret or restricted key. You can let the old key keep working for a short time while you deploy the new one; after a public leak, expire it now.", link: "https://dashboard.stripe.com/apikeys" },
    ],
    check: [
      { id: "logs", title: "Read the request logs", detail: "Developers > Logs: filter by the old key and look for refunds, payouts, new connected accounts or customer exports.", link: "https://dashboard.stripe.com/logs" },
    ],
    replace: [
      { id: "restricted", title: "Use a restricted key", detail: "Give it only the resources the app touches.", link: "https://docs.stripe.com/keys#limit-access" },
      ENV_REPLACE,
    ],
    note: "A publishable key (pk_live_ or pk_test_) is meant to be in your web page; it can only create tokens. Test-mode keys (sk_test_) cannot move real money, but roll them too.",
  },
  twilio: {
    name: "Twilio",
    stop: [
      { id: "revoke", title: "Delete the API key, or rotate the auth token", detail: "Account > API keys & tokens: delete an API key, or request a secondary auth token, deploy it, then promote it so the old one stops working.", link: "https://console.twilio.com/us1/account/keys-credentials/api-keys" },
    ],
    check: [
      { id: "usage", title: "Look at messaging and call logs", detail: "Leaked Twilio credentials are used to send SMS to premium numbers. Check logs and usage since the leak.", link: "https://console.twilio.com/us1/monitor/logs/sms" },
      { id: "geo", title: "Turn off countries you don't send to", detail: "Messaging and Voice geographic permissions limit what a leaked key can cost.", link: "https://console.twilio.com/us1/develop/sms/settings/geo-permissions" },
    ],
    replace: [ENV_REPLACE],
  },
  sendgrid: {
    name: "SendGrid",
    stop: [
      { id: "revoke", title: "Delete the API key", detail: "Settings > API Keys: delete it.", link: "https://app.sendgrid.com/settings/api_keys" },
    ],
    check: [
      { id: "activity", title: "Check the email activity feed", detail: "Look for mail you did not send. A leaked key is used for spam and phishing under your domain, which hurts its reputation.", link: "https://app.sendgrid.com/email_activity" },
    ],
    replace: [
      { id: "new", title: "Create a key with Mail Send access only", detail: "Restricted access, with only the permission the app uses.", link: "https://app.sendgrid.com/settings/api_keys" },
      ENV_REPLACE,
    ],
  },
  mailgun: {
    name: "Mailgun",
    stop: [
      { id: "revoke", title: "Delete or rotate the key", detail: "API Security: delete the key and create a new one.", link: "https://app.mailgun.com/settings/api_security" },
    ],
    check: [
      { id: "logs", title: "Check the sending logs", detail: "Look for mail you did not send from each of your domains.", link: "https://app.mailgun.com/" },
    ],
    replace: [ENV_REPLACE],
  },
  digitalocean: {
    name: "DigitalOcean",
    stop: [
      { id: "revoke", title: "Delete the token", detail: "API > Tokens: delete it.", link: "https://cloud.digitalocean.com/account/api/tokens" },
    ],
    check: [
      { id: "security", title: "Check the security history and new Droplets", detail: "Look for Droplets, keys and team changes you did not make.", link: "https://cloud.digitalocean.com/account/security" },
    ],
    replace: [
      { id: "new", title: "Create a token with custom scopes and an expiry", detail: "Give it only the scopes the job needs.", link: "https://cloud.digitalocean.com/account/api/tokens" },
      ENV_REPLACE,
    ],
  },
  shopify: {
    name: "Shopify",
    stop: [
      { id: "revoke", title: "Rotate the app's credentials", detail: "For a custom app in the store admin: Settings > Apps and sales channels > Develop apps, open the app and rotate or uninstall it. For a Partner app, rotate the secret in the Partner Dashboard.", link: "https://help.shopify.com/en/manual/apps/app-types/custom-apps" },
    ],
    check: [
      { id: "orders", title: "Check orders, customers and staff changes", detail: "Look for exports, discount codes, staff accounts and theme edits you did not make.", link: "https://help.shopify.com/en/manual/your-account/staff-accounts" },
    ],
    replace: [ENV_REPLACE],
  },
  notion: {
    name: "Notion",
    stop: [
      { id: "revoke", title: "Refresh the integration secret", detail: "My integrations > your integration > Configuration: refresh the secret.", link: "https://www.notion.so/my-integrations" },
    ],
    check: [
      { id: "pages", title: "Check the pages shared with the integration", detail: "The secret can read and edit every page connected to the integration. Remove connections it does not need.", link: "https://www.notion.so/help/add-and-manage-connections-with-the-api" },
    ],
    replace: [ENV_REPLACE],
  },
  linear: {
    name: "Linear",
    stop: [
      { id: "revoke", title: "Revoke the API key", detail: "Settings > Account > Security & access: revoke the personal API key.", link: "https://linear.app/settings/account/security" },
    ],
    check: [
      { id: "audit", title: "Check recent issue and project changes", detail: "Workspace admins can read the audit log.", link: "https://linear.app/settings/security" },
    ],
    replace: [ENV_REPLACE],
  },
  atlassian: {
    name: "Atlassian (Jira, Confluence, Bitbucket)",
    stop: [
      { id: "revoke", title: "Revoke the API token", detail: "Atlassian account > Security > API tokens: revoke it.", link: "https://id.atlassian.com/manage-profile/security/api-tokens" },
    ],
    check: [
      { id: "audit", title: "Check the audit log", detail: "Org admins can see the token's activity in the organization audit log.", link: "https://admin.atlassian.com/" },
    ],
    replace: [
      { id: "new", title: "Create a scoped token with an expiry", detail: "Choose only the products and scopes the job needs.", link: "https://id.atlassian.com/manage-profile/security/api-tokens" },
      ENV_REPLACE,
    ],
  },
  azure_storage: {
    name: "Azure Storage account key",
    stop: [
      { id: "revoke", title: "Rotate the access key", detail: "Storage account > Security + networking > Access keys: rotate the key that leaked. Anything still using it stops working.", link: "https://learn.microsoft.com/azure/storage/common/storage-account-keys-manage" },
    ],
    check: [
      { id: "logs", title: "Check storage logs and the activity log", detail: "Look for reads, deletions and new SAS tokens since the leak. SAS tokens signed with the old key stop working once it is rotated.", link: "https://learn.microsoft.com/azure/storage/blobs/monitor-blob-storage" },
    ],
    replace: [
      { id: "entra", title: "Use Microsoft Entra ID instead of account keys", detail: "Managed identities need no key in the code.", link: "https://learn.microsoft.com/azure/storage/common/authorize-data-access" },
      ENV_REPLACE,
    ],
  },
  supabase: {
    name: "Supabase",
    stop: [
      { id: "revoke", title: "Rotate the secret or service_role key", detail: "Project Settings > API keys. A service_role key skips every Row Level Security rule, so treat it like the database password.", link: "https://supabase.com/docs/guides/api/api-keys" },
    ],
    check: [
      { id: "logs", title: "Check the API and database logs", detail: "Look for reads of whole tables, deletes and new users since the leak.", link: "https://supabase.com/docs/guides/telemetry/logs" },
    ],
    replace: [ENV_REPLACE],
    note: "The anon key and publishable key are meant to be in your web page. They are safe only if Row Level Security is on for every table they can reach.",
  },
  database_url: {
    name: "Database connection string",
    stop: [
      { id: "password", title: "Change the database user's password", detail: "Change it on the database server or in your host's dashboard, then update every app that connects.", link: "https://www.postgresql.org/docs/current/sql-alteruser.html" },
      { id: "network", title: "Close the database to the internet", detail: "Allow connections only from your app's network or IP addresses.", link: "https://owasp.org/www-project-top-ten/" },
    ],
    check: [
      { id: "logs", title: "Look for logins and data you did not expect", detail: "Check connection logs, new users, dropped tables and ransom notes. Leaked open databases are often copied and wiped within hours.", link: "https://www.postgresql.org/docs/current/runtime-config-logging.html" },
    ],
    replace: [ENV_REPLACE],
  },
  private_key: {
    name: "Private key",
    stop: [
      { id: "replace", title: "Stop trusting the key", detail: "Remove its public half from everywhere it is trusted: authorized_keys on servers, GitHub or GitLab SSH keys, deploy keys, and certificates (ask the issuer to revoke a TLS certificate).", link: "https://docs.github.com/authentication/connecting-to-github-with-ssh/reviewing-your-ssh-keys" },
    ],
    check: [
      { id: "logins", title: "Check logins made with it", detail: "On servers, read the SSH auth log. On GitHub, read the security log.", link: "https://github.com/settings/security-log" },
    ],
    replace: [
      { id: "new", title: "Make a new key pair with a passphrase", detail: "ssh-keygen -t ed25519. Keep the private half only on the machine that uses it.", link: "https://docs.github.com/authentication/connecting-to-github-with-ssh/generating-a-new-ssh-key-and-adding-it-to-the-ssh-agent" },
    ],
  },
  jwt: {
    name: "JSON Web Token",
    stop: [
      { id: "expiry", title: "See whether it has expired", detail: "Spillkit read its expiry time. An expired token is harmless unless the service does not check expiry.", link: "https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.4" },
      { id: "revoke", title: "End the session or rotate the signing key", detail: "Log out the session the token belongs to. If the service cannot revoke single tokens, rotate its signing secret, which logs everyone out.", link: "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html" },
    ],
    check: [
      { id: "issuer", title: "Find which service issued it", detail: "Spillkit shows the issuer and role it could read. Check that service's logs for the session.", link: "https://jwt.io/introduction" },
    ],
    replace: [],
  },
  generic: {
    name: "Password or secret in code",
    stop: [
      { id: "rotate", title: "Change it where it is used", detail: "Find the service the value belongs to from its name and the file around it, and change the password or secret there.", link: "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html" },
    ],
    check: [
      { id: "logs", title: "Check that service's logins", detail: "Look for access since the leak.", link: "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html" },
    ],
    replace: [ENV_REPLACE],
  },
};

// Where a value leaked changes what comes first and what else to clean up.
export const EXPOSURES = {
  public_repo: {
    label: "Pushed to a public Git repository or gist",
    urgency: "now",
    why: "Bots watch public pushes and try new keys within minutes. Assume it was copied.",
    extra: [
      { id: "history", title: "Remove it from the Git history", detail: "Deleting the file in a new commit leaves the key in every earlier commit, in forks and in clones. Revoke first, then rewrite history (ask the assistant for the exact commands) and force-push." },
      { id: "github-cache", title: "Ask GitHub to clear cached views", detail: "Pull requests and forks keep old commits. GitHub Support can remove cached views and pull request refs.", link: "https://docs.github.com/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository" },
    ],
  },
  private_repo: {
    label: "Committed to a private repository",
    urgency: "today",
    why: "Everyone with read access, every clone and every CI log has it, and private repositories become public by mistake.",
    extra: [
      { id: "history", title: "Remove it from the Git history", detail: "Revoke first, then rewrite history and force-push, and ask collaborators to re-clone." },
      { id: "access", title: "Review who has access", detail: "List collaborators, deploy keys and integrations of the repository." },
    ],
  },
  chat: {
    label: "Pasted in a chat, ticket, email or AI assistant",
    urgency: "today",
    why: "Messages are kept, searched, indexed, exported and sometimes used to train models. You can't recall every copy.",
    extra: [
      { id: "delete-message", title: "Delete or edit the message", detail: "It doesn't remove copies already made, so rotate the key first." },
    ],
  },
  screen: {
    label: "Shown in a screenshot, stream or video",
    urgency: "now",
    why: "Text in images is read by OCR, and recordings get copied.",
    extra: [
      { id: "take-down", title: "Replace the image or video", detail: "Upload a version with the key blurred, after you rotate it." },
    ],
  },
  logs: {
    label: "Printed in logs or CI output",
    urgency: "today",
    why: "Logs are shipped to other services and kept for months, and CI logs of public projects are public.",
    extra: [
      { id: "purge-logs", title: "Delete the log lines or runs", detail: "Delete the CI run logs and the entries in your logging service, after you rotate the key." },
      { id: "mask", title: "Mark the variable as secret", detail: "CI systems mask secrets they know about. Don't echo environment variables in scripts." },
    ],
  },
  client_bundle: {
    label: "Shipped in a website or app",
    urgency: "now",
    why: "Anyone can open the page source or unpack the app. If the key is not meant to be public, it is public now.",
    extra: [
      { id: "server-side", title: "Move the call to your server", detail: "The browser or app calls your server, and only the server holds the key." },
    ],
  },
  unknown: {
    label: "Not sure where it went",
    urgency: "now",
    why: "If you can't say who saw it, treat it as public.",
    extra: [],
  },
};

export const PHASES = ["stop", "check", "replace"];
