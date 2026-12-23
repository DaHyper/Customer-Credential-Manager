# Customer Credential Manager

Self-hosted AWS Lambda app for creating, storing and revoking per-customer credentials: SMTP, backup storage and AI provider API keys. Google Workspace sign-in, full event log and Save in 1Password.

| | Created for you | Pasted in by hand |
|---|---|---|
| Email | SMTP2GO, Amazon SES | |
| Storage | Backblaze B2, Amazon S3 | |
| AI providers | Gemini, Bedrock, OpenRouter, OpenAI, xAI, Fireworks | Groq, Anthropic, Tavily, NVIDIA, Nebius, Meta, Infomaniak, Hugging Face |
| Sign-in | | Google OIDC client |

**Status:** tested against simulated AWS and faked provider replies only. Try it with a test customer before relying on it.

## 1. Deploy

Use AWS CloudShell, or any machine with the AWS CLI and admin access. Pick one:

**You already have a site using Cognito and Google Workspace** (deploy in that site's region):

    EXISTING_FN=<that site's Lambda name> ./deploy.sh

It copies that site's allowed emails and Google connection, without changing it.

**Starting fresh:** in Google Admin, start step 2 below and download the IdP metadata file on its first screens, then:

    METADATA_FILE=GoogleIDPMetadata.xml ALLOWED_EMAILS=a@example.com,b@example.com ./deploy.sh

Both show the account, region and emails, then ask before deploying. `SITE_NAME="Your name"` changes the page title. `RESOURCE_PREFIX=abc` changes what new bucket and user names start with; choose it now, because changing it later cuts off S3 access for existing customers.

Pass the same options on every later deploy. Any you leave out go back to the default.

To turn on SES, add `SES_FROM_DOMAIN=yourdomain.com`. The domain must be verified in SES, and SES must be out of sandbox mode to email unverified addresses. Leaving it out of a later deploy turns SES off.

## 2. Add the Google launcher tile (needed before anyone can sign in)

Google Admin > Apps > Web and mobile apps > Add app > Add custom SAML app. Use the values deploy.sh printed:

| Google field | Output |
|---|---|
| ACS URL | GoogleAcsUrl |
| Entity ID | GoogleEntityId |
| Start URL | GoogleStartUrl |

Set Name ID to primary email. Under attributes, map Primary email to the name deploy.sh printed as "SAML email attribute". If Google offers a choice of certificate, use the one from the metadata you deployed with. Then turn the app on for your staff.

The site gets its own Cognito pool because Google does not allow two apps with the same Entity ID.

## 3. Add admin keys

AWS console > Secrets Manager > the secret named in `SettingsSecret` > Retrieve > Edit. Fill in only what you want to use. Blank ones show as "Not set up yet". Changes take about a minute.

| Setting | What it needs |
|---|---|
| smtp2go | API key allowed to use the SMTP Users endpoints |
| backblaze | Account-wide key with listBuckets, writeBuckets, writeKeys, deleteKeys, plus listBuckets, readBuckets, listFiles, readFiles, writeFiles, deleteFiles (a key can only hand out what it has) |
| openrouter | Management key. `monthly_limit_usd` is the cap per customer key; 0 means no cap |
| openai | Admin key |
| xai | Management key and team ID |
| fireworks | API key, account ID, and the user or service account that will own the keys |
| gemini | Run `gemini-setup.sh` in Google Cloud Shell; it prints the values. Put your server IP ranges in `allowed_ips`, like `["203.0.113.0/24"]` |

Bedrock and S3 need no key.

## 4. Try it

Add a test customer, create each item, check it works, then revoke it.

## Save in 1Password

Press **Show** on any credential. If the 1Password browser extension is running, 1Password's own button appears; clicking it opens their save window. Without the extension, the Copy buttons still work.

- Each one is saved as a Login: the secret is the password, its ID is the username, and host, port, bucket and so on go in the notes. 1Password only offers its API key type to partners.
- 1Password's npm page says sites must be approved before the button works, but its current web guide does not mention this. If the button never appears with the extension running, email support+partnerships@1password.com with your site's address.
- 1Password may suggest filling these on this site, because it links a saved Login to the page it came from. You can remove the website from the item.
- The event log records the click. 1Password does not report whether the save was finished.

## Good to know

- **Event log:** sign-ins, denied accounts, creates, saves, shows, 1Password clicks, revokes and failures are in the Event log page and in CloudWatch (kept 1 year there; no expiry in the table). Requests without a valid login are in the API access log only. If an event cannot be written, the action does not start.
- **Customer credentials** are encrypted in SSM Parameter Store under `/<stack>/customers/`. Not in the database or logs.
- **Revoke** never deletes a bucket. A new key goes back to the same bucket.
- **Expiry:** Bedrock and Fireworks keys last one year. The date shows on the customer page; there is no reminder.
- **Sender domains:** SMTP2GO still needs the customer's sender domain verified in its console.
- **Anyone on the allowed list can see and revoke every customer's keys.** There are no separate roles.
- **Change who has access:** `ALLOWED_EMAILS=a@x,b@x EXISTING_FN=... ./deploy.sh`

Tests: `pip install pytest boto3 'moto[all]' google-auth && pytest -q`

## License

MIT. `src/op-save-button.js` is [@1password/save-button](https://www.npmjs.com/package/@1password/save-button) 1.3.0, also MIT. Not affiliated with 1Password or any provider listed here.
