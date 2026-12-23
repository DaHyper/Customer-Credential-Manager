"""Everything that talks to a provider. Each automatic provider has create() and revoke().

create(ctx) returns the secret values to store. Anything needed to undo the work is
saved with ctx.note() BEFORE or right after each step, so a half-finished run can be cleaned up.
revoke(ctx) must be safe to run twice. Buckets are never deleted, only the keys to them.
"""
import base64, datetime, hashlib, hmac, json, os, secrets, time
import urllib.error, urllib.parse, urllib.request

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
PREFIX = os.environ.get("RESOURCE_PREFIX", "cust")   # starts every bucket, SMTP user and key name
SES_FROM_DOMAIN = os.environ.get("SES_FROM_DOMAIN", "")
BOUNDARY_ARN = os.environ.get("BOUNDARY_ARN", "")
IAM_PATH = "/customer-setup/"

iam = boto3.client("iam")
s3 = boto3.client("s3", region_name=REGION)


class ProviderError(Exception):
    """Message is shown to staff and written to the event log, so never put a secret in it."""


class Ctx:
    def __init__(self, customer, settings, refs, note):
        self.slug = customer["slug"]
        self.name = customer["name"]
        self.url = customer["url"]
        self.install = customer["install"]
        self.settings = settings
        self.refs = refs
        self._note = note

    def note(self, **kw):
        self.refs.update(kw)
        self._note(self.refs)

    @property
    def label(self):
        return f"{self.name} ({self.url})"[:60]


def short(slug, n):
    """Trim to n characters without letting two long names collide."""
    if len(slug) <= n:
        return slug
    return slug[: n - 7].rstrip("-") + "-" + hashlib.sha256(slug.encode()).hexdigest()[:6]


def http(method, url, headers=None, body=None, form=None, ok404=False, who="provider"):
    headers = dict(headers or {})
    headers.setdefault("User-Agent", "customer-setup/1.0")
    headers.setdefault("Accept", "application/json")
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        if ok404 and e.code == 404:
            return {}
        raise ProviderError(f"{who} returned {e.code}: {_reason(e.read())}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ProviderError(
            f"{who} did not answer ({type(e).__name__}). If this was a create, check their console "
            "for a leftover key before trying again.") from None
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except ValueError:
        raise ProviderError(f"{who} sent a reply that was not JSON") from None


def _reason(raw):
    try:
        d = json.loads(raw)
    except ValueError:
        return "no details"
    for path in (("error", "message"), ("data", "error"), ("message",), ("error",), ("detail",)):
        v = d
        for p in path:
            v = v.get(p) if isinstance(v, dict) else None
        if isinstance(v, str):
            return v[:200]
    return "no details"


def in_days(n):
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=n)).strftime("%Y-%m-%d")


# ---------- email ----------

class Smtp2go:
    API = "https://api.smtp2go.com/v3"

    def _call(self, ctx, path, body):
        d = http("POST", self.API + path, {"X-Smtp2go-Api-Key": ctx.settings["smtp2go"]["api_key"]},
                 body, who="SMTP2GO")
        err = (d.get("data") or {}).get("error")
        if err:
            raise ProviderError(f"SMTP2GO: {str(err)[:200]}")
        return d

    def create(self, ctx):
        user = f"{PREFIX}-{short(ctx.slug, 60)}"
        password = secrets.token_urlsafe(24) + "aZ7-"
        self._call(ctx, "/users/smtp/add",
                   {"username": user, "email_password": password, "description": ctx.label})
        ctx.note(username=user)   # only after success: a name clash must not let revoke delete someone else's user
        return {"host": "mail.smtp2go.com", "port": "587", "username": user, "password": password}

    def revoke(self, ctx):
        user = ctx.refs.get("username")
        if user:
            self._call(ctx, "/users/smtp/remove", {"username": user})


def ses_smtp_password(secret_key, region):
    sig = ("AWS4" + secret_key).encode()
    for part in ("11111111", region, "ses", "aws4_request", "SendRawEmail"):
        sig = hmac.new(sig, part.encode(), hashlib.sha256).digest()
    return base64.b64encode(b"\x04" + sig).decode()


# ---------- AWS users (SES, S3, Bedrock) ----------

def _missing(e):
    return e.response["Error"]["Code"] == "NoSuchEntity"


def aws_user_create(ctx, kind, statements):
    user = f"{short(ctx.slug, 45)}-{kind}"
    ctx.note(iam_user=user)
    iam.create_user(UserName=user, Path=IAM_PATH, PermissionsBoundary=BOUNDARY_ARN,
                    Tags=[{"Key": "customer", "Value": ctx.slug}])
    iam.put_user_policy(UserName=user, PolicyName="access", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return user


def aws_user_delete(ctx):
    user = ctx.refs.get("iam_user")
    if not user:
        return
    try:
        for k in iam.list_access_keys(UserName=user)["AccessKeyMetadata"]:
            iam.delete_access_key(UserName=user, AccessKeyId=k["AccessKeyId"])
        for c in iam.list_service_specific_credentials(UserName=user)["ServiceSpecificCredentials"]:
            iam.delete_service_specific_credential(
                UserName=user, ServiceSpecificCredentialId=c["ServiceSpecificCredentialId"])
        for p in iam.list_user_policies(UserName=user)["PolicyNames"]:
            iam.delete_user_policy(UserName=user, PolicyName=p)
        iam.delete_user(UserName=user)
    except ClientError as e:
        if not _missing(e):
            raise


class Ses:
    def create(self, ctx):
        user = aws_user_create(ctx, "ses", [{
            "Effect": "Allow", "Action": ["ses:SendRawEmail", "ses:SendEmail"], "Resource": "*",
            "Condition": {"StringLike": {"ses:FromAddress": f"*@{SES_FROM_DOMAIN}"}}}])
        k = iam.create_access_key(UserName=user)["AccessKey"]
        return {"host": f"email-smtp.{REGION}.amazonaws.com", "port": "587",
                "username": k["AccessKeyId"], "password": ses_smtp_password(k["SecretAccessKey"], REGION),
                "from_domain": SES_FROM_DOMAIN}

    def revoke(self, ctx):
        aws_user_delete(ctx)


# ---------- storage ----------

def bucket_name(ctx):
    """Reuse the customer's earlier bucket if there is one, so a new key still reaches the old backups."""
    if not ctx.refs.get("bucket"):
        ctx.note(bucket=f"{PREFIX}-{short(ctx.slug, 36)}-{secrets.token_hex(3)}")
    return ctx.refs["bucket"]


class Backblaze:
    CAPS = ["listBuckets", "readBuckets", "listFiles", "readFiles", "writeFiles", "deleteFiles"]

    def _auth(self, ctx):
        c = ctx.settings["backblaze"]
        basic = base64.b64encode(f"{c['key_id']}:{c['application_key']}".encode()).decode()
        d = http("GET", "https://api.backblazeb2.com/b2api/v3/b2_authorize_account",
                 {"Authorization": "Basic " + basic}, who="Backblaze")
        st = d["apiInfo"]["storageApi"]

        def call(op, body):
            return http("POST", f"{st['apiUrl']}/b2api/v3/{op}",
                        {"Authorization": d["authorizationToken"]}, body, who="Backblaze")
        return d["accountId"], st["s3ApiUrl"], call

    def create(self, ctx):
        account, endpoint, call = self._auth(ctx)
        name = bucket_name(ctx)
        found = call("b2_list_buckets", {"accountId": account, "bucketName": name})["buckets"]
        b = found[0] if found else call("b2_create_bucket", {
            "accountId": account, "bucketName": name, "bucketType": "allPrivate",
            "defaultServerSideEncryption": {"mode": "SSE-B2", "algorithm": "AES256"}})
        k = call("b2_create_key", {"accountId": account, "capabilities": self.CAPS,
                                   "keyName": f"{PREFIX}-{short(ctx.slug, 80)}", "bucketId": b["bucketId"]})
        ctx.note(key_id=k["applicationKeyId"])
        return {"endpoint": endpoint, "region": endpoint.split("//s3.")[-1].split(".")[0],
                "bucket": name, "access_key_id": k["applicationKeyId"],
                "secret_access_key": k["applicationKey"]}

    def revoke(self, ctx):
        kid = ctx.refs.get("key_id")
        if not kid:
            return
        _, _, call = self._auth(ctx)
        try:
            call("b2_delete_key", {"applicationKeyId": kid})
        except ProviderError as e:
            if "returned 400" not in str(e) or "not" not in str(e).lower():
                raise


class S3:
    def create(self, ctx):
        name = bucket_name(ctx)
        args = {} if REGION == "us-east-1" else {
            "CreateBucketConfiguration": {"LocationConstraint": REGION}}
        try:
            s3.create_bucket(Bucket=name, **args)
        except ClientError as e:
            if e.response["Error"]["Code"] != "BucketAlreadyOwnedByYou":
                raise
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
        arn = f"arn:aws:s3:::{name}"
        user = aws_user_create(ctx, "s3", [
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation",
                                           "s3:ListBucketMultipartUploads"], "Resource": arn},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject",
                                           "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"],
             "Resource": arn + "/*"}])
        k = iam.create_access_key(UserName=user)["AccessKey"]
        return {"endpoint": f"https://s3.{REGION}.amazonaws.com", "region": REGION, "bucket": name,
                "access_key_id": k["AccessKeyId"], "secret_access_key": k["SecretAccessKey"]}

    def revoke(self, ctx):
        aws_user_delete(ctx)


# ---------- inference ----------

class Bedrock:
    DAYS = 365

    def create(self, ctx):
        user = aws_user_create(ctx, "bedrock", [{
            "Effect": "Allow", "Resource": "*",
            "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream",
                       "bedrock:ListFoundationModels", "bedrock:ListInferenceProfiles",
                       "bedrock:CallWithBearerToken"]}])
        c = iam.create_service_specific_credential(
            UserName=user, ServiceName="bedrock.amazonaws.com",
            CredentialAgeDays=self.DAYS)["ServiceSpecificCredential"]
        ctx.note(expires=in_days(self.DAYS))
        return {"api_key": c["ServiceApiKeyValue"], "region": REGION}

    def revoke(self, ctx):
        aws_user_delete(ctx)


def google_subject_token(audience, creds, region):
    """A signed 'who am I' request that Google replays to AWS. No Google key is stored anywhere."""
    url = f"https://sts.{region}.amazonaws.com?Action=GetCallerIdentity&Version=2011-06-15"
    req = AWSRequest(method="POST", url=url, headers={
        "Host": f"sts.{region}.amazonaws.com", "x-goog-cloud-target-resource": audience})
    SigV4Auth(creds, "sts", region).add_auth(req)
    return urllib.parse.quote(json.dumps({
        "url": url, "method": "POST",
        "headers": [{"key": k, "value": v} for k, v in req.headers.items()]}))


class Gemini:
    SERVICE = "generativelanguage.googleapis.com"
    IAM = "https://iam.googleapis.com/v1"
    KEYS = "https://apikeys.googleapis.com/v2"

    def _auth(self, ctx):
        g = ctx.settings["gemini"]
        aud = (f"//iam.googleapis.com/projects/{g['project_number']}/locations/global/"
               f"workloadIdentityPools/{g.get('pool') or 'customer-setup'}/providers/{g.get('provider') or 'aws'}")
        creds = boto3.Session().get_credentials().get_frozen_credentials()
        scope = "https://www.googleapis.com/auth/cloud-platform"
        t = http("POST", "https://sts.googleapis.com/v1/token", who="Google sign-in", form={
            "audience": aud, "scope": scope,
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "subject_token_type": "urn:ietf:params:aws:token-type:aws4_request",
            "subject_token": google_subject_token(aud, creds, REGION)})
        t = http("POST", "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
                 f"{g['service_account']}:generateAccessToken",
                 {"Authorization": "Bearer " + t["access_token"]}, {"scope": [scope]}, who="Google sign-in")
        return g, {"Authorization": "Bearer " + t["accessToken"]}

    def _wait(self, op, h):
        for _ in range(30):
            if op.get("done"):
                if op.get("error"):
                    raise ProviderError(f"Google: {str(op['error'].get('message', 'failed'))[:200]}")
                return op.get("response", {})
            time.sleep(2)
            op = http("GET", f"{self.KEYS}/{op['name']}", h, who="Google")
        raise ProviderError("Google took too long to create the key")

    def create(self, ctx):
        ips = [i for i in ctx.settings["gemini"].get("allowed_ips", []) if i]
        if ctx.install == "fixed" and not ips:
            raise ProviderError("Fixed-location customers need your server IP ranges: fill in gemini.allowed_ips "
                                "in the settings secret")
        g, h = self._auth(ctx)
        account = "c-" + short(ctx.slug, 28)
        email = f"{account}@{g['project_id']}.iam.gserviceaccount.com"
        http("POST", f"{self.IAM}/projects/{g['project_id']}/serviceAccounts", h,
             {"accountId": account, "serviceAccount": {"displayName": ctx.label}}, who="Google")
        ctx.note(service_account=email)
        body = {"displayName": ctx.label, "serviceAccountEmail": email,
                "restrictions": {"apiTargets": [{"service": self.SERVICE}]}}
        for attempt in range(6):   # a new service account takes a few seconds to become visible
            try:
                op = http("POST", f"{self.KEYS}/projects/{g['project_id']}/locations/global/keys",
                          h, body, who="Google")
                break
            except ProviderError as e:
                if attempt == 5 or not any(c in str(e) for c in ("returned 400", "returned 404")):
                    raise
                time.sleep(5)
        key = self._wait(op, h)
        ctx.note(key_name=key["name"])
        if ctx.install == "fixed":
            body = {"restrictions": {"apiTargets": [{"service": self.SERVICE}],
                                     "serverKeyRestrictions": {"allowedIps": ips}}}
            self._wait(http("PATCH", f"{self.KEYS}/{key['name']}?updateMask=restrictions", h, body,
                            who="Google"), h)
        value = http("GET", f"{self.KEYS}/{key['name']}/keyString", h, who="Google")["keyString"]
        return {"api_key": value, "ip_restriction": ", ".join(ips) if ctx.install == "fixed" else "none"}

    def revoke(self, ctx):
        if not (ctx.refs.get("key_name") or ctx.refs.get("service_account")):
            return
        g, h = self._auth(ctx)
        if ctx.refs.get("key_name"):
            http("DELETE", f"{self.KEYS}/{ctx.refs['key_name']}", h, ok404=True, who="Google")
        if ctx.refs.get("service_account"):
            http("DELETE", f"{self.IAM}/projects/{g['project_id']}/serviceAccounts/"
                 f"{ctx.refs['service_account']}", h, ok404=True, who="Google")


class OpenRouter:
    API = "https://openrouter.ai/api/v1/keys"

    def _h(self, ctx):
        return {"Authorization": "Bearer " + ctx.settings["openrouter"]["management_key"]}

    def create(self, ctx):
        limit = ctx.settings["openrouter"].get("monthly_limit_usd")
        body = {"name": ctx.label}
        if limit:
            body.update(limit=float(limit), limit_reset="monthly")
        d = http("POST", self.API, self._h(ctx), body, who="OpenRouter")
        ctx.note(key_hash=d["data"]["hash"])
        return {"api_key": d["key"], "monthly_limit_usd": str(limit or "none")}

    def revoke(self, ctx):
        if ctx.refs.get("key_hash"):
            http("DELETE", f"{self.API}/{ctx.refs['key_hash']}", self._h(ctx), ok404=True, who="OpenRouter")


class OpenAI:
    API = "https://api.openai.com/v1/organization/projects"

    def _h(self, ctx):
        return {"Authorization": "Bearer " + ctx.settings["openai"]["admin_key"]}

    def create(self, ctx):
        p = http("POST", self.API, self._h(ctx), {"name": ctx.label}, who="OpenAI")
        ctx.note(project_id=p["id"])
        a = http("POST", f"{self.API}/{p['id']}/service_accounts", self._h(ctx),
                 {"name": "app"}, who="OpenAI")
        ctx.note(service_account_id=a["id"])
        return {"api_key": a["api_key"]["value"], "project_id": p["id"]}

    def revoke(self, ctx):
        pid, sid = ctx.refs.get("project_id"), ctx.refs.get("service_account_id")
        if pid and sid:
            http("DELETE", f"{self.API}/{pid}/service_accounts/{sid}", self._h(ctx), ok404=True, who="OpenAI")
        if pid:
            http("POST", f"{self.API}/{pid}/archive", self._h(ctx), {}, ok404=True, who="OpenAI")


class XAI:
    API = "https://management-api.x.ai/auth"

    def _h(self, ctx):
        return {"Authorization": "Bearer " + ctx.settings["xai"]["management_key"]}

    def create(self, ctx):
        d = http("POST", f"{self.API}/teams/{ctx.settings['xai']['team_id']}/api-keys", self._h(ctx),
                 {"name": ctx.label, "acls": ["api-key:model:*", "api-key:endpoint:*"]}, who="xAI")
        ctx.note(key_id=d["apiKeyId"])
        return {"api_key": d["apiKey"]}

    def revoke(self, ctx):
        if ctx.refs.get("key_id"):
            http("DELETE", f"{self.API}/api-keys/{ctx.refs['key_id']}", self._h(ctx), ok404=True, who="xAI")


class Fireworks:
    def _call(self, ctx, suffix, body, **kw):
        f = ctx.settings["fireworks"]
        return http("POST", f"https://api.fireworks.ai/v1/accounts/{f['account_id']}/users/{f['user_id']}/{suffix}",
                    {"Authorization": "Bearer " + f["api_key"]}, body, who="Fireworks", **kw)

    def create(self, ctx):
        d = self._call(ctx, "apiKeys", {"apiKey": {"displayName": ctx.label}})
        ctx.note(key_id=d["keyId"], expires=str(d.get("expireTime") or in_days(365))[:10])
        return {"api_key": d["key"]}

    def revoke(self, ctx):
        if ctx.refs.get("key_id"):
            self._call(ctx, "apiKeys:delete", {"keyId": ctx.refs["key_id"]}, ok404=True)


# ---------- catalog ----------
# needs: settings that must be filled in before the button works.

AUTO = {
    "smtp2go": dict(label="SMTP2GO", group="email", tag="primary", impl=Smtp2go(), needs=["smtp2go.api_key"]),
    "ses": dict(label="Amazon SES", group="email", tag="test", impl=Ses(), needs=["env.SES_FROM_DOMAIN"]),
    "backblaze": dict(label="Backblaze B2", group="storage", tag="primary", impl=Backblaze(),
                      needs=["backblaze.key_id", "backblaze.application_key"]),
    "s3": dict(label="Amazon S3", group="storage", tag="test", impl=S3(), needs=[]),
    "gemini": dict(label="Gemini", group="inference", impl=Gemini(),
                   needs=["gemini.project_id", "gemini.project_number", "gemini.service_account"]),
    "bedrock": dict(label="AWS Bedrock", group="inference", impl=Bedrock(), needs=[]),
    "openrouter": dict(label="OpenRouter", group="inference", impl=OpenRouter(),
                       needs=["openrouter.management_key"]),
    "openai": dict(label="OpenAI", group="inference", impl=OpenAI(), needs=["openai.admin_key"]),
    "xai": dict(label="Grok (xAI)", group="inference", impl=XAI(), needs=["xai.management_key", "xai.team_id"]),
    "fireworks": dict(label="Fireworks AI", group="inference", impl=Fireworks(),
                      needs=["fireworks.api_key", "fireworks.account_id", "fireworks.user_id"]),
}

MANUAL = {
    "google_sso": dict(label="Google sign-in (OIDC)", group="signin", fields=["client_id", "client_secret"],
                       link="https://console.cloud.google.com/auth/clients"),
    "groq": dict(label="Groq", link="https://console.groq.com/keys"),
    "anthropic": dict(label="Anthropic", link="https://platform.claude.com/settings/keys"),
    "tavily": dict(label="Tavily", link="https://app.tavily.com/home"),
    "nvidia": dict(label="NVIDIA NIM", link="https://build.nvidia.com/settings/api-keys"),
    "nebius": dict(label="Nebius Token Factory", link="https://tokenfactory.nebius.com/"),
    "meta": dict(label="Meta", link="https://llama.developer.meta.com/"),
    "infomaniak": dict(label="Infomaniak",
                       link="https://manager.infomaniak.com/",
                       hint="Base URL: https://api.infomaniak.com/2/ai/YOUR_PRODUCT_ID/openai/v1"),
    "huggingface": dict(label="Hugging Face", link="https://huggingface.co/settings/tokens"),
}
for _m in MANUAL.values():
    _m.setdefault("group", "manual")
    _m.setdefault("fields", ["api_key"])


def missing(provider, settings):
    out = []
    for need in AUTO[provider]["needs"]:
        section, key = need.split(".")
        value = os.environ.get(key) if section == "env" else (settings.get(section) or {}).get(key)
        if not value:
            out.append("SesFromDomain (stack setting)" if section == "env" else need)
    return out


def catalog(settings):
    out = [dict(id=k, label=v["label"], group=v["group"], tag=v.get("tag", ""), auto=True,
                missing=missing(k, settings)) for k, v in AUTO.items()]
    out += [dict(id=k, label=v["label"], group=v["group"], auto=False, link=v["link"],
                 hint=v.get("hint", ""), fields=v["fields"]) for k, v in MANUAL.items()]
    return out
