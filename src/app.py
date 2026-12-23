"""Customer Credential Manager. API Gateway checks the Cognito login,
this function checks the email allowlist, then does the work.

Slow provider calls run in a second, background invocation of this same function, because
API Gateway gives up after 30 seconds. The page polls until the job finishes.
"""
import base64, datetime, html, json, os, re, secrets, time, uuid
from decimal import Decimal
from pathlib import Path

import boto3
from boto3.dynamodb.conditions import Attr, Key
from botocore.exceptions import ClientError

import providers
from providers import AUTO, MANUAL, Ctx, ProviderError

ALLOWED = {e.strip().lower() for e in os.environ["ALLOWED_EMAILS"].split(",") if e.strip()}
DOMAIN = os.environ.get("COGNITO_DOMAIN", "").rstrip("/")
CLIENT_ID = os.environ.get("CLIENT_ID", "")
IDP = os.environ.get("IDP_NAME", "GoogleWorkspace")
SITE_NAME = os.environ.get("SITE_NAME") or "Customer Credential Manager"
SETTINGS_SECRET = os.environ["SETTINGS_SECRET"]
VAULT = os.environ.get("VAULT_PATH", "/customer-setup/customers")
STALE = 300   # a job older than this has died; must be longer than the function timeout

ddb = boto3.resource("dynamodb")
data = ddb.Table(os.environ["DATA_TABLE"])
events = ddb.Table(os.environ["AUDIT_TABLE"])
ssm = boto3.client("ssm")
sm = boto3.client("secretsmanager")
lam = boto3.client("lambda")

HERE = Path(__file__).parent
PAGE = (HERE / "index.html").read_text(encoding="utf-8")
OP_BUTTON = (HERE / "op-save-button.js").read_text(encoding="utf-8")   # 1Password's own file, unmodified
URL_RE = re.compile(r"^(?=.{4,80}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$")
SLUG_RE = re.compile(r"^[a-z0-9-]{3,80}$")
_settings = (0, {})


class Bad(Exception):
    def __init__(self, message, code=400):
        super().__init__(message)
        self.code = code


def plain(o):
    if isinstance(o, Decimal):
        return int(o) if o == int(o) else float(o)
    raise TypeError(type(o))


def resp(code, body, ctype="application/json", extra=None):
    headers = {"Content-Type": ctype, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
               "Referrer-Policy": "no-referrer", "Strict-Transport-Security": "max-age=31536000"}
    headers.update(extra or {})
    return {"statusCode": code, "headers": headers,
            "body": body if isinstance(body, str) else json.dumps(body, default=plain)}


def page():
    nonce = secrets.token_urlsafe(16)
    out = PAGE
    for k, v in {"__DOMAIN__": DOMAIN, "__CLIENT_ID__": CLIENT_ID, "__IDP__": IDP, "__NONCE__": nonce,
                 "__SITE_NAME__": html.escape(SITE_NAME)}.items():
        out = out.replace(k, v)
    # The 1Password button styles itself inline, so inline styles are allowed. Scripts still need the nonce.
    csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
           f"connect-src 'self' {DOMAIN}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    return resp(200, out, "text/html; charset=utf-8", {"Content-Security-Policy": csp})


# ---------- event log ----------

def now():
    return datetime.datetime.now(datetime.timezone.utc)


def audit(user, event, outcome="ok", customer="", provider="", detail="", ip=""):
    """Saved to the events table and CloudWatch. If the save fails the caller stops, so nothing
    happens without a record. Never pass a secret in here."""
    t = now()
    row = {"month": t.strftime("%Y-%m"), "at": f"{t.isoformat(timespec='milliseconds')}#{uuid.uuid4().hex[:8]}",
           "user": user, "event": event, "outcome": outcome, "customer": customer,
           "provider": provider, "detail": str(detail)[:400], "ip": ip}
    print(json.dumps({"audit": row}))
    events.put_item(Item=row, ConditionExpression="attribute_not_exists(#m)",
                    ExpressionAttributeNames={"#m": "month"})


def list_events(slug, limit=200):
    out, t = [], now().replace(day=1)
    for _ in range(12):
        args = {"KeyConditionExpression": Key("month").eq(t.strftime("%Y-%m")), "ScanIndexForward": False}
        if slug:
            args["FilterExpression"] = Attr("customer").eq(slug)
        while True:
            r = events.query(**args)
            out += r["Items"]
            if len(out) >= limit or "LastEvaluatedKey" not in r:
                break
            args["ExclusiveStartKey"] = r["LastEvaluatedKey"]
        if len(out) >= limit:
            break
        t = (t - datetime.timedelta(days=1)).replace(day=1)
    return out[:limit]


# ---------- storage ----------

def settings():
    global _settings
    if time.time() - _settings[0] > 60:
        raw = sm.get_secret_value(SecretId=SETTINGS_SECRET)["SecretString"]
        try:
            _settings = (time.time(), json.loads(raw))
        except ValueError:
            raise Bad("The settings secret is not valid JSON. Check for a missing comma or quote.", 500) from None
    return _settings[1]


def customers():
    out, args = [], {"KeyConditionExpression": Key("pk").eq("CUSTOMERS")}
    while True:
        r = data.query(**args)
        out += r["Items"]
        if "LastEvaluatedKey" not in r:
            return out
        args["ExclusiveStartKey"] = r["LastEvaluatedKey"]


def customer(slug):
    if not isinstance(slug, str) or not SLUG_RE.match(slug):
        raise Bad("unknown customer", 404)
    c = data.get_item(Key={"pk": "CUSTOMERS", "sk": slug}, ConsistentRead=True).get("Item")
    if not c:
        raise Bad("unknown customer", 404)
    return c


def items(slug):
    return data.query(KeyConditionExpression=Key("pk").eq("C#" + slug), ConsistentRead=True)["Items"]


def item(slug, provider):
    return data.get_item(Key={"pk": "C#" + slug, "sk": provider}, ConsistentRead=True).get("Item") or {}


def view(slug):
    out = []
    for i in items(slug):
        status = i["status"]
        if status in ("creating", "revoking") and i["started"] < time.time() - STALE:
            status = "failed"
            i["error"] = "The job stopped partway. Clean up, then try again."
        refs = i.get("refs", {})
        out.append({"provider": i["sk"], "status": status, "error": i.get("error", ""),
                    "by": i.get("by", ""), "at": i.get("updated", ""),
                    "bucket": refs.get("bucket", ""), "expires": refs.get("expires", "")})
    return out


def vault_name(slug, provider):
    return f"{VAULT}/{slug}/{provider}"


def vault_delete(slug, provider):
    try:
        ssm.delete_parameter(Name=vault_name(slug, provider))
    except ClientError as e:
        if e.response["Error"]["Code"] != "ParameterNotFound":
            raise


def claim(slug, provider, status, user, allowed_from):
    """Take the lock on one customer+provider, so a double click cannot create two keys."""
    job = uuid.uuid4().hex
    cond = Attr("status").is_in(allowed_from) | (
        Attr("status").is_in(["creating", "revoking"]) & Attr("started").lt(int(time.time()) - STALE))
    if "none" in allowed_from:
        cond = Attr("pk").not_exists() | cond
    try:
        data.update_item(
            Key={"pk": "C#" + slug, "sk": provider}, ConditionExpression=cond,
            UpdateExpression="SET #s=:s, job=:j, started=:t, #b=:b, updated=:u REMOVE #e",
            ExpressionAttributeNames={"#s": "status", "#b": "by", "#e": "error"},
            ExpressionAttributeValues={":s": status, ":j": job, ":t": int(time.time()), ":b": user,
                                       ":u": now().isoformat(timespec="seconds")})
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            raise Bad("Already done or in progress. Refresh to see its current state.", 409) from None
        raise
    return job


def update(slug, provider, job, **fields):
    names = {f"#{k}": k for k in fields}
    data.update_item(
        Key={"pk": "C#" + slug, "sk": provider}, ConditionExpression=Attr("job").eq(job),
        UpdateExpression="SET " + ", ".join(f"#{k}=:{k}" for k in fields),
        ExpressionAttributeNames=names, ExpressionAttributeValues={f":{k}": v for k, v in fields.items()})


# ---------- background job ----------

STICKY = ("bucket",)   # kept after revoke, so a new key goes back to the same bucket


def run_job(j):
    slug, provider, job, user, op = j["slug"], j["provider"], j["id"], j["user"], j["op"]
    c, impl = customer(slug), AUTO[provider]["impl"]
    current = item(slug, provider)
    if current.get("job") != job:
        return
    refs = dict(current.get("refs", {}))
    ctx = Ctx({**c, "slug": slug}, settings(), refs,
              lambda r: update(slug, provider, job, refs=dict(r)))

    def undo():
        impl.revoke(ctx)
        kept = {k: v for k, v in refs.items() if k in STICKY}
        refs.clear()
        ctx.note(**kept)
        vault_delete(slug, provider)

    try:
        if any(k not in STICKY for k in refs):
            undo()   # leftovers from an earlier failed run, or this is the revoke itself
        if op == "create":
            values = impl.create(ctx)
            ssm.put_parameter(Name=vault_name(slug, provider), Value=json.dumps(values),
                              Type="SecureString", Overwrite=True)
        else:
            vault_delete(slug, provider)
        update(slug, provider, job, status="active" if op == "create" else "revoked",
               updated=now().isoformat(timespec="seconds"))
        audit(user, op, "ok", slug, provider)
    except Exception as e:
        if isinstance(e, ProviderError):
            why = str(e)
        elif isinstance(e, ClientError):
            err = e.response["Error"]
            why = f"AWS {e.operation_name}: {err['Code']}"
            print(json.dumps({"aws_error": err.get("Message", "")}))
        else:
            why = f"Unexpected {type(e).__name__}"
        try:
            update(slug, provider, job, status="failed", error=why[:300],
                   updated=now().isoformat(timespec="seconds"))
        finally:
            audit(user, op, "failed", slug, provider, why)


def start_job(op, slug, provider, user, job):
    try:
        lam.invoke(FunctionName=os.environ["AWS_LAMBDA_FUNCTION_NAME"], InvocationType="Event",
                   Payload=json.dumps({"job": {"op": op, "slug": slug, "provider": provider,
                                               "user": user, "id": job}}).encode())
    except Exception:
        update(slug, provider, job, status="failed", error="Could not start the job")
        audit(user, op, "failed", slug, provider, "could not start the job")
        raise


# ---------- actions ----------

def text(req, key, limit):
    v = req.get(key)
    if not isinstance(v, str) or not v.strip() or len(v.strip()) > limit:
        raise Bad(f"{key.replace('_', ' ')} is required (up to {limit} characters)")
    return v.strip()


def one(slug):
    return {"customer": customer(slug), "items": view(slug)}


def act(req, user, ip):
    action = req.get("action")

    if action == "list":
        return {"customers": customers(), "catalog": providers.catalog(settings())}

    if action == "events":
        slug = req.get("customer") or ""
        return {"events": list_events(slug if isinstance(slug, str) else "")}

    if action == "add_customer":
        name = text(req, "name", 60)
        url = text(req, "url", 80).lower()
        if not URL_RE.match(url):
            raise Bad("URL should look like app.acme.com, with no https:// or path")
        install = req.get("install")
        if install not in ("fixed", "anywhere"):
            raise Bad("choose where the customer runs")
        slug = url.replace(".", "-")
        audit(user, "add_customer", "requested", slug, detail=f"{name} / {url} / {install}", ip=ip)
        try:
            data.put_item(Item={"pk": "CUSTOMERS", "sk": slug, "name": name, "url": url, "install": install,
                                "by": user, "created": now().isoformat(timespec="seconds")},
                          ConditionExpression="attribute_not_exists(pk)")
        except ClientError as e:
            if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
                raise Bad("that customer URL is already here", 409) from None
            raise
        audit(user, "add_customer", "ok", slug, ip=ip)
        return one(slug)

    # Everything below is about one customer.
    slug = req.get("customer")
    c = customer(slug)
    if action == "get":
        return one(slug)

    provider = req.get("provider")
    if not isinstance(provider, str) or (provider not in AUTO and provider not in MANUAL):
        raise Bad("unknown provider")

    if action == "create":
        if provider not in AUTO:
            raise Bad("that one is added by hand")
        gaps = providers.missing(provider, settings())
        if gaps:
            raise Bad("Not set up yet. Missing: " + ", ".join(gaps))
        audit(user, "create", "requested", slug, provider, ip=ip)
        job = claim(slug, provider, "creating", user, ["none", "failed", "revoked"])
        start_job("create", slug, provider, user, job)
        return one(slug)

    if action == "save":
        if provider not in MANUAL:
            raise Bad("that one is created automatically")
        values = req.get("values") if isinstance(req.get("values"), dict) else {}
        values = {f: text(values, f, 1000) for f in MANUAL[provider]["fields"]}
        audit(user, "save", "requested", slug, provider, ip=ip)
        job = claim(slug, provider, "creating", user, ["none", "active", "failed", "revoked"])
        try:
            ssm.put_parameter(Name=vault_name(slug, provider), Value=json.dumps(values),
                              Type="SecureString", Overwrite=True)
        except Exception:
            update(slug, provider, job, status="failed", error="Could not store it")
            raise
        update(slug, provider, job, status="active")
        audit(user, "save", "ok", slug, provider, ip=ip)
        return one(slug)

    if action == "reveal":
        if item(slug, provider).get("status") != "active":
            raise Bad("nothing to show", 409)
        audit(user, "reveal", "ok", slug, provider, ip=ip)   # logged first, then shown
        p = ssm.get_parameter(Name=vault_name(slug, provider), WithDecryption=True)
        return {"values": json.loads(p["Parameter"]["Value"])}

    if action == "to_1password":
        # The browser reports the click. 1Password does not tell the page whether the person finished saving.
        audit(user, "to_1password", "clicked", slug, provider, ip=ip)
        return {}

    if action == "revoke":
        if req.get("confirm") != c["url"]:
            raise Bad("type the customer URL to confirm")
        audit(user, "revoke", "requested", slug, provider, ip=ip)
        job = claim(slug, provider, "revoking", user, ["active", "failed"])
        if provider in AUTO:
            start_job("revoke", slug, provider, user, job)
        else:
            vault_delete(slug, provider)
            update(slug, provider, job, status="revoked")
            audit(user, "revoke", "ok", slug, provider,
                  "stored copy removed; delete the key in the provider's console too", ip)
        return one(slug)

    raise Bad("unknown action")


def note_sign_in(claims, email, ip):
    """One log line per login. Decided here, not by the browser, so it cannot be skipped."""
    sid = str(claims.get("jti") or f"{email}:{claims.get('iat')}")
    key = {"pk": "SESSION", "sk": sid}
    if data.get_item(Key=key).get("Item"):
        return
    audit(email, "sign_in", ip=ip)
    data.put_item(Item={**key, "ttl": int(time.time()) + 7 * 86400})


def handler(event, context):
    if "job" in event and "requestContext" not in event:
        return run_job(event["job"])

    rc = event.get("requestContext", {})
    method = rc.get("http", {}).get("method", "")
    ip = rc.get("http", {}).get("sourceIp", "")
    path = event.get("rawPath", "/")
    if method == "GET" and path == "/":
        return page()
    if method == "GET" and path == "/op-save-button.js":
        return resp(200, OP_BUTTON, "text/javascript; charset=utf-8")
    if not (method == "POST" and path == "/api"):
        return resp(404, {"error": "not found"})

    # Token already validated by API Gateway (Cognito issuer + this app client).
    claims = rc.get("authorizer", {}).get("jwt", {}).get("claims", {})
    email = str(claims.get("email", "")).lower()
    try:
        if claims.get("token_use") != "id" or email not in ALLOWED:
            audit(email or "unknown", "access_denied", "denied", ip=ip)
            return resp(403, {"error": "Your account is not on the allowed list for this tool"})
        note_sign_in(claims, email, ip)
        body = event.get("body") or "{}"
        if event.get("isBase64Encoded"):
            body = base64.b64decode(body).decode()
        try:
            req = json.loads(body)
        except ValueError:
            raise Bad("bad request") from None
        if not isinstance(req, dict):
            raise Bad("bad request")
        try:
            return resp(200, {"user": email, **act(req, email, ip)})
        except Bad as e:
            if req.get("action") in ("add_customer", "create", "save", "reveal", "revoke"):
                audit(email, str(req["action"]), "rejected", str(req.get("customer") or "")[:80],
                      str(req.get("provider") or "")[:40], str(e), ip)
            raise
    except Bad as e:
        return resp(e.code, {"error": str(e)})
    except Exception as e:
        code = uuid.uuid4().hex[:8]
        detail = e.response["Error"]["Code"] if isinstance(e, ClientError) else ""
        print(json.dumps({"error_id": code, "type": type(e).__name__, "aws": detail}))
        return resp(500, {"error": f"Something broke. Error {code} is in CloudWatch."})
