"""Run: pip install pytest boto3 'moto[all]' google-auth && pytest -q
AWS is simulated by moto. Provider replies are faked from their documented formats."""
import json, os, sys, time, urllib.parse
from pathlib import Path
import pytest
os.environ.update(AWS_DEFAULT_REGION="us-east-1", AWS_REGION="us-east-1", AWS_ACCESS_KEY_ID="AKIATEST",
    AWS_SECRET_ACCESS_KEY="x", AWS_SESSION_TOKEN="tok", ALLOWED_EMAILS="Dan@example.com", COGNITO_DOMAIN="https://d.test", CLIENT_ID="cid",
    DATA_TABLE="data", AUDIT_TABLE="audit", SETTINGS_SECRET="settings", SES_FROM_DOMAIN="mail.test",
    AWS_LAMBDA_FUNCTION_NAME="fn", RESOURCE_PREFIX="cust")
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
import boto3
from moto import mock_aws

SETTINGS = {"smtp2go": {"api_key": "ADMIN-S"}, "backblaze": {"key_id": "k", "application_key": "ADMIN-B"},
    "gemini": {"project_id": "proj", "project_number": "42", "service_account": "sa@proj", "allowed_ips": ["203.0.113.0/24"]},
    "openrouter": {"management_key": "ADMIN-O", "monthly_limit_usd": 50}, "openai": {"admin_key": "ADMIN-A"},
    "xai": {"management_key": "ADMIN-X", "team_id": "t"}, "fireworks": {"api_key": "ADMIN-F", "account_id": "a", "user_id": "u"}}

@pytest.fixture
def env(monkeypatch):
    with mock_aws():
        d = boto3.client("dynamodb")
        for n, a, b in (("data", "pk", "sk"), ("audit", "month", "at")):
            d.create_table(TableName=n, BillingMode="PAY_PER_REQUEST",
                AttributeDefinitions=[{"AttributeName": x, "AttributeType": "S"} for x in (a, b)],
                KeySchema=[{"AttributeName": a, "KeyType": "HASH"}, {"AttributeName": b, "KeyType": "RANGE"}])
        boto3.client("secretsmanager").create_secret(Name="settings", SecretString=json.dumps(SETTINGS))
        b = boto3.client("iam").create_policy(PolicyName="b", PolicyDocument=json.dumps({"Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}))["Policy"]["Arn"]
        import app, providers
        monkeypatch.setattr(providers, "BOUNDARY_ARN", b)
        monkeypatch.setattr(providers.time, "sleep", lambda s: None)
        app._settings = (0, {})
        jobs, calls = [], []
        class Lam:
            def invoke(self, **k): jobs.append(json.loads(k["Payload"]))
        monkeypatch.setattr(app, "lam", Lam())
        fail = {}
        def http(method, url, headers=None, body=None, form=None, ok404=False, who=""):
            calls.append((method, url, body or form))
            for k, v in fail.items():
                if k in f"{method} {url}": raise providers.ProviderError(v)
            if "b2_authorize" in url: return {"accountId": "A", "authorizationToken": "T", "apiInfo": {"storageApi": {"apiUrl": "https://b2", "s3ApiUrl": "https://s3.us-east-005.backblazeb2.com"}}}
            if "b2_list_buckets" in url:
                made = [c[2]["bucketName"] for c in calls if "b2_create_bucket" in c[1]]
                return {"buckets": [{"bucketId": "BID"}] if body["bucketName"] in made else []}
            if "b2_create_bucket" in url: return {"bucketId": "BID"}
            if "b2_create_key" in url: return {"applicationKeyId": "KID", "applicationKey": "SECRET-B2"}
            if url.endswith("/v1/token"): return {"access_token": "g1"}
            if "generateAccessToken" in url: return {"accessToken": "g2"}
            if url.endswith("/keyString"): return {"keyString": "SECRET-GEM"}
            if "apikeys.googleapis" in url and method in ("POST", "PATCH"): return {"name": "operations/1"}
            if url.endswith("operations/1"): return {"done": True, "response": {"name": "projects/42/locations/global/keys/K"}}
            if "openrouter" in url: return {"key": "SECRET-OR", "data": {"hash": "H"}}
            if url.endswith("/service_accounts"): return {"id": "svc", "api_key": {"value": "SECRET-OAI"}}
            if "api.openai.com" in url: return {"id": "proj_1"}
            if "x.ai" in url: return {"apiKey": "SECRET-XAI", "apiKeyId": "XID"}
            if "fireworks" in url: return {"key": "SECRET-FW", "keyId": "FID", "expireTime": "2027-12-23T00:00:00Z"}
            return {}
        monkeypatch.setattr(providers, "http", http)
        # moto has no service-specific credentials and hides boundaries, so stand in for just those calls
        real, creds, aws = providers.iam._make_api_call, {}, []
        def call(op, kw):
            aws.append((op, kw))
            if op == "CreateServiceSpecificCredential":
                creds[kw["UserName"]] = "SSC"
                return {"ServiceSpecificCredential": {"ServiceApiKeyValue": "SECRET-BR", "ServiceSpecificCredentialId": "SSC"}}
            if op == "ListServiceSpecificCredentials":
                return {"ServiceSpecificCredentials": [{"ServiceSpecificCredentialId": c} for u, c in creds.items() if u == kw["UserName"]]}
            if op == "DeleteServiceSpecificCredential": creds.pop(kw["UserName"]); return {}
            return real(op, kw)
        monkeypatch.setattr(providers.iam, "_make_api_call", call)
        class E: pass
        e = E(); e.aws, e.creds = aws, creds; e.app, e.providers, e.jobs, e.calls, e.fail = app, providers, jobs, calls, fail
        def api(action, email="dan@example.com", use="id", **kw):
            r = app.handler({"requestContext": {"http": {"method": "POST", "sourceIp": "1.2.3.4"}, "authorizer": {"jwt": {"claims": {
                "email": email, "token_use": use, "jti": "j-" + email}}}}, "rawPath": "/api", "body": json.dumps({"action": action, **kw})}, None)
            return r["statusCode"], json.loads(r["body"])
        def drain():
            while jobs: app.handler(jobs.pop(0), None)
        def status(p): return next((i for i in api("get", customer="acme-ai-app")[1]["items"] if i["provider"] == p), {})
        e.api, e.drain, e.status = api, drain, status
        yield e

def add(e, install="fixed"): assert e.api("add_customer", name="Acme", url="acme-ai.app", install=install)[0] == 200
C = {"customer": "acme-ai-app"}

@pytest.mark.parametrize("p", ["smtp2go", "ses", "backblaze", "s3", "gemini", "bedrock", "openrouter", "openai", "xai", "fireworks"])
def test_full_cycle(env, p, capsys):
    add(env)
    assert env.api("create", provider=p, **C)[0] == 200
    assert env.status(p)["status"] == "creating"
    env.drain()
    assert env.status(p)["status"] == "active", env.status(p)
    vals = env.api("reveal", provider=p, **C)[1]["values"]
    secret = vals.get("api_key") or vals.get("password") or vals["secret_access_key"]
    assert env.api("revoke", provider=p, confirm="wrong", **C)[0] == 400
    assert env.api("revoke", provider=p, confirm="acme-ai.app", **C)[0] == 200
    env.drain()
    assert env.status(p)["status"] == "revoked", env.status(p)
    assert env.api("reveal", provider=p, **C)[0] == 409
    assert boto3.client("iam").list_users()["Users"] == [] and not env.creds
    assert env.api("create", provider=p, **C)[0] == 200     # can be made again
    env.drain(); assert env.status(p)["status"] == "active", env.status(p)
    # no customer or admin secret in the event log, the database or CloudWatch
    ev = env.api("events")[1]["events"]
    seen = json.dumps(ev) + json.dumps(boto3.client("dynamodb").scan(TableName="data")) + capsys.readouterr().out
    assert secret not in seen and "ADMIN-" not in seen and "SECRET-" not in seen
    kinds = [(x["event"], x["outcome"]) for x in ev]
    for want in [("sign_in", "ok"), ("add_customer", "requested"), ("create", "requested"), ("create", "ok"), ("reveal", "ok"), ("revoke", "rejected"), ("revoke", "ok")]:
        assert want in kinds, want
    assert kinds.count(("sign_in", "ok")) == 1

def test_who_gets_in(env):
    assert env.api("list", email="eve@example.com")[0] == 403
    assert env.api("list", use="access")[0] == 403
    assert any(x["event"] == "access_denied" and x["user"] == "eve@example.com" for x in env.api("events")[1]["events"])

def test_double_click_makes_one_key(env):
    add(env)
    assert env.api("create", provider="openrouter", **C)[0] == 200
    assert env.api("create", provider="openrouter", **C)[0] == 409
    env.drain(); assert env.api("create", provider="openrouter", **C)[0] == 409
    assert sum(c[0] == "POST" and "openrouter" in c[1] for c in env.calls) == 1

def test_job_replay_is_ignored(env):
    add(env); env.api("create", provider="openrouter", **C); j = env.jobs[0]
    env.drain(); env.api("revoke", provider="openrouter", confirm="acme-ai.app", **C); env.drain()
    n = len(env.calls); env.app.handler(j, None); assert len(env.calls) == n

def test_failure_then_retry_cleans_up(env):
    add(env); env.fail["POST https://api.openai.com/v1/organization/projects/proj_1/service_accounts"] = "OpenAI returned 403: no"
    env.api("create", provider="openai", **C); env.drain()
    assert env.status("openai")["status"] == "failed" and "403" in env.status("openai")["error"]
    env.fail.clear(); env.api("create", provider="openai", **C); env.drain()
    assert env.status("openai")["status"] == "active"
    assert any(c[1].endswith("proj_1/archive") for c in env.calls)

def test_dead_job_can_be_retried(env):
    add(env); env.api("create", provider="s3", **C); env.jobs.clear()
    env.app.data.update_item(Key={"pk": "C#acme-ai-app", "sk": "s3"}, UpdateExpression="SET started=:t", ExpressionAttributeValues={":t": int(time.time()) - 999})
    assert env.status("s3")["status"] == "failed"
    assert env.api("create", provider="s3", **C)[0] == 200; env.drain(); assert env.status("s3")["status"] == "active"

@pytest.mark.parametrize("p", ["s3", "backblaze"])
def test_bucket_survives_revoke(env, p):
    add(env); env.api("create", provider=p, **C); env.drain()
    b = env.api("reveal", provider=p, **C)[1]["values"]["bucket"]
    env.api("revoke", provider=p, confirm="acme-ai.app", **C); env.drain()
    assert env.status(p)["bucket"] == b
    env.api("create", provider=p, **C); env.drain()
    assert env.api("reveal", provider=p, **C)[1]["values"]["bucket"] == b
    assert not any("delete_bucket" in c[1] for c in env.calls)

def test_smtp2go_name_clash_never_deletes_other_user(env):
    add(env); env.fail["users/smtp/add"] = "SMTP2GO returned 400: username taken"
    env.api("create", provider="smtp2go", **C); env.drain(); env.api("revoke", provider="smtp2go", confirm="acme-ai.app", **C); env.drain()
    assert not any("smtp/remove" in c[1] for c in env.calls)

def test_gemini_ip_lock(env):
    add(env); env.api("create", provider="gemini", **C); env.drain()
    patch = [c for c in env.calls if c[0] == "PATCH"][0][2]
    assert patch["restrictions"]["serverKeyRestrictions"]["allowedIps"] == ["203.0.113.0/24"]
    assert patch["restrictions"]["apiTargets"]

def test_gemini_anywhere_has_no_ip_lock(env):
    add(env, "anywhere"); env.api("create", provider="gemini", **C); env.drain()
    assert env.status("gemini")["status"] == "active" and not [c for c in env.calls if c[0] == "PATCH"]

def test_aws_user_has_boundary(env):
    add(env); env.api("create", provider="s3", **C); env.drain()
    u = boto3.client("iam").list_users()["Users"][0]
    assert u["Path"] == "/customer-setup/"
    assert [k["PermissionsBoundary"] for op, k in env.aws if op == "CreateUser"] == [env.providers.BOUNDARY_ARN]

def test_manual_key(env):
    add(env); assert env.api("save", provider="groq", values={"api_key": ""}, **C)[0] == 400
    assert env.api("save", provider="groq", values={"api_key": "gsk"}, **C)[0] == 200
    assert env.api("reveal", provider="groq", **C)[1]["values"] == {"api_key": "gsk"}
    assert env.api("revoke", provider="groq", confirm="acme-ai.app", **C)[0] == 200
    assert env.api("reveal", provider="groq", **C)[0] == 409

def test_no_log_no_action(env, monkeypatch):
    add(env)
    monkeypatch.setattr(env.app, "audit", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("log down")))
    assert env.api("create", provider="openrouter", **C)[0] == 500
    assert env.jobs == []

@pytest.mark.parametrize("url", ["https://a.app", "a", "a..app", "a.app/x", "-a.app", "a b.app"])
def test_bad_urls(env, url): assert env.api("add_customer", name="A", url=url, install="fixed")[0] == 400

def test_missing_admin_key(env):
    add(env); boto3.client("secretsmanager").put_secret_value(SecretId="settings", SecretString="{}"); env.app._settings = (0, {})
    code, d = env.api("create", provider="openrouter", **C); assert code == 400 and "openrouter.management_key" in d["error"]

def test_page_headers(env):
    r = env.app.handler({"requestContext": {"http": {"method": "GET"}}, "rawPath": "/"}, None)
    assert "__" not in r["body"].replace("__proto__", "") and "nonce-" in r["headers"]["Content-Security-Policy"]

def test_ses_password_matches_aws_algorithm(env):
    # independent copy of the algorithm in the AWS SES docs
    import base64, hashlib, hmac
    s = lambda k, m: hmac.new(k, m.encode(), hashlib.sha256).digest()
    k = s(s(s(s(s(("AWS4" + "abc").encode(), "11111111"), "us-east-1"), "ses"), "aws4_request"), "SendRawEmail")
    assert env.providers.ses_smtp_password("abc", "us-east-1") == base64.b64encode(bytes([4]) + k).decode()

def test_google_token_matches_google_library(env, monkeypatch):
    """Same signature as Google's own library, for the same key and time."""
    import datetime
    from botocore.credentials import Credentials
    from google.auth import aws as gaws
    aud = "//iam.googleapis.com/projects/42/x"
    ours = json.loads(urllib.parse.unquote(env.providers.google_subject_token(aud, Credentials("AK", "SK", "TK"), "us-east-1")))
    h = {x["key"].lower(): x["value"] for x in ours["headers"]}
    t = datetime.datetime.strptime(h["x-amz-date"], "%Y%m%dT%H%M%SZ")
    monkeypatch.setattr(gaws._helpers, "utcnow", lambda: t)
    g = gaws.RequestSigner("us-east-1").get_request_options(gaws.AwsSecurityCredentials("AK", "SK", "TK"), ours["url"], "POST",
        additional_headers={"x-goog-cloud-target-resource": aud})
    assert g["headers"]["Authorization"].replace(" ", "") == h["authorization"].replace(" ", "")

def test_1password_click_is_logged_and_file_is_served(env):
    add(env); assert env.api("to_1password", provider="groq", **C)[0] == 200
    assert env.api("events")[1]["events"][0]["event"] == "to_1password"
    r = env.app.handler({"requestContext": {"http": {"method": "GET"}}, "rawPath": "/op-save-button.js"}, None)
    assert r["statusCode"] == 200 and "encodeOPSaveRequest" in r["body"]
