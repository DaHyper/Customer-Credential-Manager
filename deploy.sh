#!/usr/bin/env bash
# Two ways to run it:
#   EXISTING_FN=<Lambda name of a site that already uses Cognito + Google Workspace> ./deploy.sh
#       copies its allowed emails and Google connection. Only reads from that site.
#   METADATA_FILE=GoogleIDPMetadata.xml ALLOWED_EMAILS=a@x.com,b@x.com ./deploy.sh
#       starts fresh, with the metadata file from Google Admin.
# Optional: STACK=customer-credentials  SITE_NAME="Customer Credential Manager"  RESOURCE_PREFIX=cust  SES_FROM_DOMAIN=example.com  AWS_REGION=...
set -euo pipefail
cd "$(dirname "$0")"
STACK="${STACK:-customer-credentials}"
export AWS_REGION="${AWS_REGION:-$(aws configure get region)}"
export AWS_DEFAULT_REGION="$AWS_REGION" AWS_PAGER=""
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

if [ -n "${EXISTING_FN:-}" ]; then
  envvar() { aws lambda get-function-configuration --function-name "$EXISTING_FN" --query "Environment.Variables.$1" --output text; }
  HOST=$(envvar COGNITO_DOMAIN); HOST="${HOST#https://}"; HOST="${HOST%/}"
  case "$HOST" in *.amazoncognito.com) DOMAIN="${HOST%%.*}";; *) DOMAIN="$HOST";; esac
  POOL=$(aws cognito-idp describe-user-pool-domain --domain "$DOMAIN" --query DomainDescription.UserPoolId --output text)
  [ "$POOL" != "None" ] || { echo "Could not find that site's Cognito pool in $AWS_REGION"; exit 1; }
  EMAILS="${ALLOWED_EMAILS:-$(envvar ALLOWED_EMAILS)}"
  aws cognito-idp describe-identity-provider --user-pool-id "$POOL" --provider-name "${IDP_NAME:-GoogleWorkspace}" --output json > "$WORK/idp.json"
else
  : "${METADATA_FILE:?Set EXISTING_FN, or METADATA_FILE and ALLOWED_EMAILS}" "${ALLOWED_EMAILS:?Set ALLOWED_EMAILS}"
  EMAILS="$ALLOWED_EMAILS"
  python3 -c 'import json,sys; json.dump({"IdentityProvider": {"ProviderDetails": {"MetadataFile": open(sys.argv[1]).read()}}}, sys.stdout)' "$METADATA_FILE" > "$WORK/idp.json"
fi

BUCKET="$STACK-deploy-$ACCOUNT-$AWS_REGION"
echo "Account $ACCOUNT, region $AWS_REGION, stack $STACK"
echo "Allowed staff: $EMAILS"
read -r -p "Deploy? [y/N] " ok; [ "$ok" = y ] || exit 1

python3 - "$WORK" "$EMAILS" "${SES_FROM_DOMAIN:-}" "${SITE_NAME:-Customer Credential Manager}" "${RESOURCE_PREFIX:-cust}" <<'PY'
import json, sys, urllib.request
work, emails, ses, site, prefix = sys.argv[1:]
idp = json.load(open(f"{work}/idp.json"))["IdentityProvider"]
d = idp["ProviderDetails"]
xml = d.get("MetadataFile") or urllib.request.urlopen(d["MetadataURL"]).read().decode()
if len(xml.encode()) > 4096:
    sys.exit("Google metadata is over CloudFormation's 4096 byte parameter limit")
attr = idp.get("AttributeMapping", {}).get("email", "email")
params = {"AllowedEmails": emails, "SamlMetadata": xml, "SamlEmailAttribute": attr, "SesFromDomain": ses,
          "SiteName": site, "ResourcePrefix": prefix}
json.dump([f"{k}={v}" for k, v in params.items()], open(f"{work}/params.json", "w"))
print("SAML email attribute:", attr)
PY
aws s3api head-bucket --bucket "$BUCKET" 2>/dev/null || aws s3 mb "s3://$BUCKET"
aws cloudformation package --template-file template.yaml --s3-bucket "$BUCKET" --output-template-file "$WORK/packaged.yaml" >/dev/null
aws cloudformation deploy --stack-name "$STACK" --template-file "$WORK/packaged.yaml" \
  --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset --parameter-overrides "file://$WORK/params.json"
aws cloudformation describe-stacks --stack-name "$STACK" --query "Stacks[0].Outputs[].[OutputKey,OutputValue]" --output table
