#!/usr/bin/env bash
# Run once in Google Cloud Shell. Lets the Lambda manage Gemini keys without storing a Google key.
# Usage: PROJECT_ID=<Google Cloud project ID> AWS_ACCOUNT=<12 digits> ROLE_NAME=<LambdaRoleName output> ./gemini-setup.sh
set -euo pipefail
: "${PROJECT_ID:?}" "${AWS_ACCOUNT:?}" "${ROLE_NAME:?}"
POOL=customer-setup; SA="customer-setup@$PROJECT_ID.iam.gserviceaccount.com"
NUM=$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')
gcloud services enable apikeys.googleapis.com iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com \
  generativelanguage.googleapis.com --project "$PROJECT_ID"
gcloud iam service-accounts describe "$SA" --project "$PROJECT_ID" >/dev/null 2>&1 || {
  gcloud iam service-accounts create customer-setup --project "$PROJECT_ID" --display-name "Customer setup tool"; sleep 10; }
for r in serviceusage.apiKeysAdmin iam.serviceAccountCreator iam.serviceAccountDeleter iam.serviceAccountUser iam.serviceAccountApiKeyBindingAdmin; do
  gcloud projects add-iam-policy-binding "$PROJECT_ID" --member "serviceAccount:$SA" --role "roles/$r" --condition=None >/dev/null
done
gcloud iam workload-identity-pools describe "$POOL" --location global --project "$PROJECT_ID" >/dev/null 2>&1 ||
  gcloud iam workload-identity-pools create "$POOL" --location global --project "$PROJECT_ID"
gcloud iam workload-identity-pools providers describe aws --workload-identity-pool "$POOL" --location global --project "$PROJECT_ID" >/dev/null 2>&1 ||
  gcloud iam workload-identity-pools providers create-aws aws --workload-identity-pool "$POOL" --location global \
    --account-id "$AWS_ACCOUNT" --project "$PROJECT_ID"
# Only this one Lambda role may act as the service account.
gcloud iam service-accounts add-iam-policy-binding "$SA" --project "$PROJECT_ID" --role roles/iam.workloadIdentityUser \
  --member "principalSet://iam.googleapis.com/projects/$NUM/locations/global/workloadIdentityPools/$POOL/attribute.aws_role/arn:aws:sts::$AWS_ACCOUNT:assumed-role/$ROLE_NAME" >/dev/null
echo "Put these in the settings secret under gemini:"
echo "  project_id: $PROJECT_ID"; echo "  project_number: $NUM"; echo "  service_account: $SA"
