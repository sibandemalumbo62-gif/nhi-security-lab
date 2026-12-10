"""The FIX: no secret in code.

boto3 finds credentials on its own (IAM role, SSO, or environment variables).
Locally, put values in a gitignored .env file or use `aws sso login`.
In the cloud, attach an IAM role so there is no static key at all.
"""
import boto3

client = boto3.client("s3")  # credentials resolved at runtime, never hardcoded


def list_reports():
    return client.list_objects_v2(Bucket="acme-reports", Prefix="reports/")
