#!/usr/bin/env python3
"""Read-only collector for NHI identities stored in local OpenLDAP."""

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "inventory" / "ldap_nhi_export.json"

CONTAINER = "identity-openldap"


def ldap_search(base, scope, filter_value, *attributes):
    command = [
        "docker", "exec", CONTAINER,
        "ldapsearch", "-Q", "-Y", "EXTERNAL",
        "-H", "ldapi:///",
        "-b", base, "-s", scope, filter_value,
        *attributes,
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

    records = []
    current = {}

    for line in result.stdout.splitlines():
        if not line.strip():
            if current:
                records.append(current)
                current = {}
            continue

        if line.startswith("#") or line.startswith(" "):
            continue

        if ":" in line:
            key, _, value = line.partition(":")
            current[key.lower()] = value.strip()

    if current:
        records.append(current)

    return [r for r in records if "dn" in r]


def main():
    records = ldap_search(
        "ou=service-accounts,dc=corp,dc=test",
        "sub",
        "(objectClass=inetOrgPerson)",
        "uid", "cn", "employeeType", "manager", "description",
        "nhiCredentialExpiresAt",
        "nhiLastRotatedAt",
        "nhiRotationIntervalDays",
        "nhiCredentialStatus",
    )

    identities = []

    for record in records:
        owner_dn = record.get("manager")
        owner_records = []

        if owner_dn:
            owner_records = ldap_search(
                owner_dn, "base", "(objectClass=inetOrgPerson)",
                "uid", "cn", "employeeNumber",
            )

        owner = owner_records[0] if owner_records else {}

        identities.append({
            "identity_id": record.get("uid"),
            "name": record.get("cn"),
            "type": record.get("employeetype"),
            "owner_dn": owner_dn,
            "owner_resolved": bool(owner),
            "owner_name": owner.get("cn"),
"description": record.get("description"),
"credential_expires_at": record.get("nhicredentialexpiresat"),
"last_rotated_at": record.get("nhilastrotatedat"),
"rotation_interval_days": record.get("nhirotationintervaldays"),
"credential_status": record.get("nhicredentialstatus"),
"source": "local_openldap",
        })

    export = {
        "source": "local_openldap",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "identity_count": len(identities),
        "identities": identities,
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(export, indent=2), encoding="utf-8")

    print(f"Collected identities: {len(identities)}")
    print(
        "Resolved owners:",
        sum(item["owner_resolved"] for item in identities),
    )
    print(f"Export saved to: {OUTPUT}")


if __name__ == "__main__":
    main()