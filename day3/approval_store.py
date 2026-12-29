
import os
from hashlib import sha256

import psycopg
from dotenv import load_dotenv


class PostgresApprovalStore:
    """Persist human approval decisions in PostgreSQL."""

    def __init__(self):
        load_dotenv()

        self.config = {
            "host": os.getenv("PGHOST"),
            "port": os.getenv("PGPORT"),
            "dbname": os.getenv("PGDATABASE"),
            "user": os.getenv("PGUSER"),
            "password": os.getenv("PGPASSWORD"),
        }

        missing = [
            key for key, value in self.config.items()
            if not value
        ]

        if missing:
            raise RuntimeError(
                "Missing PostgreSQL environment settings: "
                + ", ".join(missing)
            )

    def _connect(self):
        """Open a PostgreSQL connection."""
        return psycopg.connect(**self.config)

    def initialize(self):
        """Create the approval table if it does not already exist."""

        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS public.approval_requests (
                        id BIGSERIAL PRIMARY KEY,
                        agent_id TEXT NOT NULL,
                        tool_name TEXT NOT NULL,
                        action TEXT NOT NULL,
                        resource TEXT NOT NULL,
                        status TEXT NOT NULL CHECK (
                            status IN ('approved', 'denied', 'consumed')
                        ),
                        token_hash TEXT UNIQUE,
                        expires_at TIMESTAMPTZ,
                        approved_at TIMESTAMPTZ,
                        consumed_at TIMESTAMPTZ,
                        approver_id TEXT NOT NULL
                    )
                    """
                )

    @staticmethod
    def _hash_token(token):
        """Hash a token before it is stored or searched."""
        return sha256(token.encode("utf-8")).hexdigest()

    def record_decision(
        self,
        request,
        approver_id,
        approved,
        token=None,
        expires_in_seconds=300,
    ):
        """Save an approval or denial decision."""

        if not isinstance(approver_id, str) or not approver_id.strip():
            raise ValueError("A valid approver ID is required")

        if not isinstance(approved, bool):
            raise ValueError("Approval decision must be boolean")

        if approved and (not isinstance(token, str) or not token):
            raise ValueError("An approval token is required")

        if not approved and token is not None:
            raise ValueError("Denied decisions cannot have a token")

        if (
            not isinstance(expires_in_seconds, int)
            or isinstance(expires_in_seconds, bool)
            or expires_in_seconds <= 0
        ):
            raise ValueError("Expiry must be a positive number of seconds")

        status = "approved" if approved else "denied"
        token_hash = self._hash_token(token) if approved else None

        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.approval_requests (
                        agent_id,
                        tool_name,
                        action,
                        resource,
                        status,
                        token_hash,
                        expires_at,
                        approved_at,
                        approver_id
                    )
                    VALUES (
                        %s, %s, %s, %s, %s, %s,
                        CASE
                            WHEN %s = 'approved'
                            THEN NOW() + (%s * INTERVAL '1 second')
                            ELSE NULL
                        END,
                        CASE
                            WHEN %s = 'approved' THEN NOW()
                            ELSE NULL
                        END,
                        %s
                    )
                    RETURNING id
                    """,
                    (
                        request.agent_id,
                        request.tool_name,
                        request.action,
                        request.resource,
                        status,
                        token_hash,
                        status,
                        expires_in_seconds,
                        status,
                        approver_id,
                    ),
                )

                return cur.fetchone()[0]

    def consume_approval(self, token, request):
        """
        Atomically consume an approved token once.

        Returns:
            consumed: token was valid and consumed.
            mismatch: token belongs to another request.
            invalid: token is unknown, expired, or already used.
        """

        if not isinstance(token, str) or not token:
            return "invalid"

        token_hash = self._hash_token(token)

        with self._connect() as conn:
            with conn.cursor() as cur:

                # Atomically change approved to consumed.
                cur.execute(
                    """
                    UPDATE public.approval_requests
                    SET
                        status = 'consumed',
                        consumed_at = NOW()
                    WHERE
                        token_hash = %s
                        AND agent_id = %s
                        AND tool_name = %s
                        AND action = %s
                        AND resource = %s
                        AND status = 'approved'
                        AND expires_at > NOW()
                    RETURNING id
                    """,
                    (
                        token_hash,
                        request.agent_id,
                        request.tool_name,
                        request.action,
                        request.resource,
                    ),
                )

                if cur.fetchone() is not None:
                    return "consumed"

                # Determine why the token could not be consumed.
                cur.execute(
                    """
                    SELECT
                        agent_id,
                        tool_name,
                        action,
                        resource,
                        status,
                        expires_at > NOW()
                    FROM public.approval_requests
                    WHERE token_hash = %s
                    """,
                    (token_hash,),
                )

                row = cur.fetchone()

                if row is None:
                    return "invalid"

                stored_request = row[:4]
                stored_status = row[4]
                not_expired = row[5]

                supplied_request = (
                    request.agent_id,
                    request.tool_name,
                    request.action,
                    request.resource,
                )

                if stored_request != supplied_request:
                    return "mismatch"

                if stored_status != "approved" or not not_expired:
                    return "invalid"

                return "invalid"
