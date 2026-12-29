

import time
import secrets

import psycopg
import pytest

from day3.approval_store import PostgresApprovalStore
from day3.policy_engine import PolicyEngine, ToolRequest


@pytest.fixture
def postgres_store():
    store = PostgresApprovalStore()
    store.initialize()
    return store

@pytest.fixture
def policy():
    return {
        "agents": {
            "operations-agent": {
                "tools": {
                    "file_manager": {
                        "actions": {
                            "delete_file": "high"
                        }
                    }
                }
            }
        },
        "denied_actions": []
    }


def test_postgres_approval_lifecycle(policy, postgres_store):
    store = postgres_store
    engine = PolicyEngine(policy, approval_store=store)

    request = ToolRequest(
        agent_id="operations-agent",
        tool_name="file_manager",
        action="delete_file",
        resource="test/postgres-integration.txt"
    )

    executors = {
        "file_manager": lambda request: "File deleted"
    }

    record_id = None

    try:
        # 1. Human approves the action.
        token = engine.approve(
            request,
            approver_id="postgres-integration-test",
            approved=True
        )

        assert isinstance(token, str)
        assert len(token) > 0

        # 2. Confirm approval is saved in PostgreSQL.
        token_hash = store._hash_token(token)

        with psycopg.connect(**store.config) as conn:
            row = conn.execute(
                """
                SELECT id, status, token_hash
                FROM public.approval_requests
                WHERE token_hash = %s
                """,
                (token_hash,)
            ).fetchone()

        assert row is not None

        record_id, status, stored_hash = row

        assert status == "approved"
        assert stored_hash == token_hash

        print("Approval saved in PostgreSQL:", record_id)

        # 3. Execute the approved action.
        result = engine.execute(
            request,
            executors,
            approval_token=token
        )

        assert result == "File deleted"

        print("Execution result:", result)

        # 4. Confirm approval is marked consumed.
        with psycopg.connect(**store.config) as conn:
            status = conn.execute(
                """
                SELECT status
                FROM public.approval_requests
                WHERE id = %s
                """,
                (record_id,)
            ).fetchone()[0]

        assert status == "consumed"

        print("Database status after execution:", status)

        # 5. Confirm token cannot be reused.
        with pytest.raises(PermissionError):
            engine.execute(
                request,
                executors,
                approval_token=token
            )

        print("Token reuse correctly rejected.")

    finally:
        if record_id is not None:
            with psycopg.connect(**store.config) as conn:
                conn.execute(
                    """
                    DELETE FROM public.approval_requests
                    WHERE id = %s
                    """,
                    (record_id,)
                )

            print("Temporary lifecycle test record cleaned up.")


def test_postgres_rejected_approval_cannot_execute(policy, postgres_store):
    store = postgres_store
    engine = PolicyEngine(policy, approval_store=store)

    request = ToolRequest(
        agent_id="operations-agent",
        tool_name="file_manager",
        action="delete_file",
        resource="test/rejected-file.txt"
    )

    executors = {
        "file_manager": lambda request: "File deleted"
    }

    record_id = None

    try:
        # 1. Human rejects the action.
        token = engine.approve(
            request,
            approver_id="postgres-test",
            approved=False
        )

        assert token is None

        # 2. Confirm rejection is stored.
        with psycopg.connect(**store.config) as conn:
            row = conn.execute(
                """
                SELECT id, status
                FROM public.approval_requests
                WHERE agent_id = %s
                  AND resource = %s
                ORDER BY id DESC
                LIMIT 1
                """,
                (request.agent_id, request.resource)
            ).fetchone()

        assert row is not None

        record_id, status = row
        assert status == "denied"

        # 3. Rejected action must not execute.
        with pytest.raises(PermissionError):
            engine.execute(request, executors)

        print("Rejected approval correctly blocked.")

    finally:
        if record_id is not None:
            with psycopg.connect(**store.config) as conn:
                conn.execute(
                    """
                    DELETE FROM public.approval_requests
                    WHERE id = %s
                    """,
                    (record_id,)
                )


def test_postgres_approval_request_mismatch(policy, postgres_store):
    store = postgres_store
    engine = PolicyEngine(policy, approval_store=store)

    original_request = ToolRequest(
        agent_id="operations-agent",
        tool_name="file_manager",
        action="delete_file",
        resource="test/original-file.txt"
    )

    different_request = ToolRequest(
        agent_id="operations-agent",
        tool_name="file_manager",
        action="delete_file",
        resource="test/different-file.txt"
    )

    executors = {
        "file_manager": lambda request: "File deleted"
    }

    token = engine.approve(
        original_request,
        approver_id="postgres-test",
        approved=True
    )

    record_id = None

    try:
        # 1. Find the approval record.
        token_hash = store._hash_token(token)

        with psycopg.connect(**store.config) as conn:
            row = conn.execute(
                """
                SELECT id
                FROM public.approval_requests
                WHERE token_hash = %s
                """,
                (token_hash,)
            ).fetchone()

        assert row is not None
        record_id = row[0]

        # 2. Try to use the approval for another resource.
        with pytest.raises(
            PermissionError,
            match="does not match"
        ):
            engine.execute(
                different_request,
                executors,
                approval_token=token
            )

        print("Approval for a different resource correctly rejected.")

    finally:
        if record_id is not None:
            with psycopg.connect(**store.config) as conn:
                conn.execute(
                    """
                    DELETE FROM public.approval_requests
                    WHERE id = %s
                    """,
                    (record_id,)
                )


def test_postgres_expired_approval_cannot_execute(policy, postgres_store):
    store = postgres_store
    engine = PolicyEngine(policy, approval_store=store)

    request = ToolRequest(
        agent_id="operations-agent",
        tool_name="file_manager",
        action="delete_file",
        resource="test/expired-file.txt"
    )

    executors = {
        "file_manager": lambda request: "File deleted"
    }

    token = secrets.token_urlsafe(32)
    record_id = None

    try:
        # 1. Create an approval that expires after one second.
        record_id = store.record_decision(
            request,
            approver_id="postgres-test",
            approved=True,
            token=token,
            expires_in_seconds=1
        )

        print("Approval created with a one-second expiry.")

        # 2. Wait until it expires.
        time.sleep(2)

        # 3. Confirm the expired approval cannot execute.
        with pytest.raises(PermissionError):
            engine.execute(
                request,
                executors,
                approval_token=token
            )

        print("Expired approval correctly rejected.")

    finally:
        if record_id is not None:
            with psycopg.connect(**store.config) as conn:
                conn.execute(
                    """
                    DELETE FROM public.approval_requests
                    WHERE id = %s
                    """,
                    (record_id,)
                )
