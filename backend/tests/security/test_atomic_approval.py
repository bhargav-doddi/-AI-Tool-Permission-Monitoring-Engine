from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier

from sqlalchemy.exc import SQLAlchemyError

from permission_monitor.approvals.service import ApprovalError, ApprovalService, canonical_arguments_digest
from permission_monitor.storage.db import initialize_database, make_engine, make_session_factory
from permission_monitor.storage.models import Approval, Role, Session, ToolCall, User, UserRole


def test_two_concurrent_consumers_cannot_redeem_same_approval(tmp_path):
    engine = make_engine(f"sqlite:///{(tmp_path / 'concurrency.db').as_posix()}")
    initialize_database(engine)
    factory = make_session_factory(engine)
    db = factory()
    user = User(
        id="requester",
        username="requester",
        account_status="active",
        email_verified_at=datetime.now(timezone.utc),
        admin_approved_at=datetime.now(timezone.utc),
    )
    approver = User(
        id="approver",
        username="approver",
        account_status="active",
        email_verified_at=datetime.now(timezone.utc),
        admin_approved_at=datetime.now(timezone.utc),
    )
    role = Role(id="role-approver", name="approver")
    db.add_all([user, approver, role])
    db.flush()
    db.add(UserRole(user=approver, role=role))
    db.add(Session(id="requester-session", user=user,
                   expires_at=datetime.now(timezone.utc) + timedelta(hours=1)))
    db.add(Session(id="approver-session", user=approver,
                   expires_at=datetime.now(timezone.utc) + timedelta(hours=1)))
    db.flush()
    db.add(ToolCall(request_id="request-1", session_id="requester-session",
                    tool_name="send_email", redacted_arguments="{}", status="pending_approval"))
    db.flush()
    arguments = {"recipient": "user@example.test", "subject": "hello", "body": "synthetic"}
    approval = Approval(id="approval-1", request_id="request-1", principal_id="requester",
                        tool_name="send_email", arguments_digest=canonical_arguments_digest(arguments),
                        status="pending", expires_at=datetime.now(timezone.utc) + timedelta(minutes=5))
    db.add(approval)
    db.commit()
    ApprovalService(db).approve("approval-1", approver_session_id="approver-session")
    db.close()

    barrier = Barrier(2)

    def consume_once():
        local = factory()
        try:
            barrier.wait()
            ApprovalService(local).consume("approval-1", request_id="request-1",
                principal_id="requester", session_id="requester-session",
                tool_name="send_email", arguments=arguments)
            return "consumed"
        except ApprovalError as exc:
            return exc.code
        except SQLAlchemyError:
            return "database_error"
        finally:
            local.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _n: consume_once(), range(2)))
    assert results.count("consumed") == 1
    assert "APPROVAL_ALREADY_USED" in results or "database_error" in results
    check = factory()
    assert check.get(Approval, "approval-1").status == "consumed"
    check.close()

