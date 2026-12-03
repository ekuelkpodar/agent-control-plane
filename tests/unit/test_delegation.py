"""Unit: delegation tokens — narrow-only, tenant-bound, short-lived."""


import pytest

from acp.core.errors import PolicyDenied
from acp.governance.delegation import DelegationIssuer


def _issuer():
    return DelegationIssuer()


def _issue(issuer, **kw):
    kw.setdefault("tenant_id", "t1")
    kw.setdefault("subject", "user-1")
    kw.setdefault("actor_agent_id", "agent-1")
    kw.setdefault("task_id", "task-1")
    kw.setdefault("scope_tools", ["tool-a", "tool-b"])
    kw.setdefault("audience", DelegationIssuer.AUDIENCE)
    return issuer.issue(**kw)


def test_issue_and_validate():
    issuer = _issuer()
    issued = _issue(issuer)
    claims = issuer.validate(issued["token"], tenant_id="t1")
    assert claims["sub"] == "user-1"
    assert claims["act"] == {"sub": "agent-1"}  # RFC 8693 actor claim
    assert set(claims["scope_tools"]) == {"tool-a", "tool-b"}


def test_tenant_mismatch_fails_closed():
    issuer = _issuer()
    issued = _issue(issuer)
    with pytest.raises(PolicyDenied):
        issuer.validate(issued["token"], tenant_id="t2")


def test_revoked_token_rejected():
    issuer = _issuer()
    issued = _issue(issuer)
    with pytest.raises(PolicyDenied):
        issuer.validate(issued["token"], tenant_id="t1", revoked_jtis={issued["jti"]})


def test_expired_token_rejected():
    issuer = _issuer()
    issued = _issue(issuer, ttl_seconds=-1)
    with pytest.raises(PolicyDenied):
        issuer.validate(issued["token"], tenant_id="t1")


def test_narrow_may_only_narrow():
    issuer = _issuer()
    parent = _issue(issuer)["claims"]
    child = DelegationIssuer.narrow(parent, ["tool-a"])
    assert child["scope_tools"] == ["tool-a"]
    assert child["parent_jti"] == parent["jti"]
    with pytest.raises(PolicyDenied):
        DelegationIssuer.narrow(parent, ["tool-a", "tool-c"])  # widening blocked


def test_tampered_token_rejected():
    issuer = _issuer()
    issued = _issue(issuer)
    bad = issued["token"][:-4] + "xxxx"
    with pytest.raises(PolicyDenied):
        issuer.validate(bad, tenant_id="t1")


def test_token_from_another_issuer_rejected():
    """Asymmetric signing: a token signed by any other key is refused."""
    issued = _issue(DelegationIssuer())
    with pytest.raises(PolicyDenied):
        _issuer().validate(issued["token"], tenant_id="t1")


def test_jwks_publishes_the_verification_key():
    import jwt

    issuer = _issuer()
    issued = _issue(issuer)
    jwk = issuer.jwks()["keys"][0]
    assert jwk["kid"] == issuer.key_id and jwk["alg"] == "EdDSA"
    key = jwt.PyJWK.from_dict(jwk).key
    claims = jwt.decode(issued["token"], key, algorithms=["EdDSA"],
                        audience=DelegationIssuer.AUDIENCE)
    assert claims["jti"] == issued["jti"]


def test_revocation_is_checked_against_the_database():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from acp.core.utils import new_id, utcnow
    from acp.db.models import Base, Delegation

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    issuer = _issuer()
    issued = _issue(issuer)
    # Not recorded => unknown => denied.
    with pytest.raises(PolicyDenied):
        issuer.validate(issued["token"], tenant_id="t1", session=session)
    row = Delegation(id=new_id(), tenant_id="t1", jti=issued["jti"], subject="user-1",
                     actor_agent_id="agent-1", task_id="task-1", scope_tools=["tool-a"],
                     audience=DelegationIssuer.AUDIENCE, expires_at=utcnow())
    session.add(row)
    session.flush()
    assert issuer.validate(issued["token"], tenant_id="t1", session=session)["jti"] == issued["jti"]
    row.revoked = True
    session.flush()
    with pytest.raises(PolicyDenied):
        issuer.validate(issued["token"], tenant_id="t1", session=session)
