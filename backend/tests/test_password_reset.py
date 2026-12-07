from datetime import timedelta
from unittest.mock import AsyncMock, MagicMock, patch
from fastapi.testclient import TestClient

from app.main import app
from app.models.models import User
from app.core.database import get_db
from app.core.security import (
    create_access_token,
    create_password_reset_token,
    get_password_hash_sync,
    verify_password_sync,
)
from app.api.auth import _rate_limits

client = TestClient(app)


def _clear_rate_limits():
    _rate_limits.clear()


def test_forgot_password_existing_user_sends_reset_email_with_safe_origin():
    _clear_rate_limits()
    user = User(
        id=1,
        email="owner@example.com",
        hashed_password=get_password_hash_sync("OldPassword123"),
    )
    mock_db = AsyncMock()
    res_user = MagicMock()
    res_user.scalars.return_value.first.return_value = user
    mock_db.execute.return_value = res_user

    app.dependency_overrides[get_db] = lambda: mock_db
    try:
        with patch("app.api.auth.send_password_reset_email", new_callable=AsyncMock) as mock_send:
            resp = client.post(
                "/auth/forgot-password",
                json={"email": "  OWNER@example.com  "},
                headers={"Origin": "http://localhost:5173"},
            )
            assert resp.status_code == 200
            assert "if an account with that email exists" in resp.json()["message"].lower()
            mock_send.assert_awaited_once()
            sent_to, reset_url = mock_send.await_args.args
            assert sent_to == "owner@example.com"
            assert reset_url.startswith("http://localhost:5173/reset-password?token=")
    finally:
        app.dependency_overrides.clear()


def test_forgot_password_rejects_untrusted_origin_and_unknown_email():
    _clear_rate_limits()
    user = User(
        id=1,
        email="owner@example.com",
        hashed_password=get_password_hash_sync("OldPassword123"),
    )
    mock_db = AsyncMock()
    res_user = MagicMock()
    res_user.scalars.return_value.first.return_value = user
    mock_db.execute.return_value = res_user

    app.dependency_overrides[get_db] = lambda: mock_db
    try:
        with patch("app.api.auth.send_password_reset_email", new_callable=AsyncMock) as mock_send:
            resp = client.post(
                "/auth/forgot-password",
                json={"email": "owner@example.com"},
                headers={"Origin": "https://evil-phishing.example.com"},
            )
            assert resp.status_code == 200
            _, reset_url = mock_send.await_args.args
            assert reset_url.startswith("https://uptime-sentinel-six.vercel.app/reset-password?token=")

        # Unknown email returns identical 200 without sending email
        res_missing = MagicMock()
        res_missing.scalars.return_value.first.return_value = None
        mock_db.execute.return_value = res_missing

        with patch("app.api.auth.send_password_reset_email", new_callable=AsyncMock) as mock_send_missing:
            resp_missing = client.post(
                "/auth/forgot-password",
                json={"email": "nobody@example.com"},
            )
            assert resp_missing.status_code == 200
            assert resp_missing.json() == resp.json()
            mock_send_missing.assert_not_called()
    finally:
        app.dependency_overrides.clear()


def test_reset_password_updates_hash_and_invalidates_token_reuse():
    _clear_rate_limits()
    old_hash = get_password_hash_sync("OldPassword123")
    user = User(id=7, email="reset@example.com", hashed_password=old_hash)
    token = create_password_reset_token(user.id, user.hashed_password)

    mock_db = AsyncMock()
    mock_db.get.return_value = user

    app.dependency_overrides[get_db] = lambda: mock_db
    try:
        # 1. Valid reset succeeds
        resp = client.post(
            "/auth/reset-password",
            json={"token": token, "new_password": "BrandNewPassword456"},
        )
        assert resp.status_code == 200
        assert verify_password_sync("BrandNewPassword456", user.hashed_password)
        mock_db.commit.assert_awaited_once()

        # 2. Reusing the exact same token must fail because password fingerprint changed
        reuse_resp = client.post(
            "/auth/reset-password",
            json={"token": token, "new_password": "AnotherPassword789"},
        )
        assert reuse_resp.status_code == 400
    finally:
        app.dependency_overrides.clear()


def test_reset_token_cannot_authenticate_and_login_token_cannot_reset():
    _clear_rate_limits()
    user = User(
        id=9,
        email="scope@example.com",
        hashed_password=get_password_hash_sync("StrongPass123"),
    )
    reset_token = create_password_reset_token(user.id, user.hashed_password)
    expired_token = create_password_reset_token(
        user.id, user.hashed_password, expires_delta=timedelta(minutes=-1)
    )
    login_token = create_access_token({"sub": str(user.id)})

    mock_db = AsyncMock()
    mock_db.get.return_value = user

    app.dependency_overrides[get_db] = lambda: mock_db
    try:
        # Reset JWT must be rejected as an API Bearer token
        me_resp = client.get("/auth/me", headers={"Authorization": f"Bearer {reset_token}"})
        assert me_resp.status_code == 401

        # Regular login JWT must be rejected by reset-password
        bad_reset = client.post(
            "/auth/reset-password",
            json={"token": login_token, "new_password": "NewPassword123"},
        )
        assert bad_reset.status_code == 400

        # Expired reset JWT must be rejected
        expired_reset = client.post(
            "/auth/reset-password",
            json={"token": expired_token, "new_password": "NewPassword123"},
        )
        assert expired_reset.status_code == 400
    finally:
        app.dependency_overrides.clear()
