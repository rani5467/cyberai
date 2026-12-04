"""Phase 3A: P0 Security Foundations Regression Test Suite.

Verifies:
1. Production SECRET_KEY handling (fail-closed in production, validation of length/entropy,
   rejection of weak placeholders, dev key persistence and 0600 file permissions).
2. Benchmark API RBAC (anonymous 401 on all endpoints, analyst 403 on sensitive/state-changing,
   analyst 200 on history, admin 200 on all endpoints).
3. Backend Credential Vault (AES-256-GCM encryption, unique nonces, invalid tag on wrong KEK,
   masked preview safety, admin RBAC on vault endpoints, non-leaking audit logs, key rotation).
4. Config Router Security (/config/current returns masked previews with zero plaintext keys,
   /config/update encrypts into vault and never appends raw keys to .env).
"""

import os
import stat
import json
import base64
import tempfile
import pytest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from app.core import config as app_config
from app.core import vault, security
from app.db import models
from app.db.session import SessionLocal, engine, Base
from app.main import app
from fastapi.testclient import TestClient


@pytest.fixture
def test_db():
    """Provide a clean database session for test execution."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def analyst_token(client):
    """Create or retrieve an analyst user and return an access token."""
    db = SessionLocal()
    org = db.query(models.Organization).filter(models.Organization.id == models.LEGACY_ORG_ID).first()
    if not org:
        db.add(models.Organization(id=models.LEGACY_ORG_ID, slug="legacy", name="Legacy Organization"))
        db.commit()
    existing = db.query(models.User).filter(models.User.username == "analyst_p3a").first()
    if not existing:
        existing = models.User(
            username="analyst_p3a",
            hashed_password=security.hash_password("analystpass123"),
            role="analyst",
            plan="enterprise",
            email="analyst@cyberai.local",
            default_org_id=models.LEGACY_ORG_ID,
            default_ws_id=models.LEGACY_WS_ID,
        )
        db.add(existing)
        db.commit()
        db.refresh(existing)
    if not db.query(models.OrganizationMembership).filter_by(user_id=existing.id, organization_id=models.LEGACY_ORG_ID).first():
        db.add(models.OrganizationMembership(
            user_id=existing.id,
            organization_id=models.LEGACY_ORG_ID,
            role="analyst",
            status="active",
        ))
        db.commit()
    db.close()

    response = client.post(
        "/api/auth/login",
        data={"username": "analyst_p3a", "password": "analystpass123"},
    )
    assert response.status_code == 200, f"Analyst login failed: {response.text}"
    return response.json()["access_token"]


@pytest.fixture
def analyst_headers(analyst_token):
    return {"Authorization": f"Bearer {analyst_token}", "X-Organization-ID": models.LEGACY_ORG_ID}


# ==============================================================================
# Suite 1: Secret Key Management
# ==============================================================================

class TestSecretKeyManagement:
    """Test suite for production SECRET_KEY enforcement and dev key handling."""

    def test_production_fails_closed_when_secret_unset(self):
        """In production profile, server must fail closed (RuntimeError) if SECRET_KEY is missing."""
        with patch.object(app_config, "RUNTIME_ENV", "production"):
            with patch.dict(os.environ, {"SECRET_KEY": "", "SECRET_KEY_FILE": ""}, clear=False):
                # Also mock /etc/aegiscore/secret.key non-existence
                with patch("pathlib.Path.exists", return_value=False):
                    with pytest.raises(RuntimeError) as exc_info:
                        app_config._resolve_secret_key()
                    assert "FATAL: AegisCore is configured for production" in str(exc_info.value)

    def test_production_fails_when_secret_too_short(self):
        """In production profile, keys shorter than 32 characters are rejected."""
        with patch.object(app_config, "RUNTIME_ENV", "production"):
            with patch.dict(os.environ, {"SECRET_KEY": "too-short-key-12345"}, clear=False):
                with pytest.raises(ValueError) as exc_info:
                    app_config._resolve_secret_key()
                assert "must be at least 32 characters" in str(exc_info.value)

    @pytest.mark.parametrize("weak_secret", [
        "secret",
        "changeme",
        "admin",
        "12345678901234567890123456789012",
        "cyberai_secret_key_change_me_now",
        "default_secret_key_change_me_please",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",  # low entropy
    ])
    def test_production_fails_when_secret_is_weak_placeholder(self, weak_secret):
        """Known weak, default or low-entropy secrets are rejected in production."""
        with patch.object(app_config, "RUNTIME_ENV", "production"):
            with patch.dict(os.environ, {"SECRET_KEY": weak_secret}, clear=False):
                with pytest.raises(ValueError) as exc_info:
                    app_config._resolve_secret_key()
                assert "insecure or low-entropy default value" in str(exc_info.value) or "must be at least 32 characters" in str(exc_info.value)

    def test_production_succeeds_with_strong_secret(self):
        """Strong cryptographically random 64-char key is accepted in production."""
        strong_key = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        with patch.object(app_config, "RUNTIME_ENV", "production"):
            with patch.dict(os.environ, {"SECRET_KEY": strong_key}, clear=False):
                resolved = app_config._resolve_secret_key()
                assert resolved == strong_key

    def test_secret_key_file_loading_and_permissions_warning(self, tmp_path):
        """Key loaded from SECRET_KEY_FILE, with permission warnings on loose permissions."""
        key_file = tmp_path / "secret.key"
        strong_key = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
        key_file.write_text(strong_key, encoding="utf-8")
        key_file.chmod(0o600)

        with patch.object(app_config, "RUNTIME_ENV", "production"):
            with patch.dict(os.environ, {"SECRET_KEY": "", "SECRET_KEY_FILE": str(key_file)}, clear=False):
                resolved = app_config._resolve_secret_key()
                assert resolved == strong_key

        # Loose permissions check
        key_file.chmod(0o666)
        with pytest.deprecated_call() if False else pytest.warns(UserWarning, match="loose permissions"):
            loaded = app_config._load_secret_from_file(key_file)
            assert loaded == strong_key

    def test_dev_secret_persistence_and_permissions(self, tmp_path):
        """Development mode creates .dev_secret.key with 0600 permissions and reuses it."""
        mock_root = tmp_path / "project_root"
        mock_root.mkdir()
        dev_key_path = mock_root / ".dev_secret.key"

        with patch.object(app_config, "RUNTIME_ENV", "development"):
            with patch.object(app_config, "_PROJECT_ROOT", mock_root):
                with patch.dict(os.environ, {"SECRET_KEY": "", "SECRET_KEY_FILE": ""}, clear=False):
                    with pytest.warns(UserWarning, match="DEVELOPMENT WARNING"):
                        first_key = app_config._resolve_secret_key()

                    assert len(first_key) >= 32
                    assert dev_key_path.exists()
                    # Check 0600 file permissions on POSIX
                    if os.name == "posix":
                        mode = dev_key_path.stat().st_mode & 0o777
                        assert mode == 0o600, f"Expected 0600 permissions, got {oct(mode)}"

                    # Second resolution must reuse the same key without re-generating
                    second_key = app_config._resolve_secret_key()
                    assert second_key == first_key


# ==============================================================================
# Suite 2: Benchmark API Security (RBAC)
# ==============================================================================

class TestBenchmarkApiSecurity:
    """Test suite verifying RBAC enforcement across all Benchmark endpoints."""

    def test_anonymous_access_denied_401(self, client):
        """All benchmark endpoints reject unauthenticated access with 401 Unauthorized."""
        res_manifest = client.get("/api/v1/benchmark/manifest")
        assert res_manifest.status_code == 401, f"Expected 401, got {res_manifest.status_code}"

        res_history = client.get("/api/v1/benchmark/history")
        assert res_history.status_code == 401, f"Expected 401, got {res_history.status_code}"

        res_import = client.post("/api/v1/benchmark/import", json={"observations": []})
        assert res_import.status_code == 401, f"Expected 401, got {res_import.status_code}"

        res_compare = client.post("/api/v1/benchmark/compare", json={"runs": []})
        assert res_compare.status_code == 401, f"Expected 401, got {res_compare.status_code}"

    def test_analyst_access_role_boundaries(self, client, analyst_headers):
        """Analyst can read history (200), but is blocked (403) from manifest, import, compare."""
        # Read-only history is permitted for analyst
        res_history = client.get("/api/v1/benchmark/history", headers=analyst_headers)
        assert res_history.status_code == 200, f"Analyst should access history: {res_history.text}"

        # Sensitive manifest is forbidden for analyst
        res_manifest = client.get("/api/v1/benchmark/manifest", headers=analyst_headers)
        assert res_manifest.status_code == 403, f"Analyst must be denied manifest: {res_manifest.status_code}"

        # State-changing import is forbidden for analyst
        res_import = client.post(
            "/api/v1/benchmark/import",
            json={"observations": []},
            headers=analyst_headers,
        )
        assert res_import.status_code == 403, f"Analyst must be denied import: {res_import.status_code}"

        # Sensitive compare is forbidden for analyst
        res_compare = client.post(
            "/api/v1/benchmark/compare",
            json={"runs": []},
            headers=analyst_headers,
        )
        assert res_compare.status_code == 403, f"Analyst must be denied compare: {res_compare.status_code}"

    def test_admin_access_allowed_200(self, client, auth_headers):
        """Admin has full access to all benchmark endpoints."""
        res_manifest = client.get("/api/v1/benchmark/manifest", headers=auth_headers)
        assert res_manifest.status_code == 200, f"Admin manifest failed: {res_manifest.text}"
        data = res_manifest.json()
        assert "target_name" in data
        assert "ground_truth_items" in data

        res_history = client.get("/api/v1/benchmark/history", headers=auth_headers)
        assert res_history.status_code == 200

        # Import an evaluation record
        import_payload = {
            "run_id": "test_run_admin_001",
            "observations": [
                {
                    "observation_type": "finding",
                    "id": "GT-SQLI-001",
                    "details": {"query": "' OR 1=1--"},
                }
            ],
            "tool_call_count": 5,
            "elapsed_seconds": 12.5,
        }
        res_import = client.post(
            "/api/v1/benchmark/import",
            json=import_payload,
            headers=auth_headers,
        )
        assert res_import.status_code == 200, f"Admin import failed: {res_import.text}"
        run_data = res_import.json()
        assert run_data["run_id"] == "test_run_admin_001"

        # Compare endpoint
        res_compare = client.post(
            "/api/v1/benchmark/compare",
            json={"runs": [run_data]},
            headers=auth_headers,
        )
        assert res_compare.status_code == 200, f"Admin compare failed: {res_compare.text}"


# ==============================================================================
# Suite 3: Credential Vault AES-256-GCM
# ==============================================================================

class TestCredentialVault:
    """Test suite verifying AES-256-GCM vault security, nonces, and access control."""

    def test_aes_256_gcm_roundtrip(self, test_db):
        """Stored secret is encrypted and deciphers to exact plaintext."""
        raw_secret = "AIzaSyD-live-test-gemini-key-987654321"
        cred = vault.store_secret(test_db, "gemini", raw_secret, user="admin_user", organization_id=models.LEGACY_ORG_ID)
        assert cred.provider == "gemini"
        assert cred.ciphertext != raw_secret
        assert cred.ciphertext != ""
        assert len(base64.b64decode(cred.nonce)) == 12

        decrypted = vault.retrieve_secret(test_db, "gemini", organization_id=models.LEGACY_ORG_ID)
        assert decrypted == raw_secret

    def test_unique_nonce_per_encryption(self, test_db):
        """Repeated encryption of identical plaintext produces different nonces and ciphertexts."""
        secret = "sk-ant-api03-identical-plaintext-secret-12345"
        cred1 = vault.store_secret(test_db, "anthropic", secret, user="admin_user", organization_id=models.LEGACY_ORG_ID)
        nonce1 = cred1.nonce
        cipher1 = cred1.ciphertext

        cred2 = vault.store_secret(test_db, "anthropic", secret, user="admin_user", organization_id=models.LEGACY_ORG_ID)
        nonce2 = cred2.nonce
        cipher2 = cred2.ciphertext

        assert nonce1 != nonce2, "Nonce reuse detected!"
        assert cipher1 != cipher2, "Ciphertext collision detected for identical plaintext!"

    def test_decryption_fails_with_wrong_kek_or_tampered_ciphertext(self, test_db):
        """Tampered ciphertext or incorrect KEK causes GCM authentication tag failure."""
        vault.store_secret(test_db, "claude", "sk-ant-test-secret-value-123", user="admin", organization_id=models.LEGACY_ORG_ID)
        cred = test_db.query(models.VaultCredential).filter(models.VaultCredential.provider == "claude").first()

        # Decrypt with wrong KEK
        wrong_kek = os.urandom(32)
        wrong_gcm = AESGCM(wrong_kek)
        nonce_bytes = base64.b64decode(cred.nonce)
        cipher_bytes = base64.b64decode(cred.ciphertext)
        aad = vault._get_aad("claude")

        with pytest.raises(InvalidTag):
            wrong_gcm.decrypt(nonce_bytes, cipher_bytes, aad)

        # Decrypt with tampered ciphertext on correct KEK
        correct_kek = vault._kms_provider.get_master_key(key_version=1)
        correct_gcm = AESGCM(correct_kek)
        tampered_cipher = bytearray(cipher_bytes)
        tampered_cipher[0] ^= 0xFF  # flip bit
        with pytest.raises(InvalidTag):
            correct_gcm.decrypt(nonce_bytes, bytes(tampered_cipher), aad)

    def test_vault_status_never_exposes_plaintext(self, test_db):
        """Vault status returns masked preview and configuration flags, never plaintext keys."""
        secret = "AIzaSyD-unmasked-gemini-secret-token"
        vault.store_secret(test_db, "gemini", secret, user="admin", organization_id=models.LEGACY_ORG_ID)

        status_dict = vault.get_vault_status(test_db, organization_id=models.LEGACY_ORG_ID)
        assert "gemini" in status_dict
        gemini_info = status_dict["gemini"]
        assert gemini_info["configured"] is True
        assert secret not in json.dumps(status_dict)
        assert gemini_info["masked_preview"].startswith("AIza")
        assert "..." in gemini_info["masked_preview"]

    def test_vault_endpoints_rbac(self, client, analyst_headers, auth_headers):
        """Vault endpoints enforce strict admin-only authorization."""
        # 1. Anonymous access
        assert client.get("/api/v1/config/vault/status").status_code == 401
        assert client.post("/api/v1/config/vault/credentials", json={"provider": "ollama", "secret": "k"}).status_code == 401
        assert client.delete("/api/v1/config/vault/credentials/ollama").status_code == 401

        # 2. Analyst access (forbidden)
        assert client.get("/api/v1/config/vault/status", headers=analyst_headers).status_code == 403
        assert client.post(
            "/api/v1/config/vault/credentials",
            json={"provider": "ollama", "secret": "k"},
            headers=analyst_headers,
        ).status_code == 403
        assert client.delete("/api/v1/config/vault/credentials/ollama", headers=analyst_headers).status_code == 403

        # 3. Admin access (allowed)
        res_post = client.post(
            "/api/v1/config/vault/credentials",
            json={"provider": "grok", "secret": "xai-test-secret-key-12345"},
            headers=auth_headers,
        )
        assert res_post.status_code == 200
        assert res_post.json()["provider"] == "grok"

        res_get = client.get("/api/v1/config/vault/status", headers=auth_headers)
        assert res_get.status_code == 200
        assert res_get.json()["providers"]["grok"]["configured"] is True

        res_del = client.delete("/api/v1/config/vault/credentials/grok", headers=auth_headers)
        assert res_del.status_code == 200

        # Non-existent credential returns 404
        assert client.delete("/api/v1/config/vault/credentials/nonexistent", headers=auth_headers).status_code == 404

    def test_vault_audit_logging_no_leakage(self, test_db):
        """Audit log records vault lifecycle actions without containing raw secrets."""
        secret_raw = "super-secret-sensitive-api-token-999"
        vault.store_secret(test_db, "virustotal", secret_raw, user="secops_admin", organization_id=models.LEGACY_ORG_ID)
        vault.delete_secret(test_db, "virustotal", user="secops_admin", organization_id=models.LEGACY_ORG_ID)

        audit_entries = (
            test_db.query(models.AuditLog)
            .filter(models.AuditLog.target == "virustotal")
            .all()
        )
        assert len(audit_entries) >= 2
        actions = [entry.action for entry in audit_entries]
        assert "vault_credential_stored" in actions
        assert "vault_credential_revoked" in actions

        for entry in audit_entries:
            assert secret_raw not in (entry.command or "")
            assert secret_raw not in (entry.target or "")
            assert secret_raw not in (entry.action or "")

    def test_vault_key_rotation(self, test_db):
        """Key rotation successfully migrates ciphertexts to a new KEK."""
        old_kek = os.urandom(32)
        new_kek = os.urandom(32)

        # Store with old KEK
        secret1 = "sk-deepseek-initial-key-value-11111"
        secret2 = "sk-claude-initial-key-value-22222"

        gcm_old = AESGCM(old_kek)
        nonce1 = os.urandom(12)
        aad1 = vault._get_aad("deepseek")
        cipher1 = gcm_old.encrypt(nonce1, secret1.encode("utf-8"), aad1)
        nonce2 = os.urandom(12)
        aad2 = vault._get_aad("claude")
        cipher2 = gcm_old.encrypt(nonce2, secret2.encode("utf-8"), aad2)

        cred1 = models.VaultCredential(
            provider="deepseek",
            ciphertext=base64.b64encode(cipher1).decode("ascii"),
            nonce=base64.b64encode(nonce1).decode("ascii"),
            masked_preview=vault.mask_secret(secret1),
            key_version=1,
            created_by="system",
        )
        cred2 = models.VaultCredential(
            provider="claude",
            ciphertext=base64.b64encode(cipher2).decode("ascii"),
            nonce=base64.b64encode(nonce2).decode("ascii"),
            masked_preview=vault.mask_secret(secret2),
            key_version=1,
            created_by="system",
        )
        test_db.add_all([cred1, cred2])
        test_db.commit()

        # Perform rotation
        rotated_count = vault.rotate_vault_keys(test_db, old_kek, new_kek, user="rotator")
        assert rotated_count == 2

        # Verify new KEK can decrypt and old KEK fails
        test_db.refresh(cred1)
        test_db.refresh(cred2)

        gcm_new = AESGCM(new_kek)
        dec1 = gcm_new.decrypt(base64.b64decode(cred1.nonce), base64.b64decode(cred1.ciphertext), aad1)
        assert dec1.decode("utf-8") == secret1

        dec2 = gcm_new.decrypt(base64.b64decode(cred2.nonce), base64.b64decode(cred2.ciphertext), aad2)
        assert dec2.decode("utf-8") == secret2

        # Verify old KEK now fails
        with pytest.raises(InvalidTag):
            gcm_old.decrypt(base64.b64decode(cred1.nonce), base64.b64decode(cred1.ciphertext), aad1)


# ==============================================================================
# Suite 4: Config Router Security
# ==============================================================================

class TestConfigRouterSecurity:
    """Test suite verifying config endpoint sanitization and vault integration."""

    def test_config_current_zero_plaintext_keys(self, client, auth_headers):
        """GET /config/current never exposes plaintext provider keys."""
        res = client.get("/api/v1/config/current", headers=auth_headers)
        assert res.status_code == 200
        data = res.json()

        secret_fields = [
            "geminiKey", "claudeKey", "deepseekKey", "virustotalKey",
            "hexstrikeApiKey", "ollamaCloudKey", "grokKey"
        ]
        for field in secret_fields:
            val = data.get(field, "")
            assert val == "", f"Plaintext secret exposed in config field '{field}': {val}"

        # Masked indicators must exist
        assert "geminiKeyConfigured" in data
        assert "geminiKeyMasked" in data

    def test_config_update_stores_in_vault_and_avoids_env_leakage(self, client, auth_headers, test_db):
        """Updating credentials via /config/update encrypts into vault without writing to .env."""
        new_secret = "AIzaSyD-updated-via-config-route-12345"
        payload = {"geminiKey": new_secret}

        res = client.post("/api/v1/config/update", json=payload, headers=auth_headers)
        assert res.status_code == 200

        # Retrieve secret from vault
        retrieved = vault.retrieve_secret(test_db, "gemini", organization_id=models.LEGACY_ORG_ID)
        assert retrieved == new_secret

        # Ensure .env was not modified to write this secret
        if app_config.ENV_FILE.exists():
            env_content = app_config.ENV_FILE.read_text(encoding="utf-8")
            assert new_secret not in env_content, "Plaintext secret was written to .env file!"
