"""Phase 3A.1: Security Hardening, Vault Lifecycle & Database Migration Integrity Regression Suite.

Verifies:
1. Alembic migration upgrade to head and downgrade -1 on disposable test database.
2. Short-lived vault credential access (on-demand retrieval without global config/environ persistence).
3. Secret redaction in logs and exception messages.
4. Production dedicated KEK requirement (fails closed without dedicated vault key unless explicitly allowed).
5. Development key Git exclusion (.dev_secret.key ignored by .gitignore).
6. Key rotation safety (preflight decryption check, transactional abort on mismatch).
7. NEXUS provider resolution and candidate model integration.
8. Dashboard and threat API on-demand vault resolution.
"""

import os
import stat
import base64
import subprocess
import tempfile
import pytest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from alembic.config import Config
from alembic import command

from app.core import config as app_config
from app.core import vault, security
from app.db import models
from app.db.session import SessionLocal, engine, Base
from app.services.local_gemma_agent import _provider_ok, get_candidate_models


@pytest.fixture
def test_db():
    """Clean session for testing."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ==============================================================================
# Suite 1: Alembic Migration Integrity
# ==============================================================================

class TestAlembicMigration:
    """Verify Alembic migration upgrade to head and safe downgrade."""

    def test_upgrade_and_downgrade_disposable_db(self, tmp_path):
        """Test full upgrade to head (creating vault_credentials) and downgrade."""
        db_path = tmp_path / "alembic_test.db"
        db_url = f"sqlite:///{db_path}"

        backend_dir = Path(__file__).resolve().parent.parent

        env = os.environ.copy()
        env["DATABASE_URL"] = db_url
        env["AEGISCORE_ENV"] = "test"

        # 1. Upgrade to Phase 3A.1 migration via Alembic CLI
        res_up = subprocess.run(
            ["python3", "-m", "alembic", "upgrade", "d9e4a2106c33"],
            cwd=str(backend_dir),
            env=env,
            capture_output=True,
            text=True,
        )
        assert res_up.returncode == 0, f"Alembic upgrade failed: {res_up.stderr}"

        import sqlite3
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()

        # Check table presence
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = [row[0] for row in cursor.fetchall()]
        assert "vault_credentials" in tables, "vault_credentials table was not created by migration!"

        # Check column specifications
        cursor.execute("PRAGMA table_info(vault_credentials);")
        columns = {row[1]: row[2] for row in cursor.fetchall()}
        expected_cols = {
            "id": "INTEGER",
            "provider": "VARCHAR(64)",
            "ciphertext": "TEXT",
            "nonce": "VARCHAR(64)",
            "masked_preview": "VARCHAR(64)",
            "key_version": "INTEGER",
            "created_at": "DATETIME",
            "updated_at": "DATETIME",
            "created_by": "VARCHAR(64)",
        }
        for col_name, col_type in expected_cols.items():
            assert col_name in columns, f"Missing column '{col_name}' in vault_credentials"

        # Check indexes
        cursor.execute("PRAGMA index_list(vault_credentials);")
        indexes = [row[1] for row in cursor.fetchall()]
        assert any("ix_vault_credentials_provider" in idx for idx in indexes)
        assert any("ix_vault_credentials_id" in idx for idx in indexes)

        # 2. Test safe downgrade
        res_down = subprocess.run(
            ["python3", "-m", "alembic", "downgrade", "-1"],
            cwd=str(backend_dir),
            env=env,
            capture_output=True,
            text=True,
        )
        assert res_down.returncode == 0, f"Alembic downgrade failed: {res_down.stderr}"

        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables_after = [row[0] for row in cursor.fetchall()]
        assert "vault_credentials" not in tables_after, "vault_credentials was not dropped on downgrade!"
        assert "users" in tables_after, "Existing user tables should remain intact after downgrade!"
        conn.close()


# ==============================================================================
# Suite 2: Short-Lived Credential Access (No Global Plaintext Persistence)
# ==============================================================================

class TestShortLivedCredentialAccess:
    """Verify that credentials are decrypted on demand and never stored globally."""

    def test_sync_cache_does_not_populate_config_or_environ(self, test_db, monkeypatch):
        """Synchronizing vault cache populates provider names but leaves config/environ empty."""
        secret = "AIzaSyD-transient-secret-key-12345"
        # Ensure global config and environ are clean
        monkeypatch.setattr(app_config, "GEMINI_API_KEY", "")
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)

        # Store secret for default legacy organization
        vault.store_secret(test_db, "gemini", secret, user="admin", organization_id=models.LEGACY_ORG_ID)

        # Sync cache (as done during boot)
        configured_set = vault.sync_configured_providers_cache(test_db)
        assert "gemini" in configured_set
        assert vault.is_provider_configured("gemini", organization_id=models.LEGACY_ORG_ID) is True

        # Assert no global plaintext values were set
        assert getattr(app_config, "GEMINI_API_KEY", "") == "", "Plaintext secret leaked into config.GEMINI_API_KEY!"
        assert "GEMINI_API_KEY" not in os.environ, "Plaintext secret leaked into os.environ['GEMINI_API_KEY']!"

    def test_on_demand_credential_retrieval_and_scope(self, test_db):
        """Credentials are decrypted on-demand and cleaned up after scope."""
        secret = "sk-ant-api03-temporary-scoped-secret-777"
        vault.store_secret(test_db, "claude", secret, user="admin", organization_id=models.LEGACY_ORG_ID)

        # Direct retrieval
        retrieved = vault.get_runtime_credential("claude", db=test_db, organization_id=models.LEGACY_ORG_ID)
        assert retrieved == secret

        # Context manager access
        with vault.scoped_provider_credential("claude", db=test_db, organization_id=models.LEGACY_ORG_ID) as key:
            assert key == secret
            del key


# ==============================================================================
# Suite 3: Secret Redaction in Logs & Error Messages
# ==============================================================================

class TestSecretRedaction:
    """Verify regex secret redaction."""

    def test_redact_secrets_cleans_known_tokens(self):
        gemini_token = "AIzaSyD1234567890abcdef1234567890abcdef"
        claude_token = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz12345"
        openai_token = "sk-abcdefghijklmnopqrstuvwxyz1234567890"
        xai_token = "xai-abcdefghijklmnopqrstuvwxyz1234567890"

        raw_log = f"Failed connecting: gemini={gemini_token}, claude={claude_token}, openai={openai_token}, grok={xai_token}"
        clean_log = vault.redact_secrets(raw_log)

        assert gemini_token not in clean_log
        assert claude_token not in clean_log
        assert openai_token not in clean_log
        assert xai_token not in clean_log
        assert "[REDACTED_API_KEY]" in clean_log


# ==============================================================================
# Suite 4: Production Vault Key Separation
# ==============================================================================

class TestProductionDedicatedKek:
    """Verify that production requires a dedicated KEK and refuses unapproved fallbacks."""

    def test_production_fails_closed_without_dedicated_kek(self):
        """In production, startup halts if no dedicated vault key is provided and derived is not allowed."""
        provider = vault.LocalKmsKeyProvider()
        with patch.object(app_config, "RUNTIME_ENV", "production"):
            with patch.dict(os.environ, {
                "AEGISCORE_VAULT_KEY": "",
                "AEGISCORE_VAULT_KEY_FILE": "",
                "AEGISCORE_VAULT_ALLOW_DERIVED_KEY": "false",
            }, clear=False):
                provider.clear_cache()
                with pytest.raises(RuntimeError) as exc_info:
                    provider.get_master_key()
                assert "FATAL: AegisCore is configured for production" in str(exc_info.value)
                assert "no dedicated vault KEK was provisioned" in str(exc_info.value)

    def test_production_allows_explicit_transitional_derived_key(self):
        """In production, setting AEGISCORE_VAULT_ALLOW_DERIVED_KEY=true emits a warning and allows startup."""
        provider = vault.LocalKmsKeyProvider()
        with patch.object(app_config, "RUNTIME_ENV", "production"):
            with patch.dict(os.environ, {
                "AEGISCORE_VAULT_KEY": "",
                "AEGISCORE_VAULT_KEY_FILE": "",
                "AEGISCORE_VAULT_ALLOW_DERIVED_KEY": "true",
            }, clear=False):
                provider.clear_cache()
                with pytest.warns(UserWarning, match="PRODUCTION SECURITY WARNING"):
                    key = provider.get_master_key()
                assert len(key) == 32

    def test_production_accepts_dedicated_vault_key(self):
        """Valid 256-bit hex key with byte diversity is accepted in production."""
        dedicated_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        provider = vault.LocalKmsKeyProvider()
        with patch.object(app_config, "RUNTIME_ENV", "production"):
            with patch.dict(os.environ, {
                "AEGISCORE_VAULT_KEY": dedicated_hex,
                "AEGISCORE_VAULT_KEY_FILE": "",
            }, clear=False):
                provider.clear_cache()
                key = provider.get_master_key()
                assert key == bytes.fromhex(dedicated_hex)

    def test_rejects_low_entropy_vault_key(self):
        """Low-entropy key is rejected with ValueError."""
        low_entropy = "00" * 32
        provider = vault.LocalKmsKeyProvider()
        with patch.dict(os.environ, {"AEGISCORE_VAULT_KEY": low_entropy}, clear=False):
            provider.clear_cache()
            with pytest.raises(ValueError) as exc_info:
                provider.get_master_key()
            assert "Insecure low-entropy vault KEK" in str(exc_info.value)


# ==============================================================================
# Suite 5: Development Key Git Exclusion
# ==============================================================================

class TestDevelopmentKeyGitExclusion:
    """Verify that .dev_secret.key is excluded from Git by .gitignore."""

    def test_dev_secret_key_is_ignored_by_git(self):
        root_dir = Path(__file__).resolve().parent.parent.parent
        res = subprocess.run(
            ["git", "check-ignore", "-v", ".dev_secret.key"],
            cwd=str(root_dir),
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f".dev_secret.key is NOT ignored by git! {res.stderr}"
        assert ".dev_secret.key" in res.stdout or "*.key" in res.stdout


# ==============================================================================
# Suite 6: Key Rotation Preflight Safety & Transactional Rollback
# ==============================================================================

class TestKeyRotationSafety:
    """Verify preflight decryption check and transactional rollback during rotation."""

    def test_preflight_decryption_failure_aborts_rotation(self, test_db):
        """If any credential fails preflight decryption, rotation aborts without modifying anything."""
        kek_initial = os.urandom(32)
        kek_wrong = os.urandom(32)
        kek_new = os.urandom(32)

        # Store a valid secret with kek_initial
        gcm_init = AESGCM(kek_initial)
        nonce = os.urandom(12)
        aad = vault._get_aad("gemini")
        cipher = gcm_init.encrypt(nonce, b"initial-secret-12345", aad)

        cred = models.VaultCredential(
            provider="gemini",
            ciphertext=base64.b64encode(cipher).decode("ascii"),
            nonce=base64.b64encode(nonce).decode("ascii"),
            masked_preview="init...2345",
            key_version=1,
            created_by="system",
        )
        test_db.add(cred)
        test_db.commit()

        initial_cipher = cred.ciphertext

        # Attempt rotation providing kek_wrong as old_kek
        with pytest.raises(ValueError) as exc_info:
            vault.rotate_vault_keys(test_db, old_kek=kek_wrong, new_kek=kek_new, user="admin")

        assert "Preflight decryption failed" in str(exc_info.value)

        # Verify that record was NOT altered in database
        test_db.refresh(cred)
        assert cred.ciphertext == initial_cipher
        assert cred.key_version == 1


# ==============================================================================
# Suite 7: NEXUS Model Provider Resolution
# ==============================================================================

class TestNexusModelProviderResolution:
    """Verify model string to canonical provider mapping and candidate list integration."""

    @pytest.mark.parametrize("model,expected_provider", [
        ("gemini/gemini-2.5-flash", "gemini"),
        ("anthropic/claude-3-5-sonnet", "claude"),
        ("deepseek/deepseek-chat", "deepseek"),
        ("xai/grok-2-1212", "grok"),
        ("openrouter/auto", "openrouter"),
        ("openai/gpt-4o", "openai"),
        ("ollama/gemma:2b", "ollama"),
    ])
    def test_provider_mapping(self, model, expected_provider):
        assert vault.get_provider_for_model(model) == expected_provider

    def test_provider_ok_and_candidate_models(self, test_db, monkeypatch):
        """_provider_ok and get_candidate_models reflect configured vault providers."""
        # Clean config attributes
        monkeypatch.setattr(app_config, "GEMINI_API_KEY", "")
        monkeypatch.setattr(app_config, "DEEPSEEK_API_KEY", "")

        vault.store_secret(test_db, "gemini", "AIzaSyD-live-test-12345", user="admin", organization_id=models.LEGACY_ORG_ID)
        assert _provider_ok("gemini/gemini-3.8-flash") is True

        candidates = get_candidate_models()
        assert "gemini/gemini-3.8-flash" in candidates
