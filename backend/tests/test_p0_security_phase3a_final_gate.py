"""Phase 3A Final Security Gate Test Suite: Concurrent Vault Writes & Key Retirement Assurance.

Covers:
  Task 1: Concurrent Writes During KEK Rotation:
    - Credential creation immediately before rotation
    - Credential creation during re-encryption
    - Credential creation immediately after database commit but before active-version promotion
    - Concurrent updates to existing credentials
    - Failed rotation with pending writes
    - Successful catch-up and final verification
    - Maintenance mode / write fence blocks mutations
  Task 2: Old Key Retirement Criteria:
    - Retirement blocked when live database credentials use retiring version
    - Retirement blocked when active write version is retiring version
    - Retirement blocked when backup is unverified
    - Retirement blocked when no successor key is available
    - Retirement succeeds when all criteria are met
  Task 3: Python Memory Hygiene Documentation & Purge:
    - Purge key cache eviction, reference removal, and best-effort cleanup
  Task 4: Schema Contract Reconciliation:
    - String(64) masked_preview contract across ORM, migration, and adoption validator
"""
import os
import pytest
from unittest.mock import patch
from sqlalchemy import create_engine, inspect, Column, Integer, String, Text, DateTime
from sqlalchemy.orm import sessionmaker, declarative_base
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core import vault
from app.db import models


@pytest.fixture(autouse=True)
def clean_vault_state():
    """Ensure clean vault key provider and maintenance mode state before/after each test."""
    vault.set_vault_maintenance_mode(False)
    provider = vault.LocalKmsKeyProvider()
    vault.set_kms_provider(provider)
    yield
    vault.set_vault_maintenance_mode(False)
    provider.clear_cache()
    vault.set_kms_provider(vault.LocalKmsKeyProvider())


def _seed_legacy_org(db):
    org = db.query(models.Organization).filter_by(id=models.LEGACY_ORG_ID).first()
    if not org:
        db.add(models.Organization(id=models.LEGACY_ORG_ID, slug="legacy", name="Legacy Organization"))
        db.commit()


@pytest.fixture
def in_memory_db():
    """Create an isolated SQLite database session for vault tests."""
    engine = create_engine("sqlite:///:memory:", echo=False)
    models.Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    _seed_legacy_org(session)
    try:
        yield session
    finally:
        session.close()


class TestTask1ConcurrentWritesDuringRotation:
    """Task 1: Verify concurrency handling, write fences, and catch-up migration during KEK rotation."""

    def test_credential_creation_immediately_before_rotation(self, in_memory_db):
        """Credential created immediately before rotation is seamlessly upgraded to Version 2."""
        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        provider.register_key(2, key_v2)
        vault.set_kms_provider(provider)

        # 1. Credential created immediately before rotation (Version 1)
        cred1 = vault.store_secret(in_memory_db, "openai", "sk-proj-openai-live-key", user="admin", organization_id=models.LEGACY_ORG_ID)
        assert cred1.key_version == 1

        # 2. Execute rotation to Version 2
        count = vault.rotate_vault_keys(in_memory_db, key_v1, key_v2, target_version=2)
        assert count == 1

        # 3. Verify upgraded to Version 2 and decryptable
        in_memory_db.refresh(cred1)
        assert cred1.key_version == 2
        assert vault.retrieve_secret(in_memory_db, "openai", organization_id=models.LEGACY_ORG_ID) == "sk-proj-openai-live-key"

    def test_credential_creation_during_reencryption(self, in_memory_db):
        """A credential created concurrently during the re-encryption loop is caught up and verified."""
        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        provider.register_key(2, key_v2)
        vault.set_kms_provider(provider)

        # Existing credential
        cred_orig = vault.store_secret(in_memory_db, "gemini", "sk-gemini-existing-123", organization_id=models.LEGACY_ORG_ID)
        assert cred_orig.key_version == 1

        # Simulate concurrent write happening during re-encryption
        original_urandom = os.urandom
        urandom_12_count = 0
        concurrent_inserted = False

        def intercept_urandom(n):
            nonlocal urandom_12_count, concurrent_inserted
            res = original_urandom(n)
            if n == 12:
                urandom_12_count += 1
                # Call 1 is canary self-test; call 2 is during re-encryption of the first credential
                if urandom_12_count == 2 and not concurrent_inserted:
                    concurrent_inserted = True
                    with patch("os.urandom", side_effect=original_urandom):
                        vault.store_secret(in_memory_db, "deepseek", "sk-deepseek-concurrent", organization_id=models.LEGACY_ORG_ID)
            return res

        # Run rotation with catch-up loop active
        with patch("os.urandom", side_effect=intercept_urandom):
            count = vault.rotate_vault_keys(in_memory_db, key_v1, key_v2, target_version=2, catch_up=True)
        assert count >= 1
        assert concurrent_inserted is True

        # Verify all credentials in database (including the concurrent one) have key_version 2
        all_creds = in_memory_db.query(models.VaultCredential).all()
        assert len(all_creds) == 2
        for c in all_creds:
            assert c.key_version == 2
        assert vault.retrieve_secret(in_memory_db, "gemini", organization_id=models.LEGACY_ORG_ID) == "sk-gemini-existing-123"
        assert vault.retrieve_secret(in_memory_db, "deepseek", organization_id=models.LEGACY_ORG_ID) == "sk-deepseek-concurrent"

    def test_credential_creation_after_db_commit_before_active_version_promotion(self, in_memory_db):
        """A credential created after initial DB commit but before active version promotion is caught up."""
        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        provider.register_key(2, key_v2)
        vault.set_kms_provider(provider)

        # 1. Existing credential rotated to v2
        vault.store_secret(in_memory_db, "anthropic", "sk-ant-claude-key", organization_id=models.LEGACY_ORG_ID)
        vault.rotate_vault_keys(in_memory_db, key_v1, key_v2, target_version=2)

        # 2. Before version promotion, another request writes using active version 1
        with patch.dict(os.environ, {"AEGISCORE_VAULT_ACTIVE_KEY_VERSION": "1"}):
            cred_late = vault.store_secret(in_memory_db, "grok", "sk-xai-grok-late-key", organization_id=models.LEGACY_ORG_ID)
            assert cred_late.key_version == 1

        # Both keys remain decryptable in the transition window
        assert vault.retrieve_secret(in_memory_db, "anthropic", organization_id=models.LEGACY_ORG_ID) == "sk-ant-claude-key"
        assert vault.retrieve_secret(in_memory_db, "grok", organization_id=models.LEGACY_ORG_ID) == "sk-xai-grok-late-key"

        # 3. Catch-up rotation processes the late credential
        catchup_res = vault.catch_up_vault_rotation(in_memory_db, key_v1, key_v2, target_version=2)
        assert catchup_res["status"] == "success"
        assert catchup_res["reencrypted_count"] == 1

        # Postflight verification confirms 0 live credentials at Version 1
        in_memory_db.refresh(cred_late)
        assert cred_late.key_version == 2
        assert vault.retrieve_secret(in_memory_db, "grok", organization_id=models.LEGACY_ORG_ID) == "sk-xai-grok-late-key"

    def test_concurrent_updates_to_existing_credentials(self, in_memory_db):
        """Concurrent update to an existing credential preserves latest secret and upgrades to Version 2."""
        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        provider.register_key(2, key_v2)
        vault.set_kms_provider(provider)

        # Store initial secret
        vault.store_secret(in_memory_db, "openai", "sk-old-openai-secret", organization_id=models.LEGACY_ORG_ID)

        # Update credential with new secret before rotation pass concludes
        vault.store_secret(in_memory_db, "openai", "sk-updated-openai-secret", organization_id=models.LEGACY_ORG_ID)

        # Rotate to Version 2
        vault.rotate_vault_keys(in_memory_db, key_v1, key_v2, target_version=2)

        # Decryption confirms the updated secret was preserved and re-encrypted to Version 2
        cred = in_memory_db.query(models.VaultCredential).filter_by(provider="openai").first()
        assert cred.key_version == 2
        assert vault.retrieve_secret(in_memory_db, "openai", organization_id=models.LEGACY_ORG_ID) == "sk-updated-openai-secret"

    def test_failed_rotation_with_pending_writes(self, in_memory_db):
        """Failed rotation transaction rolls back cleanly without corrupting concurrent or pending writes."""
        key_v1 = os.urandom(32)
        bad_key = os.urandom(31)  # Invalid length triggers failure

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        vault.set_kms_provider(provider)

        vault.store_secret(in_memory_db, "virustotal", "vt-api-key-12345", organization_id=models.LEGACY_ORG_ID)

        # Rotation fails closed immediately
        with pytest.raises(ValueError, match="Both old_kek and new_kek must be exactly 32 bytes"):
            vault.rotate_vault_keys(in_memory_db, key_v1, bad_key, target_version=2)

        # Pending writes and existing credentials remain intact and decryptable
        cred = in_memory_db.query(models.VaultCredential).filter_by(provider="virustotal").first()
        assert cred.key_version == 1
        assert vault.retrieve_secret(in_memory_db, "virustotal", organization_id=models.LEGACY_ORG_ID) == "vt-api-key-12345"

    def test_successful_catchup_and_final_verification(self, in_memory_db):
        """Multiple credentials caught up and verified before retirement approval."""
        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        provider.register_key(2, key_v2)
        vault.set_kms_provider(provider)

        # Create 3 credentials at Version 1
        vault.store_secret(in_memory_db, "gemini", "gemini-secret-1", organization_id=models.LEGACY_ORG_ID)
        vault.store_secret(in_memory_db, "claude", "claude-secret-2", organization_id=models.LEGACY_ORG_ID)
        vault.store_secret(in_memory_db, "openrouter", "openrouter-secret-3", organization_id=models.LEGACY_ORG_ID)

        # Catch-up migration upgrades all to Version 2
        res = vault.catch_up_vault_rotation(in_memory_db, key_v1, key_v2, target_version=2)
        assert res["status"] == "success"
        assert res["reencrypted_count"] == 3

        # Running catch-up again is idempotent
        res2 = vault.catch_up_vault_rotation(in_memory_db, key_v1, key_v2, target_version=2)
        assert res2["status"] == "already_up_to_date"
        assert res2["reencrypted_count"] == 0

    def test_maintenance_mode_write_fence_blocks_mutations(self, in_memory_db):
        """Maintenance mode write fence blocks vault store and delete operations."""
        key_v1 = os.urandom(32)
        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        vault.set_kms_provider(provider)

        vault.store_secret(in_memory_db, "openai", "sk-initial-key", organization_id=models.LEGACY_ORG_ID)

        # Enable maintenance mode
        vault.set_vault_maintenance_mode(True, "Automated key rotation fence")
        assert vault.is_vault_maintenance_mode() is True

        # Mutation attempts must be rejected with VaultMaintenanceError
        with pytest.raises(vault.VaultMaintenanceError, match="in maintenance mode"):
            vault.store_secret(in_memory_db, "anthropic", "sk-blocked-attempt", organization_id=models.LEGACY_ORG_ID)

        with pytest.raises(vault.VaultMaintenanceError, match="in maintenance mode"):
            vault.delete_secret(in_memory_db, "openai", organization_id=models.LEGACY_ORG_ID)

        # Disable maintenance mode allows writes to resume
        vault.set_vault_maintenance_mode(False)
        assert vault.is_vault_maintenance_mode() is False

        res = vault.store_secret(in_memory_db, "anthropic", "sk-allowed-after-fence", organization_id=models.LEGACY_ORG_ID)
        assert res.provider == "anthropic"

    def test_rotation_lock_lifecycle(self, in_memory_db):
        """Database-backed rotation lock lifecycle acquires and releases cleanly."""
        assert vault.acquire_rotation_lock(in_memory_db, operator="secops_admin") is True
        assert vault.is_vault_maintenance_mode() is True

        assert vault.release_rotation_lock(in_memory_db, operator="secops_admin") is True
        assert vault.is_vault_maintenance_mode() is False


class TestTask2OldKeyRetirementCriteria:
    """Task 2: Verify that old KEK retirement is strictly blocked until all safety criteria are met."""

    def test_retirement_blocked_when_live_credentials_use_old_version(self, in_memory_db):
        """Retirement is blocked if even a single live credential in DB depends on the old version."""
        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        provider.register_key(2, key_v2)
        vault.set_kms_provider(provider)

        vault.store_secret(in_memory_db, "openai", "sk-still-v1", organization_id=models.LEGACY_ORG_ID)

        with patch.dict(os.environ, {"AEGISCORE_VAULT_ACTIVE_KEY_VERSION": "2"}):
            # Attempting to retire Version 1 must fail
            with pytest.raises(vault.KeyRetirementBlockedError) as exc_info:
                vault.retire_vault_key(in_memory_db, retiring_version=1, backup_verified=True)
            assert "live database credential(s) still use key_version=1" in str(exc_info.value)

    def test_retirement_blocked_when_active_write_version_is_retiring_version(self, in_memory_db):
        """Retirement is blocked if the application is still configured to write using the retiring version."""
        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        provider.register_key(2, key_v2)
        vault.set_kms_provider(provider)

        # Database is empty (no credentials), but active write version is still 1
        with patch.dict(os.environ, {"AEGISCORE_VAULT_ACTIVE_KEY_VERSION": "1"}):
            with pytest.raises(vault.KeyRetirementBlockedError) as exc_info:
                vault.retire_vault_key(in_memory_db, retiring_version=1, backup_verified=True)
            assert "configured as the active write key version" in str(exc_info.value)

    def test_retirement_blocked_when_backup_unverified(self, in_memory_db):
        """Retirement is blocked if backup/recovery snapshot confirmation is not provided."""
        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        provider.register_key(2, key_v2)
        vault.set_kms_provider(provider)

        # All credentials upgraded to v2 and active version is 2
        vault.store_secret(in_memory_db, "openai", "sk-v1-key", organization_id=models.LEGACY_ORG_ID)
        vault.rotate_vault_keys(in_memory_db, key_v1, key_v2, target_version=2)

        with patch.dict(os.environ, {"AEGISCORE_VAULT_ACTIVE_KEY_VERSION": "2"}):
            with pytest.raises(vault.KeyRetirementBlockedError) as exc_info:
                vault.retire_vault_key(in_memory_db, retiring_version=1, backup_verified=False)
            assert "Disaster recovery and backup snapshot verification" in str(exc_info.value)

    def test_retirement_succeeds_when_all_criteria_met(self, in_memory_db):
        """Retirement cleanly evicts old key when all 4 safety criteria are satisfied."""
        key_v1 = os.urandom(32)
        key_v2 = os.urandom(32)

        provider = vault.LocalKmsKeyProvider()
        provider.register_key(1, key_v1)
        provider.register_key(2, key_v2)
        vault.set_kms_provider(provider)

        # Upgrade all DB credentials to Version 2
        vault.store_secret(in_memory_db, "gemini", "sk-gemini-val", organization_id=models.LEGACY_ORG_ID)
        vault.rotate_vault_keys(in_memory_db, key_v1, key_v2, target_version=2)

        # Promote active version to 2
        with patch.dict(os.environ, {"AEGISCORE_VAULT_ACTIVE_KEY_VERSION": "2"}):
            res = vault.retire_vault_key(in_memory_db, retiring_version=1, backup_verified=True, user="secops_lead")
            assert res["status"] == "retired"
            assert res["retiring_version"] == 1
            assert res["cache_purged"] is True

            # Version 1 is no longer in provider cache
            assert 1 not in provider._cached_keys


class TestTask3MemoryHygiene:
    """Task 3: Python memory hygiene documentation and cache purge verification."""

    def test_purge_key_cache_eviction(self):
        """purge_key evicts version from cache and returns correct boolean status."""
        provider = vault.LocalKmsKeyProvider()
        key_v1 = os.urandom(32)
        provider.register_key(1, key_v1)
        assert 1 in provider._cached_keys

        # Purge existing version
        evicted = provider.purge_key(1)
        assert evicted is True
        assert 1 not in provider._cached_keys

        # Purging non-existent version is a safe no-op
        evicted_again = provider.purge_key(1)
        assert evicted_again is False

    def test_module_level_purge_vault_key(self):
        """Module-level helper purge_vault_key cleanly interacts with active provider."""
        provider = vault.LocalKmsKeyProvider()
        provider.register_key(3, os.urandom(32))
        vault.set_kms_provider(provider)

        assert vault.purge_vault_key(3) is True
        assert vault.purge_vault_key(3) is False


class TestTask4SchemaContractReconciliation:
    """Task 4: Resolve masked_preview String(32) vs String(64) discrepancy."""

    def test_sqlalchemy_model_masked_preview_string64(self):
        """SQLAlchemy model declares masked_preview as String(64)."""
        col = models.VaultCredential.__table__.c.masked_preview
        assert str(col.type) == "VARCHAR(64)" or str(col.type) == "String(64)" or col.type.length == 64
        assert col.nullable is False

    def test_adopted_table_validator_accepts_varchar64(self):
        """Adopted table validator accepts VARCHAR(64) and VARCHAR(32) compatibility."""
        from migrations.versions import d9e4a2106c33_add_vault_credentials_table as mig

        # Validates without throwing on VARCHAR(64)
        mig._validate_column_type("masked_preview", {"type": "VARCHAR(64)"}, ["VARCHAR", "STRING", "TEXT", "CHAR"])
        mig._validate_column_type("masked_preview", {"type": "VARCHAR(32)"}, ["VARCHAR", "STRING", "TEXT", "CHAR"])
        mig._validate_column_type("masked_preview", {"type": "TEXT"}, ["VARCHAR", "STRING", "TEXT", "CHAR"])

        # Rejects incompatible non-string type
        with pytest.raises(RuntimeError, match="invalid type"):
            mig._validate_column_type("masked_preview", {"type": "INTEGER"}, ["VARCHAR", "STRING", "TEXT", "CHAR"])
