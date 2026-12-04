"""
Phase 3A.1.2: Migration Compatibility, Recovery Validation, Key Rotation Lifecycle,
and PostgreSQL Migration Integration Tests.
"""
import os
import sys
import json
import base64
import tempfile
import subprocess
import shutil
import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from app.db import models
from app.core import vault, config
from app.services.provider_router import ProviderRouter, get_router, reset_router


# Helper to run alembic CLI in an isolated subprocess with overridden DATABASE_URL
def run_alembic(command: list[str], db_url: str):
    env = os.environ.copy()
    env["DATABASE_URL"] = db_url
    env["PYTHONPATH"] = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    result = subprocess.run(
        [sys.executable, "-m", "alembic"] + command,
        cwd=os.path.abspath(os.path.join(os.path.dirname(__file__), "..")),
        env=env,
        capture_output=True,
        text=True,
    )
    return result


class TestTask1MigrationCompatibility:
    """Test Alembic migration d9e4a2106c33 across Scenarios A, B, C, D."""

    def test_scenario_a_clean_database_upgrade_and_downgrade(self, tmp_path):
        """Scenario A: Clean database upgraded through Alembic, then downgraded when empty."""
        db_file = tmp_path / "scenario_a.db"
        db_url = f"sqlite:///{db_file}"

        # 1. Upgrade to vault_credentials revision d9e4a2106c33 (pre-barrier)
        res = run_alembic(["upgrade", "d9e4a2106c33"], db_url)
        assert res.returncode == 0, f"Alembic upgrade failed:\n{res.stderr}\n{res.stdout}"

        # Verify table and indexes exist
        engine = create_engine(db_url)
        insp = inspect(engine)
        assert "vault_credentials" in insp.get_table_names()
        cols = {c["name"] for c in insp.get_columns("vault_credentials")}
        assert {"id", "provider", "ciphertext", "nonce", "masked_preview", "key_version"}.issubset(cols)
        engine.dispose()

        # 2. Downgrade to parent c8e3f1095b22
        res_down = run_alembic(["downgrade", "c8e3f1095b22"], db_url)
        assert res_down.returncode == 0, f"Downgrade failed:\n{res_down.stderr}\n{res_down.stdout}"

        engine = create_engine(db_url)
        insp = inspect(engine)
        assert "vault_credentials" not in insp.get_table_names()
        engine.dispose()

    def test_scenario_b_adoption_of_existing_vault_credentials_table(self, tmp_path):
        """Scenario B: Phase 3A startup created vault_credentials at c8e3f1095b22; Alembic adopts it."""
        db_file = tmp_path / "scenario_b.db"
        db_url = f"sqlite:///{db_file}"

        # 1. Migrate up to c8e3f1095b22
        res = run_alembic(["upgrade", "c8e3f1095b22"], db_url)
        assert res.returncode == 0, f"Setup migration failed:\n{res.stderr}"

        # 2. Simulate dev startup: Base.metadata.create_all() creates vault_credentials
        engine = create_engine(db_url)
        models.VaultCredential.__table__.create(bind=engine, checkfirst=True)
        insp = inspect(engine)
        assert "vault_credentials" in insp.get_table_names()
        engine.dispose()

        # 3. Upgrade to d9e4a2106c33 - MUST NOT fail with table already exists!
        res_up = run_alembic(["upgrade", "d9e4a2106c33"], db_url)
        assert res_up.returncode == 0, f"Adoption upgrade failed:\n{res_up.stderr}\n{res_up.stdout}"

        # Verify adoption marker was created
        engine = create_engine(db_url)
        insp = inspect(engine)
        assert "_alembic_adopted_vault_credentials" in insp.get_table_names()
        assert "vault_credentials" in insp.get_table_names()
        engine.dispose()

        # 4. Downgrade must preserve adopted table
        res_down = run_alembic(["downgrade", "c8e3f1095b22"], db_url)
        assert res_down.returncode == 0, f"Adoption downgrade failed:\n{res_down.stderr}\n{res_down.stdout}"

        engine = create_engine(db_url)
        insp = inspect(engine)
        assert "_alembic_adopted_vault_credentials" not in insp.get_table_names()
        # vault_credentials is PRESERVED!
        assert "vault_credentials" in insp.get_table_names()
        engine.dispose()

    def test_scenario_c_incompatible_schema_fails_loudly(self, tmp_path):
        """Scenario C: Pre-existing vault_credentials with missing required columns halts upgrade."""
        db_file = tmp_path / "scenario_c.db"
        db_url = f"sqlite:///{db_file}"

        # 1. Migrate up to c8e3f1095b22
        res = run_alembic(["upgrade", "c8e3f1095b22"], db_url)
        assert res.returncode == 0

        # 2. Create broken vault_credentials table (missing ciphertext, nonce, masked_preview)
        engine = create_engine(db_url)
        with engine.begin() as conn:
            conn.execute(text("CREATE TABLE vault_credentials (id INTEGER PRIMARY KEY, provider VARCHAR(64));"))
        engine.dispose()

        # 3. Upgrade must FAIL with descriptive schema incompatibility error
        res_up = run_alembic(["upgrade", "head"], db_url)
        assert res_up.returncode != 0
        assert "Incompatible schema in existing 'vault_credentials' table" in (res_up.stderr + res_up.stdout)

    def test_scenario_d_existing_credentials_preserved_and_downgrade_guard(self, tmp_path):
        """Scenario D: Existing encrypted credentials remain intact during adoption and downgrade."""
        db_file = tmp_path / "scenario_d.db"
        db_url = f"sqlite:///{db_file}"

        # 1. Migrate to c8e3f1095b22
        run_alembic(["upgrade", "c8e3f1095b22"], db_url)

        # 2. Simulate dev startup creating table and inserting a credential
        engine = create_engine(db_url)
        models.VaultCredential.__table__.create(bind=engine, checkfirst=True)
        Session = sessionmaker(bind=engine)
        db = Session()
        vault.store_secret(db, "gemini", "AIzaSy-TestSecret-123", user="dev_analyst", organization_id=models.LEGACY_ORG_ID)
        db.close()
        engine.dispose()

        # 3. Upgrade to d9e4a2106c33 adopts table
        res_up = run_alembic(["upgrade", "d9e4a2106c33"], db_url)
        assert res_up.returncode == 0

        # 4. Verify credential is fully readable and decryptable
        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        assert vault.retrieve_secret(db, "gemini", organization_id=models.LEGACY_ORG_ID) == "AIzaSy-TestSecret-123"
        db.close()
        engine.dispose()

        # 5. Downgrade preserves adopted table and credential
        res_down = run_alembic(["downgrade", "c8e3f1095b22"], db_url)
        assert res_down.returncode == 0

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()
        assert vault.retrieve_secret(db, "gemini", organization_id=models.LEGACY_ORG_ID) == "AIzaSy-TestSecret-123"
        db.close()
        engine.dispose()


class TestTask2RecoveryGuideValidation:
    """Validate documented commands, imports, model references, and permissions."""

    def test_documented_recovery_procedure_executes_successfully(self, tmp_path):
        """Execute the exact recovery export and import sequence against a test database."""
        db_file = tmp_path / "recovery_test.db"
        db_url = f"sqlite:///{db_file}"

        # Initialize schema via Alembic
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()

        # Seed test credentials
        vault.store_secret(db, "openai", "sk-proj-recovery-test-key-1", user="admin", organization_id=models.LEGACY_ORG_ID)
        vault.store_secret(db, "anthropic", "sk-ant-api03-recovery-key-2", user="admin", organization_id=models.LEGACY_ORG_ID)

        # Step 1: Export procedure matching documented guide
        export_dir = tmp_path / "secure_recovery"
        os.makedirs(export_dir, mode=0o700, exist_ok=True)
        export_file = export_dir / "credentials_export.json"

        # Read using verified models.VaultCredential
        creds = db.query(models.VaultCredential).all()
        assert len(creds) == 2
        backup_data = {}
        for c in creds:
            secret = vault.retrieve_secret(db, c.provider, organization_id=models.LEGACY_ORG_ID)
            if secret:
                backup_data[c.provider] = secret

        # Atomic 0600 file creation
        fd = os.open(str(export_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with open(fd, "w") as f:
            json.dump(backup_data, f)

        # Verify permissions
        file_stat = os.stat(export_file)
        assert (file_stat.st_mode & 0o777) == 0o600
        dir_stat = os.stat(export_dir)
        assert (dir_stat.st_mode & 0o777) == 0o700

        db.close()

        # Step 2: Wipe credentials to simulate schema restoration
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM vault_credentials;"))

        # Verify table is empty
        db = Session()
        assert len(db.query(models.VaultCredential).all()) == 0

        # Step 3: Restoration procedure matching documented guide
        with open(export_file, "r") as f:
            restored_data = json.load(f)

        for provider, secret in restored_data.items():
            vault.store_secret(db, provider, secret, user="recovery_operator", organization_id=models.LEGACY_ORG_ID)

        # Verify credentials fully restored and decryptable
        assert vault.retrieve_secret(db, "openai", organization_id=models.LEGACY_ORG_ID) == "sk-proj-recovery-test-key-1"
        assert vault.retrieve_secret(db, "anthropic", organization_id=models.LEGACY_ORG_ID) == "sk-ant-api03-recovery-key-2"
        db.close()
        engine.dispose()


class TestTask3KeyRotationLifecycle:
    """Verify improved rotation memory lifecycle, preflight checks, and transactional rollback."""

    def test_ephemeral_rotation_success(self, tmp_path):
        """Key rotation succeeds, increments key version, and generates fresh nonces."""
        db_file = tmp_path / "rotation_success.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()

        old_kek = os.urandom(32)
        new_kek = os.urandom(32)

        # Temporarily use old_kek
        class StaticProvider(vault.KmsKeyProvider):
            def get_master_key(self, key_version: int = 1): return old_kek
            def clear_cache(self): pass

        vault.set_kms_provider(StaticProvider())
        vault.store_secret(db, "gemini", "AIzaSy-SecretKey-For-Rotation-1", organization_id=models.LEGACY_ORG_ID)
        vault.store_secret(db, "openai", "sk-proj-SecretKey-For-Rotation-2", organization_id=models.LEGACY_ORG_ID)

        c_gemini_before = db.query(models.VaultCredential).filter_by(provider="gemini").first()
        old_nonce = c_gemini_before.nonce
        old_version = c_gemini_before.key_version

        # Rotate keys
        rotated_count = vault.rotate_vault_keys(db, old_kek, new_kek)
        assert rotated_count == 2

        # Re-fetch credentials
        c_gemini_after = db.query(models.VaultCredential).filter_by(provider="gemini").first()
        assert c_gemini_after.nonce != old_nonce
        assert c_gemini_after.key_version == old_version + 1

        # Decrypt with new_kek
        class NewProvider(vault.KmsKeyProvider):
            def get_master_key(self, key_version: int = 1): return new_kek
            def clear_cache(self): pass

        vault.set_kms_provider(NewProvider())
        assert vault.retrieve_secret(db, "gemini", organization_id=models.LEGACY_ORG_ID) == "AIzaSy-SecretKey-For-Rotation-1"
        assert vault.retrieve_secret(db, "openai", organization_id=models.LEGACY_ORG_ID) == "sk-proj-SecretKey-For-Rotation-2"

        # Restore default provider
        vault.set_kms_provider(vault.LocalKmsKeyProvider())
        db.close()
        engine.dispose()

    def test_preflight_corrupted_ciphertext_aborts_without_database_changes(self, tmp_path):
        """Corrupted ciphertext in preflight aborts rotation before touching records."""
        db_file = tmp_path / "rotation_abort.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()

        old_kek = os.urandom(32)
        new_kek = os.urandom(32)

        class StaticProvider(vault.KmsKeyProvider):
            def get_master_key(self, key_version: int = 1): return old_kek
            def clear_cache(self): pass

        vault.set_kms_provider(StaticProvider())
        vault.store_secret(db, "valid_provider", "valid-secret-12345", organization_id=models.LEGACY_ORG_ID)

        # Inject corrupt ciphertext
        corrupt = models.VaultCredential(
            provider="corrupted_provider",
            ciphertext=base64.b64encode(b"invalid_corrupt_data").decode("ascii"),
            nonce=base64.b64encode(os.urandom(12)).decode("ascii"),
            masked_preview="corr...",
            key_version=1,
        )
        db.add(corrupt)
        db.commit()

        # Rotation must fail during preflight
        with pytest.raises(ValueError) as exc_info:
            vault.rotate_vault_keys(db, old_kek, new_kek)
        assert "Preflight decryption failed" in str(exc_info.value)

        # Verify valid_provider record is untouched (key_version still 1)
        valid = db.query(models.VaultCredential).filter_by(provider="valid_provider").first()
        assert valid.key_version == 1

        vault.set_kms_provider(vault.LocalKmsKeyProvider())
        db.close()
        engine.dispose()

    def test_wrong_old_kek_aborts_rotation(self, tmp_path):
        """Attempting rotation with wrong old_kek aborts during preflight."""
        db_file = tmp_path / "rotation_wrong_key.db"
        db_url = f"sqlite:///{db_file}"
        run_alembic(["upgrade", "head"], db_url)

        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        db = Session()

        actual_key = os.urandom(32)
        wrong_old_key = os.urandom(32)
        new_key = os.urandom(32)

        class StaticProvider(vault.KmsKeyProvider):
            def get_master_key(self, key_version: int = 1): return actual_key
            def clear_cache(self): pass

        vault.set_kms_provider(StaticProvider())
        vault.store_secret(db, "test_provider", "secret-value", organization_id=models.LEGACY_ORG_ID)

        with pytest.raises(ValueError) as exc:
            vault.rotate_vault_keys(db, wrong_old_key, new_key)
        assert "Preflight decryption failed" in str(exc.value)

        vault.set_kms_provider(vault.LocalKmsKeyProvider())
        db.close()
        engine.dispose()


class TestTask4PostgresIntegration:
    """Real PostgreSQL migration integration test using disposable local PostgreSQL cluster."""

    def test_postgresql_migration_lifecycle(self):
        """Spin up disposable PostgreSQL 18 cluster, run upgrade, verify constraints, and downgrade."""
        cluster_dir = tempfile.mkdtemp(prefix="pg_cluster_p3a12_")
        pg_ctl = "/usr/lib/postgresql/18/bin/pg_ctl"
        initdb = "/usr/lib/postgresql/18/bin/initdb"

        if not os.path.exists(pg_ctl) or not os.path.exists(initdb):
            pytest.skip("PostgreSQL 18 binaries not found on host.")

        # 1. Initialize cluster
        init_res = subprocess.run(
            [initdb, "-D", cluster_dir, "-U", "kam", "--no-locale", "-E", "UTF8"],
            capture_output=True,
            text=True,
        )
        assert init_res.returncode == 0, f"initdb failed: {init_res.stderr}"

        # 2. Start PostgreSQL server on unix socket in cluster_dir, port 5434
        start_res = subprocess.run(
            [pg_ctl, "-D", cluster_dir, "-o", f"-k {cluster_dir} -p 5434", "-l", f"{cluster_dir}/server.log", "start"],
            capture_output=True,
            text=True,
        )
        assert start_res.returncode == 0, f"pg_ctl start failed: {start_res.stderr}"

        pg_url = f"postgresql://kam@/postgres?host={cluster_dir}&port=5434"

        try:
            # 3. Run Alembic upgrade through e1a2b3c4d5e6 (pre-barrier multitenant vault_credentials)
            res_up = run_alembic(["upgrade", "e1a2b3c4d5e6"], pg_url)
            assert res_up.returncode == 0, f"PostgreSQL Alembic upgrade failed:\n{res_up.stderr}\n{res_up.stdout}"

            # 4. Verify PostgreSQL table definitions and unique constraints
            engine = create_engine(pg_url)
            insp = inspect(engine)
            assert "vault_credentials" in insp.get_table_names()
            cols = {c["name"] for c in insp.get_columns("vault_credentials")}
            assert {"id", "provider", "ciphertext", "nonce", "masked_preview", "key_version"}.issubset(cols)

            indexes = insp.get_indexes("vault_credentials")
            unique_constraints = insp.get_unique_constraints("vault_credentials")
            has_provider_unique = (
                any("provider" in ix.get("column_names", []) and ix.get("unique") for ix in indexes)
                or any("provider" in u.get("column_names", []) for u in unique_constraints)
            )
            assert has_provider_unique, "PostgreSQL vault_credentials missing unique constraint on provider"

            # 5. Insert credential, verify persistence and retrieval
            Session = sessionmaker(bind=engine)
            db = Session()
            vault.store_secret(db, "anthropic", "sk-ant-postgres-verified-secret", user="pg_test", organization_id=models.LEGACY_ORG_ID)
            retrieved = vault.retrieve_secret(db, "anthropic", organization_id=models.LEGACY_ORG_ID)
            assert retrieved == "sk-ant-postgres-verified-secret"
            db.close()

            # 6. Test duplicate provider rejection (Unique constraint enforcement)
            db = Session()
            with pytest.raises(Exception):
                # Raw insert with duplicate provider
                with engine.begin() as conn:
                    conn.execute(
                        text("INSERT INTO vault_credentials (organization_id, provider, ciphertext, nonce, masked_preview, key_version, created_at, updated_at) "
                             f"VALUES ('{models.LEGACY_ORG_ID}', 'anthropic', 'ct', 'no', 'sk-...', 1, NOW(), NOW());")
                    )
            db.close()

            # 7. Downgrade safety guard: cannot drop while credentials exist
            res_down_fail = run_alembic(["downgrade", "c8e3f1095b22"], pg_url)
            assert res_down_fail.returncode != 0
            assert "Safety check failed: cannot drop 'vault_credentials'" in (res_down_fail.stderr + res_down_fail.stdout)

            # Clean credentials, then downgrade succeeds
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM vault_credentials;"))
            engine.dispose()

            res_down_ok = run_alembic(["downgrade", "c8e3f1095b22"], pg_url)
            assert res_down_ok.returncode == 0, f"PostgreSQL downgrade failed: {res_down_ok.stderr}"

            # Verify table was dropped after empty downgrade
            engine = create_engine(pg_url)
            insp = inspect(engine)
            assert "vault_credentials" not in insp.get_table_names()
            engine.dispose()

        finally:
            # Cleanly stop postgres server and remove cluster dir
            subprocess.run([pg_ctl, "-D", cluster_dir, "stop"], capture_output=True)
            shutil.rmtree(cluster_dir, ignore_errors=True)


class TestTask5ProviderRouterBehavior:
    """Audit provider router ranking, latency prioritization, and primary preference."""

    @pytest.mark.asyncio
    async def test_latency_aware_selection_and_operator_tie_break(self):
        """Faster model is selected first; operator candidate order is preserved for ties."""
        reset_router()
        router = get_router()

        # Initially, models have no health history; candidate order is preserved
        initial_order = await router.select_models(["gemini/model-b", "gemini/model-a"])
        assert initial_order == ["gemini/model-b", "gemini/model-a"]

        # Record model-a as significantly faster (1.0s vs 5.0s)
        await router.record_success("gemini/model-a", latency=1.0)
        await router.record_success("gemini/model-b", latency=5.0)

        ordered = await router.select_models(["gemini/model-b", "gemini/model-a"])
        assert ordered[0] == "gemini/model-a"  # Faster model prioritised!
        assert ordered[1] == "gemini/model-b"

    @pytest.mark.asyncio
    async def test_unhealthy_provider_fallback(self):
        """Provider in cooldown is relegated to fallback tail."""
        reset_router()
        router = get_router()

        await router.record_success("gemini/primary", latency=2.0)
        await router.record_success("gemini/backup", latency=2.5)

        # Primary experiences 429 rate limit
        await router.record_failure("gemini/primary", "429 Too Many Requests")

        ordered = await router.select_models(["gemini/primary", "gemini/backup"])
        assert ordered[0] == "gemini/backup"
        assert ordered[1] == "gemini/primary"  # Cooldown model in tail fallback
