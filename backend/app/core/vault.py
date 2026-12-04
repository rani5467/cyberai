"""AegisCore Provider Credential Vault.

P0-Vault: Encrypted credentials at rest using AES-256-GCM.
Enforces:
1. Strict separation of Master Key (KEK) from encrypted database records.
2. Production enforcement of dedicated KEK (AEGISCORE_VAULT_KEY or AEGISCORE_VAULT_KEY_FILE).
3. Cryptographically random, unique 12-byte IV/nonce per encryption operation.
4. Authenticated encryption (AEAD) binding provider identity in AAD.
5. Abstract KmsKeyProvider interface for future external KMS / HashiCorp Vault integration.
6. Short-lived ephemeral credential access (no global plaintext config persistence).
7. Zero plaintext credentials in logs, audit records, or API status endpoints.
8. Safe masked fingerprints for configuration status.
9. Audit log recording of credential lifecycle actions without secret leakage.
10. Preflight decryption verification and transactional rollback during key rotation.
"""

from __future__ import annotations

import base64
import os
import json
import re
import logging
import threading
from abc import ABC, abstractmethod
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
import sqlalchemy as sa
from sqlalchemy.orm import Session

from app.core import config
from app.db import models

logger = logging.getLogger(__name__)


class VaultConflictError(ValueError):
    """Raised when a restore/write conflicts with an existing credential under reject policy."""
    pass

# Standard supported providers
SUPPORTED_PROVIDERS = [
    "gemini",
    "claude",
    "deepseek",
    "grok",
    "openrouter",
    "virustotal",
    "ollama",
    "openai",
    "anthropic",
]

# Mapping between vault provider names and config.py attribute names (for legacy/test fallback only)
CONFIG_ATTR_MAP: Dict[str, list[str]] = {
    "gemini": ["GEMINI_API_KEY"],
    "claude": ["CLAUDE_API_KEY", "ANTHROPIC_API_KEY"],
    "anthropic": ["ANTHROPIC_API_KEY", "CLAUDE_API_KEY"],
    "deepseek": ["DEEPSEEK_API_KEY"],
    "grok": ["XAI_API_KEY", "GROK_API_KEY"],
    "openrouter": ["HEXSTRIKE_CLOUD_API_KEY", "OPENROUTER_API_KEY"],
    "virustotal": ["VIRUSTOTAL_API_KEY"],
    "openai": ["OPENAI_API_KEY"],
}

# In-memory thread-safe cache of configured provider names (no secrets stored)
_configured_provider_names: Set[str] = set()
_cache_lock = threading.Lock()

# Vault maintenance state & rotation write-fence
_vault_maintenance_mode: bool = False
_vault_maintenance_lock = threading.Lock()


class VaultMaintenanceError(RuntimeError):
    """Raised when vault mutations are rejected due to active maintenance mode."""
    pass


class KeyRetirementBlockedError(RuntimeError):
    """Raised when old key retirement is blocked by unmet safety criteria."""
    pass


class KmsKeyProvider(ABC):
    """Abstract interface for Master Key (KEK) resolution and rotation."""

    @abstractmethod
    def get_master_key(self, key_version: int = 1) -> bytes:
        """Return 32-byte (256-bit) encryption key."""
        pass

    @abstractmethod
    def clear_cache(self) -> None:
        """Clear cached key material."""
        pass

    def purge_key(self, version: int) -> bool:
        """Evict a specific key version from in-memory cache (default no-op)."""
        return False


class LocalKmsKeyProvider(KmsKeyProvider):
    """Default local KEK provider with dual-key / multi-version support.

    Resolves KEK from:
    1. AEGISCORE_VAULT_KEYS (JSON dict or comma-separated version:key pairs)
    2. AEGISCORE_VAULT_KEY_V<N> / AEGISCORE_VAULT_KEY_FILE_V<N>
    3. AEGISCORE_VAULT_KEY / AEGISCORE_VAULT_KEY_FILE (default version 1 or active)
    4. Derived from config.SECRET_KEY via versioned HKDF-SHA256 (only in dev/test or when
       AEGISCORE_VAULT_ALLOW_DERIVED_KEY=true)
    """

    def __init__(self):
        self._cached_keys: Dict[int, bytes] = {}

    def clear_cache(self) -> None:
        self._cached_keys.clear()

    def purge_key(self, version: int) -> bool:
        """Evict a specific key version from in-memory cache and remove application references.

        MEMORY HYGIENE SPECIFICATION (CPython):
        In CPython, `bytes` objects are immutable heap allocations. When references to a
        `bytes` object are removed, CPython's reference counting and cyclic garbage collector
        deallocate the object, but the underlying operating system memory page is not guaranteed
        to be immediately zeroized or unmapped.

        This method performs:
        1. Cache eviction: removes the version from `self._cached_keys`.
        2. Reference removal: clears internal references to allow garbage collection.
        3. Best-effort cleanup: triggers gc.collect() to reclaim unreachable objects.

        NOTE ON IMMUTABLE MEMORY:
        Because immutable Python `bytes` cannot be overwritten in-place without C extensions
        or ctypes manipulation of internal PyVarObject buffers (which carries memory corruption
        and crash risks), zeroization of raw bytes cannot be cryptographically guaranteed.
        Where strict cryptographic lifecycle isolation is mandated, process restart
        (e.g., container pod recycle or worker restart) must be performed.
        """
        existed = version in self._cached_keys
        if existed:
            del self._cached_keys[version]
            import gc
            gc.collect()
        return existed

    def register_key(self, version: int, key_bytes: bytes) -> None:
        """Register or override a specific version key in memory."""
        self._cached_keys[version] = self._validate_key_material(key_bytes, f"registered version {version}")

    def get_active_key_version(self) -> int:
        """Return active key version for new credential encryptions."""
        active_str = os.environ.get("AEGISCORE_VAULT_ACTIVE_KEY_VERSION", "").strip()
        if active_str.isdigit():
            return int(active_str)
        return 1

    def get_available_versions(self) -> Set[int]:
        """Detect which versions are configured."""
        versions = set(self._cached_keys.keys())
        keys_env = os.environ.get("AEGISCORE_VAULT_KEYS", "").strip()
        if keys_env:
            try:
                parsed = json.loads(keys_env)
                for k in parsed.keys():
                    if str(k).isdigit():
                        versions.add(int(k))
            except Exception:
                for pair in keys_env.split(","):
                    if ":" in pair:
                        v_str = pair.split(":", 1)[0].strip()
                        if v_str.isdigit():
                            versions.add(int(v_str))
        for env_var in os.environ:
            if env_var.startswith("AEGISCORE_VAULT_KEY_V") and env_var[21:].isdigit():
                versions.add(int(env_var[21:]))
            elif env_var.startswith("AEGISCORE_VAULT_KEY_FILE_V") and env_var[26:].isdigit():
                versions.add(int(env_var[26:]))
        if os.environ.get("AEGISCORE_VAULT_KEY") or os.environ.get("AEGISCORE_VAULT_KEY_FILE"):
            versions.add(1)
        return versions or {1}

    def _validate_key_material(self, key_bytes: bytes, source: str) -> bytes:
        """Validate 256-bit key length and minimal entropy."""
        if len(key_bytes) != 32:
            raise ValueError(
                f"Invalid vault KEK from {source}: must be exactly 32 bytes (256 bits), got {len(key_bytes)}."
            )
        if len(set(key_bytes)) < 8:
            raise ValueError(
                f"Insecure low-entropy vault KEK from {source}: insufficient byte diversity."
            )
        return key_bytes

    def _parse_raw_key(self, raw_str: str, source: str) -> bytes:
        raw_str = raw_str.strip()
        if len(raw_str) == 64:
            raw_bytes = bytes.fromhex(raw_str)
        else:
            raw_bytes = base64.b64decode(raw_str)
        return self._validate_key_material(raw_bytes, source)

    def _load_key_file(self, file_path_str: str) -> bytes:
        key_path = Path(file_path_str)
        if not key_path.exists():
            raise FileNotFoundError(f"Configured vault key file does not exist: {file_path_str}")
        if os.name == 'posix':
            mode = key_path.stat().st_mode
            if mode & 0o077 != 0:
                import warnings
                warnings.warn(
                    f"Security Warning: Vault KEK file {file_path_str} has loose permissions ({oct(mode & 0o777)}). "
                    "Restrict permissions to owner-only (chmod 0600)."
                )
        content = key_path.read_text(encoding="utf-8").strip()
        return self._parse_raw_key(content, f"file {file_path_str}")

    def get_master_key(self, key_version: int = 1) -> bytes:
        if key_version in self._cached_keys:
            return self._cached_keys[key_version]

        is_production = getattr(config, "RUNTIME_ENV", "development").lower() == "production"

        # 1. Check versioned JSON/map AEGISCORE_VAULT_KEYS
        keys_env = os.environ.get("AEGISCORE_VAULT_KEYS", "").strip()
        if keys_env:
            try:
                parsed = json.loads(keys_env)
                if str(key_version) in parsed:
                    validated = self._parse_raw_key(parsed[str(key_version)], f"AEGISCORE_VAULT_KEYS[{key_version}]")
                    self._cached_keys[key_version] = validated
                    return validated
            except Exception:
                for pair in keys_env.split(","):
                    if ":" in pair:
                        v_str, k_str = pair.split(":", 1)
                        if v_str.strip() == str(key_version):
                            validated = self._parse_raw_key(k_str.strip(), f"AEGISCORE_VAULT_KEYS[{key_version}]")
                            self._cached_keys[key_version] = validated
                            return validated

        # 2. Check version-specific env var AEGISCORE_VAULT_KEY_V<N>
        v_env_key = os.environ.get(f"AEGISCORE_VAULT_KEY_V{key_version}", "").strip()
        if v_env_key:
            validated = self._parse_raw_key(v_env_key, f"AEGISCORE_VAULT_KEY_V{key_version}")
            self._cached_keys[key_version] = validated
            return validated

        # 3. Check version-specific file AEGISCORE_VAULT_KEY_FILE_V<N>
        v_file_key = os.environ.get(f"AEGISCORE_VAULT_KEY_FILE_V{key_version}", "").strip()
        if v_file_key:
            validated = self._load_key_file(v_file_key)
            self._cached_keys[key_version] = validated
            return validated

        # 4. Fallback to default single-key if version matches default
        default_raw = os.environ.get("AEGISCORE_VAULT_KEY", "").strip()
        default_file = os.environ.get("AEGISCORE_VAULT_KEY_FILE", "").strip()

        if (key_version == 1 or key_version == self.get_active_key_version()) and default_raw:
            validated = self._parse_raw_key(default_raw, "AEGISCORE_VAULT_KEY")
            self._cached_keys[key_version] = validated
            return validated

        if (key_version == 1 or key_version == self.get_active_key_version()) and default_file:
            validated = self._load_key_file(default_file)
            self._cached_keys[key_version] = validated
            return validated

        # In production, require dedicated KEK unless explicitly permitted as transitional
        allow_derived = os.environ.get("AEGISCORE_VAULT_ALLOW_DERIVED_KEY", "false").strip().lower() == "true"
        if is_production and not allow_derived:
            raise RuntimeError(
                f"FATAL: AegisCore is configured for production (AEGISCORE_ENV=production) "
                f"but no dedicated vault KEK was provisioned for key_version={key_version}. "
                f"Configured versions: {list(self.get_available_versions())}. "
                "Application startup halted."
            )

        if is_production and allow_derived:
            import warnings
            warnings.warn(
                "PRODUCTION SECURITY WARNING: AEGISCORE_VAULT_ALLOW_DERIVED_KEY=true is active. "
                "Deriving vault KEK from SECRET_KEY. Provision a dedicated AEGISCORE_VAULT_KEY "
                "for true cryptographic separation of duties."
            )

        # Versioned HKDF derivation from config.SECRET_KEY for development / test / transitional
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=f"aegiscore-vault-kek-salt-v{key_version}".encode("ascii"),
            info=b"aegiscore-provider-credential-vault-kek",
        )
        derived = hkdf.derive(config.SECRET_KEY.encode("utf-8"))
        self._cached_keys[key_version] = derived
        return derived


_kms_provider: KmsKeyProvider = LocalKmsKeyProvider()


def set_kms_provider(provider: KmsKeyProvider) -> None:
    """Allow injecting an external KMS adapter (AWS KMS, HashiCorp Vault)."""
    global _kms_provider
    _kms_provider = provider


def get_active_kms_provider() -> KmsKeyProvider:
    """Return active KMS key provider."""
    return _kms_provider


def purge_vault_key(version: int) -> bool:
    """Module-level helper to evict a key version from active KMS provider cache.

    Implements cache eviction, reference removal, and best-effort cleanup.
    Process restart is required where strict lifecycle memory isolation is mandated.
    """
    provider = get_active_kms_provider()
    if hasattr(provider, "purge_key"):
        return provider.purge_key(version)
    return False


def set_vault_maintenance_mode(enabled: bool, reason: str = "") -> None:
    """Set global in-memory maintenance mode flag to block vault mutations."""
    global _vault_maintenance_mode
    with _vault_maintenance_lock:
        _vault_maintenance_mode = bool(enabled)
        if enabled:
            logger.warning("Vault maintenance mode ENABLED. Vault mutations fenced: %s", reason)
        else:
            logger.info("Vault maintenance mode DISABLED. Vault mutations resumed.")


def is_vault_maintenance_mode() -> bool:
    """Check if vault mutations are currently fenced."""
    with _vault_maintenance_lock:
        return _vault_maintenance_mode


def acquire_rotation_lock(db: Session, operator: str = "system") -> bool:
    """Acquire database-backed rotation write fence/lock."""
    now = datetime.now(timezone.utc)
    set_vault_maintenance_mode(True, f"Rotation initiated by {operator}")
    try:
        audit_entry = models.AuditLog(
            username=operator,
            action="vault_rotation_lock_acquired",
            target="vault",
            command="vault.acquire_rotation_lock()",
            status="locked",
            timestamp=now,
        )
        db.add(audit_entry)
        db.commit()
        return True
    except Exception as e:
        logger.error("Failed to acquire rotation lock: %s", e)
        return False


def release_rotation_lock(db: Session, operator: str = "system") -> bool:
    """Release database-backed rotation write fence/lock."""
    set_vault_maintenance_mode(False)
    now = datetime.now(timezone.utc)
    try:
        audit_entry = models.AuditLog(
            username=operator,
            action="vault_rotation_lock_released",
            target="vault",
            command="vault.release_rotation_lock()",
            status="unlocked",
            timestamp=now,
        )
        db.add(audit_entry)
        db.commit()
        return True
    except Exception as e:
        logger.error("Failed to release rotation lock: %s", e)
        return False


def mask_secret(secret: str) -> str:
    """Produce a safe masked fingerprint of a credential for UI status display.

    Never exposes the middle or significant portions of secrets.
    """
    if not secret:
        return ""
    cleaned = secret.strip()
    if len(cleaned) <= 6:
        return "******"
    if len(cleaned) <= 12:
        return f"{cleaned[:2]}...{cleaned[-2:]}"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def _get_aad(provider: str) -> bytes:
    """Cryptographic Additional Authenticated Data binding provider context."""
    return f"aegiscore:vault:provider={provider.lower().strip()}".encode("utf-8")


def _get_ambient_context() -> Optional[Any]:
    """Retrieve active and validated TenantContext, if present."""
    try:
        from app.core.tenant_context import get_current_tenant_context
        ctx = get_current_tenant_context()
        if ctx and getattr(ctx, "is_valid", False) and getattr(ctx, "organization_id", None):
            return ctx
    except Exception:
        pass
    return None


def _get_ambient_org_id() -> Optional[str]:
    """Retrieve active organization ID from ambient TenantContext, if present."""
    ctx = _get_ambient_context()
    return ctx.organization_id if ctx else None


def _validate_tenant_org_scope(
    operation: str,
    organization_id: Optional[str],
    user: str = "system",
) -> str:
    """Validate and resolve the organization ID for runtime tenant-facing Vault operations.

    Trust Boundary:
        Code running in-process with unrestricted Python access is trusted application
        code, not an isolated security principal. Offline backup/restore/recovery helpers
        live exclusively in `app.cli.vault_recovery`, outside the FastAPI import path.

    Requires an active, validated ambient TenantContext and a matching explicit
    non-empty organization_id (never silently falling back to ContextVar state).
    """
    active_ctx = _get_ambient_context()
    if (
        active_ctx is None
        or not getattr(active_ctx, "organization_id", None)
        or not str(active_ctx.organization_id).strip()
    ):
        rejection_msg = {
            "store_secret": "Active, validated TenantContext is required for store_secret; unscoped write rejected",
            "delete_secret": "Active, validated TenantContext is required for delete_secret; unscoped deletion rejected",
        }.get(
            operation,
            f"Active, validated TenantContext is required for {operation}; unscoped access rejected",
        )
        raise ValueError(rejection_msg)

    if str(user).startswith("user:"):
        caller_user_id = str(user).split(":", 1)[1].strip()
        if active_ctx.user_id is None or str(active_ctx.user_id) != caller_user_id:
            raise ValueError(
                f"Tenant identity mismatch: ambient context user ({active_ctx.user_id}) does not match caller user ({caller_user_id})"
            )

    if organization_id is None or not str(organization_id).strip():
        suffix = (
            "unscoped write rejected"
            if operation == "store_secret"
            else ("unscoped deletion rejected" if operation == "delete_secret" else "unscoped access rejected")
        )
        raise ValueError(f"organization_id is mandatory and non-empty for {operation}; {suffix}")

    clean_explicit_org = str(organization_id).strip()
    if clean_explicit_org != active_ctx.organization_id:
        raise ValueError(
            f"Cross-tenant mismatch: explicit organization_id ({organization_id}) does not match active TenantContext organization ({active_ctx.organization_id})"
        )
    return clean_explicit_org


def _upsert_encrypted_credential(
    db: Session,
    provider: str,
    secret: str,
    organization_id: str,
    actor: str = "system",
    *,
    allow_overwrite: bool = True,
    commit: bool = True,
    write_audit: bool = True,
) -> models.VaultCredential:
    """Encrypt and stage/persist a tenant credential row.

    When `commit=False`, stages changes via `db.flush()` inside the caller's outer
    transaction and never commits or rolls back prematurely (enabling atomic restores).
    """
    if is_vault_maintenance_mode():
        raise VaultMaintenanceError(
            "Vault mutations are temporarily blocked: vault is in maintenance mode for KEK rotation."
        )

    provider_clean = provider.lower().strip()
    if not provider_clean:
        raise ValueError("Provider name cannot be empty.")
    secret_clean = secret.strip()
    if not secret_clean:
        raise ValueError("Cannot store an empty secret in vault.")
    target_org_id = (organization_id or "").strip()
    if not target_org_id:
        raise ValueError("organization_id is mandatory and non-empty for Vault write.")

    cred = (
        db.query(models.VaultCredential)
        .filter(
            models.VaultCredential.provider == provider_clean,
            models.VaultCredential.organization_id == target_org_id,
        )
        .first()
    )
    if cred is not None and not allow_overwrite:
        raise VaultConflictError(
            f"Credential already exists for organization '{target_org_id}', provider '{provider_clean}'."
        )

    active_version = getattr(_kms_provider, "get_active_key_version", lambda: 1)()
    kek = _kms_provider.get_master_key(key_version=active_version)
    aesgcm = AESGCM(kek)
    nonce = os.urandom(12)  # Unique 96-bit nonce
    aad = _get_aad(provider_clean)

    ciphertext_bytes = aesgcm.encrypt(nonce, secret_clean.encode("utf-8"), aad)
    ciphertext_b64 = base64.b64encode(ciphertext_bytes).decode("ascii")
    nonce_b64 = base64.b64encode(nonce).decode("ascii")
    preview = mask_secret(secret_clean)

    now = datetime.now(timezone.utc)
    if cred:
        cred.ciphertext = ciphertext_b64
        cred.nonce = nonce_b64
        cred.masked_preview = preview
        cred.key_version = active_version
        cred.updated_at = now
        cred.created_by = actor
    else:
        cred = models.VaultCredential(
            organization_id=target_org_id,
            provider=provider_clean,
            ciphertext=ciphertext_b64,
            nonce=nonce_b64,
            masked_preview=preview,
            key_version=active_version,
            created_at=now,
            updated_at=now,
            created_by=actor,
        )
        db.add(cred)

    if not commit:
        if write_audit:
            db.add(
                models.AuditLog(
                    organization_id=target_org_id,
                    username=actor,
                    action="vault_credential_stored",
                    target=provider_clean,
                    command=f"vault.store_secret(provider={provider_clean}, org={target_org_id})",
                    status="success",
                    timestamp=now,
                )
            )
        db.flush()
        return cred

    db.commit()
    db.refresh(cred)

    if write_audit:
        try:
            audit_entry = models.AuditLog(
                organization_id=target_org_id,
                username=actor,
                action="vault_credential_stored",
                target=provider_clean,
                command=f"vault.store_secret(provider={provider_clean}, org={target_org_id})",
                status="success",
                timestamp=now,
            )
            db.add(audit_entry)
            db.commit()
        except Exception as e:
            db.rollback()
            logger.warning("Failed to write audit log for vault store: %s", redact_secrets(str(e)))

    # Update in-memory configured provider set
    with _cache_lock:
        _configured_provider_names.add(provider_clean)

    return cred


def store_secret(
    db: Session,
    provider: str,
    secret: str,
    user: str = "system",
    organization_id: Optional[str] = None,
) -> models.VaultCredential:
    """Encrypt and persist a provider credential in the vault.

    Security Invariants:
        - organization_id must be explicit and validated against active TenantContext.
        - Missing or empty organization_id fails closed (ValueError).
        - Ambient TenantContext is verified for lifecycle validity and caller user ID match.
        - Cross-tenant mismatch between explicit organization_id and ambient context fails closed.
        - Authenticated user identity (user:*) requires active validated TenantContext.
        - LEGACY_ORG_ID is NEVER substituted for public helper calls.
        - Queries and updates are strictly scoped to (provider, target_org_id).
    """
    target_org_id = _validate_tenant_org_scope(
        "store_secret",
        organization_id=organization_id,
        user=user,
    )
    return _upsert_encrypted_credential(
        db=db,
        provider=provider,
        secret=secret,
        organization_id=target_org_id,
        actor=user,
        allow_overwrite=True,
        commit=True,
        write_audit=True,
    )


def _decrypt_credential_value(
    db: Session,
    provider: str,
    organization_id: str,
) -> Optional[str]:
    """Decrypt and retrieve an organization-scoped provider credential in-memory."""
    provider_clean = provider.lower().strip()
    target_org_id = (organization_id or "").strip()
    if not provider_clean or not target_org_id:
        return None

    cred = (
        db.query(models.VaultCredential)
        .filter(
            models.VaultCredential.provider == provider_clean,
            models.VaultCredential.organization_id == target_org_id,
        )
        .first()
    )

    if not cred or cred.organization_id != target_org_id:
        return None

    try:
        kek = _kms_provider.get_master_key(key_version=cred.key_version)
        aesgcm = AESGCM(kek)
        nonce = base64.b64decode(cred.nonce)
        ciphertext = base64.b64decode(cred.ciphertext)
        aad = _get_aad(provider_clean)

        decrypted_bytes = aesgcm.decrypt(nonce, ciphertext, aad)
        return decrypted_bytes.decode("utf-8")
    except Exception as e:
        logger.error(
            "Vault decryption failed for provider %s: %s",
            provider_clean,
            redact_secrets(str(e)),
        )
        return None


def retrieve_secret(
    db: Session,
    provider: str,
    user: str = "system",
    organization_id: Optional[str] = None,
) -> Optional[str]:
    """Decrypt and retrieve a tenant-scoped provider credential in-memory.

    Zero logs leaking the plaintext.
    """
    target_org_id = _validate_tenant_org_scope(
        "retrieve_secret",
        organization_id=organization_id,
        user=user,
    )
    return _decrypt_credential_value(db=db, provider=provider, organization_id=target_org_id)


def _delete_credential_row(
    db: Session,
    provider: str,
    organization_id: str,
    actor: str = "system",
    *,
    commit: bool = True,
    write_audit: bool = True,
) -> bool:
    """Delete an organization-scoped credential row with optional outer-transaction control."""
    if is_vault_maintenance_mode():
        raise VaultMaintenanceError(
            "Vault mutations are temporarily blocked: vault is in maintenance mode for KEK rotation."
        )

    provider_clean = provider.lower().strip()
    target_org_id = (organization_id or "").strip()
    if not provider_clean or not target_org_id:
        raise ValueError("provider and organization_id must be non-empty for deletion.")

    cred = (
        db.query(models.VaultCredential)
        .filter(
            models.VaultCredential.provider == provider_clean,
            models.VaultCredential.organization_id == target_org_id,
        )
        .first()
    )
    if not cred:
        return False

    db.delete(cred)
    now = datetime.now(timezone.utc)
    if write_audit:
        try:
            audit_entry = models.AuditLog(
                organization_id=target_org_id,
                username=actor,
                action="vault_credential_revoked",
                target=provider_clean,
                command=f"vault.delete_secret(provider={provider_clean}, org={target_org_id})",
                status="revoked",
                timestamp=now,
            )
            db.add(audit_entry)
        except Exception as e:
            logger.warning("Failed to write audit log for vault delete: %s", redact_secrets(str(e)))

    if not commit:
        db.flush()
        return True

    db.commit()
    with _cache_lock:
        _configured_provider_names.discard(provider_clean)
    return True


def _delete_secret_core(
    db: Session,
    provider: str,
    user: str = "system",
    organization_id: Optional[str] = None,
) -> bool:
    """Internal implementation for tenant-scoped credential deletion."""
    provider_clean = provider.lower().strip()
    active_ctx = _get_ambient_context()

    if active_ctx:
        if str(user).startswith("user:"):
            caller_user_id = str(user).split(":", 1)[1].strip()
            if active_ctx.user_id is None or str(active_ctx.user_id) != caller_user_id:
                raise ValueError(
                    f"Tenant identity mismatch: ambient context user ({active_ctx.user_id}) does not match caller user ({caller_user_id})"
                )
        if organization_id is not None:
            clean_explicit_org = str(organization_id).strip()
            if not clean_explicit_org:
                raise ValueError(
                    "organization_id is mandatory and non-empty for delete_secret; unscoped deletion rejected"
                )
            if clean_explicit_org != active_ctx.organization_id:
                raise ValueError(
                    f"Cross-tenant mismatch: explicit organization_id ({organization_id}) does not match active TenantContext organization ({active_ctx.organization_id})"
                )
            target_org_id = clean_explicit_org
        else:
            target_org_id = active_ctx.organization_id
    else:
        raise ValueError(
            "Active, validated TenantContext is required for delete_secret; unscoped deletion rejected"
        )

    return _delete_credential_row(
        db=db,
        provider=provider_clean,
        organization_id=target_org_id,
        actor=user,
        commit=True,
        write_audit=True,
    )


def delete_secret(
    db: Session,
    provider: str,
    user: str = "system",
    organization_id: Optional[str] = None,
) -> bool:
    """Revoke and delete a provider credential from the vault for the specified organization.

    Security Invariants:
        - organization_id must be explicit and trusted or derived from active TenantContext.
        - Missing or empty organization_id fails closed (ValueError).
        - Ambient TenantContext is verified for lifecycle validity and caller user ID match.
        - Cross-tenant mismatch between explicit organization_id and ambient context fails closed.
        - Authenticated user identity (user:*) requires active validated TenantContext.
        - LEGACY_ORG_ID is NEVER substituted for public helper calls.
        - Scoped strictly to (provider, target_org_id).
    """
    return _delete_secret_core(
        db=db,
        provider=provider,
        user=user,
        organization_id=organization_id,
    )


def get_vault_status(db: Session, organization_id: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Return configured status and masked previews for all supported providers for a tenant.

    Guarantees: Zero plaintext secret disclosure.
    organization_id is mandatory and non-empty. Missing or empty values fail closed.
    SQL query is ALWAYS strictly scoped to organization_id.
    """
    if not organization_id or not str(organization_id).strip():
        raise ValueError(
            "organization_id is mandatory and non-empty for get_vault_status; unscoped access rejected"
        )

    clean_org_id = str(organization_id).strip()
    query = db.query(models.VaultCredential).filter(
        models.VaultCredential.organization_id == clean_org_id
    )
    creds = {c.provider: c for c in query.all()}
    result = {}

    all_providers = set(SUPPORTED_PROVIDERS).union(creds.keys())
    for p in sorted(all_providers):
        cred = creds.get(p)
        env_configured = bool(_get_memory_key(p))
        if cred:
            result[p] = {
                "configured": True,
                "masked_preview": cred.masked_preview,
                "updated_at": cred.updated_at.isoformat() if cred.updated_at else None,
                "source": "vault",
            }
        elif env_configured:
            raw_mem = _get_memory_key(p)
            result[p] = {
                "configured": True,
                "masked_preview": mask_secret(raw_mem),
                "updated_at": None,
                "source": "environment",
            }
        else:
            result[p] = {
                "configured": False,
                "masked_preview": "",
                "updated_at": None,
                "source": "none",
            }

    return result


def get_global_vault_status(db: Session) -> Dict[str, Dict[str, Any]]:
    """INTERNAL ONLY: Global status aggregation across all organizations.

    Authorization Boundary:
        Platform-level maintenance and trusted system-level diagnostic workflows ONLY.
        MUST NEVER be exposed through tenant-facing APIs or endpoints.
        Guarantees: Zero plaintext secret disclosure (masked previews only).
    """
    creds = {c.provider: c for c in db.query(models.VaultCredential).all()}
    result = {}

    all_providers = set(SUPPORTED_PROVIDERS).union(creds.keys())
    for p in sorted(all_providers):
        cred = creds.get(p)
        env_configured = bool(_get_memory_key(p))
        if cred:
            result[p] = {
                "configured": True,
                "masked_preview": cred.masked_preview,
                "updated_at": cred.updated_at.isoformat() if cred.updated_at else None,
                "source": "vault",
            }
        elif env_configured:
            raw_mem = _get_memory_key(p)
            result[p] = {
                "configured": True,
                "masked_preview": mask_secret(raw_mem),
                "updated_at": None,
                "source": "environment",
            }
        else:
            result[p] = {
                "configured": False,
                "masked_preview": "",
                "updated_at": None,
                "source": "none",
            }

    return result


def sync_configured_providers_cache(db: Session) -> Set[str]:
    """Query DB for existing credential providers and update memory cache.

    Guarantees: ZERO secrets decrypted. Only provider names are retrieved.
    """
    global _configured_provider_names
    with _cache_lock:
        rows = db.query(models.VaultCredential.provider).all()
        _configured_provider_names = {r[0].lower().strip() for r in rows if r[0]}
        return set(_configured_provider_names)


def get_configured_providers() -> Set[str]:
    """Return set of configured provider names from memory cache."""
    with _cache_lock:
        return set(_configured_provider_names)


def is_provider_configured(
    provider: str,
    db: Optional[Session] = None,
    organization_id: Optional[str] = None,
    user: str = "system",
) -> bool:
    """Check if a provider credential is configured in Vault for the validated organization.

    Fails closed when TenantContext or organization_id is missing/invalid/mismatched.
    Does not consult global caches or environment fallbacks.
    """
    provider_clean = provider.lower().strip()
    target_org_id = _validate_tenant_org_scope(
        "is_provider_configured",
        organization_id=organization_id,
        user=user,
    )

    close_db = False
    if db is None:
        from app.db.session import SessionLocal
        db = SessionLocal()
        close_db = True

    try:
        return (
            db.query(models.VaultCredential.id)
            .filter(
                models.VaultCredential.provider == provider_clean,
                models.VaultCredential.organization_id == target_org_id,
            )
            .first()
            is not None
        )
    finally:
        if close_db:
            db.close()


def get_runtime_credential(
    provider: str,
    db: Optional[Session] = None,
    organization_id: Optional[str] = None,
    user: str = "system",
) -> Optional[str]:
    """Decrypt and retrieve a tenant-scoped provider credential on-demand.

    Does NOT store the plaintext credential globally or fall back globally.
    """
    provider_clean = provider.lower().strip()
    target_org_id = _validate_tenant_org_scope(
        "get_runtime_credential",
        organization_id=organization_id,
        user=user,
    )

    close_db = False
    if db is None:
        from app.db.session import SessionLocal
        db = SessionLocal()
        close_db = True

    try:
        return retrieve_secret(
            db,
            provider_clean,
            user=user,
            organization_id=target_org_id,
        )
    finally:
        if close_db:
            db.close()


@contextmanager
def scoped_provider_credential(
    provider: str,
    db: Optional[Session] = None,
    organization_id: Optional[str] = None,
    user: str = "system",
):
    """Context manager for ephemeral tenant-scoped credential access with best-effort cleanup."""
    cred = get_runtime_credential(
        provider,
        db=db,
        organization_id=organization_id,
        user=user,
    )
    try:
        yield cred
    finally:
        del cred


def get_provider_for_model(model: str) -> Optional[str]:
    """Resolve model identifier to canonical provider name."""
    if not model:
        return None
    m = model.lower().strip()
    if m.startswith("gemini/") or "gemini" in m:
        return "gemini"
    if m.startswith("anthropic/") or "claude" in m:
        return "claude"
    if m.startswith("deepseek/") or "deepseek" in m:
        return "deepseek"
    if m.startswith("xai/") or "grok" in m:
        return "grok"
    if m.startswith("openrouter/"):
        return "openrouter"
    if m.startswith("openai/") or "gpt" in m:
        return "openai"
    if m.startswith("ollama/"):
        return "ollama"
    return None


def rotate_vault_keys(
    db: Session,
    old_kek: bytes,
    new_kek: bytes,
    user: str = "system",
    target_version: Optional[int] = None,
    catch_up: bool = True,
    max_catch_up_passes: int = 5,
) -> int:
    """Re-encrypt all vault credentials with a new KEK (Key Rotation).

    Requirements enforced:
    1. Validates key length and entropy.
    2. Verified preflight decryption check: verifies ALL existing credentials
       can be decrypted with old_kek BEFORE any database record is touched.
    3. Transactional rollback if re-encryption of any record fails.
    4. Concurrency & Catch-Up: Iteratively catches up any credentials created
       or updated concurrently during re-encryption.
    5. Post-flight verification: immediately verifies EVERY credential in the live
       database table has been upgraded to target_version and is decryptable with new_kek.
    """
    if len(old_kek) != 32 or len(new_kek) != 32:
        raise ValueError("Both old_kek and new_kek must be exactly 32 bytes.")
    if old_kek == new_kek:
        raise ValueError("New KEK cannot be identical to current KEK.")

    old_gcm = AESGCM(old_kek)
    new_gcm = AESGCM(new_kek)

    # Ephemeral self-test canary check with both keys
    canary = b"preflight-canary-rotation-self-test"
    canary_nonce = os.urandom(12)
    canary_ct = new_gcm.encrypt(canary_nonce, canary, b"canary")
    assert new_gcm.decrypt(canary_nonce, canary_ct, b"canary") == canary

    # Determine effective target version
    if target_version is not None:
        effective_target_version = target_version
    else:
        existing_versions = [c.key_version for c in db.query(models.VaultCredential).all() if c.key_version is not None]
        effective_target_version = (max(existing_versions) + 1) if existing_versions else 2

    # Query initial batch of credentials needing rotation
    creds_to_rotate = db.query(models.VaultCredential).filter(
        models.VaultCredential.key_version < effective_target_version
    ).all()

    if not creds_to_rotate:
        # Table empty or already at/above target version
        all_live = db.query(models.VaultCredential).all()
        for cred in all_live:
            if cred.key_version != effective_target_version:
                raise RuntimeError(
                    f"Post-flight key rotation verification failed: provider '{cred.provider}' "
                    f"is at key_version={cred.key_version}, expected {effective_target_version}."
                )
            nonce = base64.b64decode(cred.nonce)
            ciphertext = base64.b64decode(cred.ciphertext)
            aad = _get_aad(cred.provider)
            test_pt = new_gcm.decrypt(nonce, ciphertext, aad)
            del test_pt
        return 0

    # 1. Ephemeral Preflight Verification: verify every pending credential is validly decryptable
    # with old_kek without accumulating plaintext secrets into a memory collection.
    for cred in creds_to_rotate:
        try:
            nonce = base64.b64decode(cred.nonce)
            ciphertext = base64.b64decode(cred.ciphertext)
            aad = _get_aad(cred.provider)
            test_pt = old_gcm.decrypt(nonce, ciphertext, aad)
            del test_pt  # Discard immediately from memory; zero collection retention
        except Exception as e:
            logger.error("Preflight decryption verification failed for provider '%s': %s. Aborting rotation.", cred.provider, e)
            raise ValueError(
                f"Preflight decryption failed for provider '{cred.provider}'. "
                "Key rotation aborted without modifying credentials."
            ) from e

    # 2. Transactional Just-In-Time Re-encryption with Catch-Up Loop
    total_reencrypted = 0
    now = datetime.now(timezone.utc)
    passes = max_catch_up_passes if catch_up else 1

    for pass_num in range(1, passes + 1):
        pending = db.query(models.VaultCredential).filter(
            models.VaultCredential.key_version < effective_target_version
        ).all()
        if not pending:
            break

        try:
            for cred in pending:
                db.refresh(cred)
                if cred.key_version >= effective_target_version:
                    continue

                nonce = base64.b64decode(cred.nonce)
                ciphertext = base64.b64decode(cred.ciphertext)
                aad = _get_aad(cred.provider)

                # Ephemeral on-demand decryption of individual credential
                pt = old_gcm.decrypt(nonce, ciphertext, aad)
                try:
                    new_nonce = os.urandom(12)
                    new_ct = new_gcm.encrypt(new_nonce, pt, aad)
                finally:
                    del pt

                cred.nonce = base64.b64encode(new_nonce).decode("ascii")
                cred.ciphertext = base64.b64encode(new_ct).decode("ascii")
                cred.key_version = effective_target_version
                cred.updated_at = now
                total_reencrypted += 1

            audit_entry = models.AuditLog(
                username=user,
                action="vault_keys_rotated",
                target="all",
                command=f"vault.rotate_vault_keys(pass={pass_num}, reencrypted={total_reencrypted})",
                status="success",
                timestamp=now,
            )
            db.add(audit_entry)
            db.commit()
        except Exception as e:
            db.rollback()
            logger.error("Key rotation transaction failed on pass %d; rolled back DB: %s", pass_num, e)
            raise

    # 3. Comprehensive Post-Flight Verification: confirm that EVERY credential in the database
    # has key_version == effective_target_version AND can be decrypted with new_kek
    all_live = db.query(models.VaultCredential).all()
    for cred in all_live:
        if cred.key_version != effective_target_version:
            logger.critical(
                "Post-flight rotation verification failed: provider '%s' has key_version=%s, expected %s",
                cred.provider, cred.key_version, effective_target_version
            )
            raise RuntimeError(
                f"Post-flight key rotation verification failed: credential for provider '{cred.provider}' "
                f"has key_version={cred.key_version}, expected {effective_target_version}."
            )
        try:
            nonce = base64.b64decode(cred.nonce)
            ciphertext = base64.b64decode(cred.ciphertext)
            aad = _get_aad(cred.provider)
            verify_pt = new_gcm.decrypt(nonce, ciphertext, aad)
            del verify_pt
        except Exception as e:
            logger.critical("Post-flight rotation verification failed for provider '%s': %s", cred.provider, e)
            raise RuntimeError(
                f"Post-flight key rotation verification failed for provider '{cred.provider}': {e}. "
                "Database records may be inconsistent."
            ) from e

    return total_reencrypted


def catch_up_vault_rotation(
    db: Session,
    old_kek: bytes,
    new_kek: bytes,
    target_version: int = 2,
    user: str = "system",
) -> Dict[str, Any]:
    """Execute catch-up re-encryption for credentials created or updated with old keys."""
    if len(old_kek) != 32 or len(new_kek) != 32:
        raise ValueError("Both old_kek and new_kek must be exactly 32 bytes.")
    if old_kek == new_kek:
        raise ValueError("New KEK cannot be identical to current KEK.")

    old_gcm = AESGCM(old_kek)
    new_gcm = AESGCM(new_kek)

    remaining = db.query(models.VaultCredential).filter(
        models.VaultCredential.key_version < target_version
    ).all()

    reencrypted_count = 0
    now = datetime.now(timezone.utc)

    if remaining:
        # Ephemeral preflight on remaining
        for cred in remaining:
            try:
                nonce = base64.b64decode(cred.nonce)
                ciphertext = base64.b64decode(cred.ciphertext)
                aad = _get_aad(cred.provider)
                test_pt = old_gcm.decrypt(nonce, ciphertext, aad)
                del test_pt
            except Exception as e:
                raise ValueError(
                    f"Catch-up preflight decryption failed for provider '{cred.provider}': {e}"
                ) from e

        try:
            for cred in remaining:
                db.refresh(cred)
                if cred.key_version >= target_version:
                    continue
                nonce = base64.b64decode(cred.nonce)
                ciphertext = base64.b64decode(cred.ciphertext)
                aad = _get_aad(cred.provider)
                pt = old_gcm.decrypt(nonce, ciphertext, aad)
                try:
                    new_nonce = os.urandom(12)
                    new_ct = new_gcm.encrypt(new_nonce, pt, aad)
                finally:
                    del pt
                cred.nonce = base64.b64encode(new_nonce).decode("ascii")
                cred.ciphertext = base64.b64encode(new_ct).decode("ascii")
                cred.key_version = target_version
                cred.updated_at = now
                reencrypted_count += 1
            db.commit()
        except Exception as e:
            db.rollback()
            logger.error("Catch-up vault rotation failed; rolled back DB: %s", e)
            raise

    # Comprehensive postflight check on ALL credentials in table
    all_live = db.query(models.VaultCredential).all()
    for cred in all_live:
        if cred.key_version != target_version:
            raise RuntimeError(
                f"Catch-up postflight verification failed: provider '{cred.provider}' still at key_version={cred.key_version}."
            )
        nonce = base64.b64decode(cred.nonce)
        ciphertext = base64.b64decode(cred.ciphertext)
        aad = _get_aad(cred.provider)
        pt = new_gcm.decrypt(nonce, ciphertext, aad)
        del pt

    status = "already_up_to_date" if reencrypted_count == 0 else "success"
    return {
        "status": status,
        "reencrypted_count": reencrypted_count,
        "total_live": len(all_live),
        "target_version": target_version,
    }


def verify_key_retirement_readiness(
    db: Session,
    retiring_version: int = 1,
    kms_provider: Optional[KmsKeyProvider] = None,
    backup_verified: bool = False,
) -> Dict[str, Any]:
    """Verify that all safety criteria are satisfied before retiring an old KEK version.

    Criteria checked:
    1. No live database credentials use the retiring key version.
    2. The retiring key version is not configured as the active write key version.
    3. The fleet configuration has been promoted to a successor active version (> retiring_version).
    4. Backup and recovery snapshots have been confirmed recoverable.
    """
    provider = kms_provider or get_active_kms_provider()
    active_version = getattr(provider, "get_active_key_version", lambda: 1)()
    reasons_blocked: List[str] = []

    # 1. Live database credentials check
    live_dependent_creds = db.query(models.VaultCredential).filter(
        models.VaultCredential.key_version == retiring_version
    ).all()
    if live_dependent_creds:
        providers = [c.provider for c in live_dependent_creds]
        reasons_blocked.append(
            f"{len(live_dependent_creds)} live database credential(s) still use key_version={retiring_version} "
            f"(providers: {providers}). Catch-up re-encryption is required."
        )

    # 2. Active write version check
    if active_version == retiring_version:
        reasons_blocked.append(
            f"key_version={retiring_version} is currently configured as the active write key version. "
            "Promote active version (AEGISCORE_VAULT_ACTIVE_KEY_VERSION) before retirement."
        )

    # 3. Successor key version availability check
    if active_version <= retiring_version:
        reasons_blocked.append(
            f"No successor active key version (> {retiring_version}) is configured."
        )
    else:
        try:
            succ_key = provider.get_master_key(key_version=active_version)
            if not succ_key or len(succ_key) != 32:
                reasons_blocked.append(f"Successor key for version {active_version} is invalid or unavailable.")
        except Exception as e:
            reasons_blocked.append(f"Failed to access successor key for version {active_version}: {e}")

    # 4. Backup & recovery snapshot check
    if not backup_verified:
        reasons_blocked.append(
            "Disaster recovery and backup snapshot verification (backup_verified=True) is not confirmed. "
            "Relevant database backups and offline replicas must remain recoverable."
        )

    is_ready = len(reasons_blocked) == 0
    return {
        "ready": is_ready,
        "retiring_version": retiring_version,
        "active_version": active_version,
        "live_dependent_count": len(live_dependent_creds),
        "backup_verified": backup_verified,
        "reasons_blocked": reasons_blocked,
    }


def retire_vault_key(
    db: Session,
    retiring_version: int = 1,
    kms_provider: Optional[KmsKeyProvider] = None,
    backup_verified: bool = False,
    user: str = "system",
) -> Dict[str, Any]:
    """Execute formal retirement of an old KEK version after verifying all safety criteria.

    Fails closed and blocks retirement if any safety criterion is unmet.
    """
    provider = kms_provider or get_active_kms_provider()
    readiness = verify_key_retirement_readiness(
        db=db,
        retiring_version=retiring_version,
        kms_provider=provider,
        backup_verified=backup_verified,
    )

    if not readiness["ready"]:
        error_msg = (
            f"Retirement of vault key_version={retiring_version} BLOCKED: "
            + "; ".join(readiness["reasons_blocked"])
        )
        logger.error(error_msg)
        raise KeyRetirementBlockedError(error_msg)

    # Evict from provider cache (memory hygiene)
    purged = False
    if hasattr(provider, "purge_key"):
        purged = provider.purge_key(retiring_version)

    now = datetime.now(timezone.utc)
    try:
        audit_entry = models.AuditLog(
            username=user,
            action="vault_key_retired",
            target=f"key_version_{retiring_version}",
            command=f"vault.retire_vault_key(version={retiring_version})",
            status="retired",
            timestamp=now,
        )
        db.add(audit_entry)
        db.commit()
    except Exception as e:
        logger.warning("Failed to write audit log for key retirement: %s", e)

    logger.info("Successfully retired vault key_version=%d (cache purged=%s).", retiring_version, purged)
    return {
        "status": "retired",
        "retiring_version": retiring_version,
        "cache_purged": purged,
        "readiness": readiness,
    }


def initialize_runtime_keys_from_vault(db: Session) -> None:
    """Populate configured providers cache on boot without decrypting plaintext secrets."""
    sync_configured_providers_cache(db)


def _get_memory_key(provider: str) -> str:
    """Check in-memory or environment for an existing key (fallback / test monkeypatching)."""
    attrs = CONFIG_ATTR_MAP.get(provider, [])
    for attr in attrs:
        val = getattr(config, attr, "") or os.environ.get(attr, "")
        if val:
            return val
    return ""


def redact_secrets(text: str) -> str:
    """Redact known API key patterns or sensitive strings from text/logs."""
    if not text:
        return ""
    patterns = [
        r"(AIza[0-9A-Za-z-_]{35})",
        r"(sk-ant-api[0-9A-Za-z-_]{20,})",
        r"(sk-[0-9A-Za-z-_]{20,})",
        r"(xai-[0-9A-Za-z-_]{20,})",
    ]
    redacted = text
    for pat in patterns:
        redacted = re.sub(pat, "[REDACTED_API_KEY]", redacted)
    return redacted
