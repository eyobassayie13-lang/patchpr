"""Envelope encryption vault for multi-tenant BYOK provider keys (AES-256-GCM)."""

from abc import ABC, abstractmethod
import base64
import binascii
from dataclasses import dataclass
import os
from typing import Optional


def _import_aesgcm():
    """Lazily imports AESGCM from cryptography so core CLI/worker imports stay extra-free."""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise ImportError(
            "cryptography is required for BYOK envelope encryption. "
            "Install with: pip install 'patchpr[github]'"
        ) from exc
    return AESGCM


def _decode_master_key(raw: bytes | str) -> bytes:
    """Decodes a 32-byte master key from raw bytes, 64-char hex, or base64."""
    if isinstance(raw, bytes):
        if len(raw) != 32:
            raise ValueError("Master key must be exactly 32 bytes")
        return raw

    text = raw.strip()
    if not text:
        raise ValueError("PATCHPR_MASTER_KEY is empty")

    if len(text) == 64:
        try:
            decoded = bytes.fromhex(text)
            if len(decoded) == 32:
                return decoded
        except ValueError:
            pass

    padded = text + ("=" * (-len(text) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded.encode("ascii"))
            if len(decoded) == 32:
                return decoded
        except (ValueError, binascii.Error, UnicodeEncodeError):
            continue

    raise ValueError(
        "PATCHPR_MASTER_KEY must decode to exactly 32 bytes (64-char hex or base64)"
    )


@dataclass(frozen=True)
class EncryptedKey:
    """Envelope-encrypted BYOK provider key material and metadata."""

    ciphertext: bytes
    nonce: bytes
    wrapped_dek: bytes
    kek_version: str
    last4: str


class KeyWrapper(ABC):
    """Abstract Key Encryption Key (KEK) wrapper for wrapping/unwrapping per-record DEKs."""

    kek_version: str

    @abstractmethod
    def wrap(self, dek: bytes) -> bytes:
        """Wraps a plaintext 32-byte Data Encryption Key (DEK)."""

    @abstractmethod
    def unwrap(self, wrapped_dek: bytes, kek_version: Optional[str] = None) -> bytes:
        """Unwraps a wrapped DEK back into its 32-byte plaintext form."""


class LocalKeyWrapper(KeyWrapper):
    """Dev/self-hosted KEK wrapper using a 32-byte PATCHPR_MASTER_KEY env secret."""

    def __init__(
        self,
        master_key: Optional[bytes | str] = None,
        kek_version: str = "local-v1",
        env_var: str = "PATCHPR_MASTER_KEY",
    ) -> None:
        self._explicit_key = _decode_master_key(master_key) if master_key is not None else None
        self.kek_version = kek_version
        self._env_var = env_var

    def _resolve_master_key(self) -> bytes:
        if self._explicit_key is not None:
            return self._explicit_key
        raw_env = os.environ.get(self._env_var, "").strip()
        if not raw_env:
            raise RuntimeError(
                f"{self._env_var} environment variable is required to seal or open tenant keys"
            )
        return _decode_master_key(raw_env)

    def wrap(self, dek: bytes) -> bytes:
        if len(dek) != 32:
            raise ValueError("DEK must be exactly 32 bytes")
        aesgcm = _import_aesgcm()(self._resolve_master_key())
        nonce = os.urandom(12)
        aad = f"patchpr-dek-wrap|{self.kek_version}".encode("utf-8")
        ct = aesgcm.encrypt(nonce, dek, aad)
        return nonce + ct

    def unwrap(self, wrapped_dek: bytes, kek_version: Optional[str] = None) -> bytes:
        ver = kek_version or self.kek_version
        if ver != self.kek_version:
            raise ValueError(
                f"Unsupported kek_version '{ver}' for LocalKeyWrapper('{self.kek_version}')"
            )
        raw = bytes(wrapped_dek)
        if len(raw) < 12 + 16:
            raise ValueError("Wrapped DEK payload is truncated or malformed")
        aesgcm = _import_aesgcm()(self._resolve_master_key())
        nonce, ct = raw[:12], raw[12:]
        aad = f"patchpr-dek-wrap|{ver}".encode("utf-8")
        return aesgcm.decrypt(nonce, ct, aad)


class KeyVault:
    """AES-256-GCM envelope encryption vault with strict tenant|provider AAD binding."""

    def __init__(self, wrapper: Optional[KeyWrapper] = None) -> None:
        self.wrapper: KeyWrapper = wrapper or LocalKeyWrapper()

    @staticmethod
    def _build_aad(tenant_id: str, provider: str) -> bytes:
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id must be a non-empty string")
        if not provider or not provider.strip():
            raise ValueError("provider must be a non-empty string")
        return f"{tenant_id}|{provider}".encode("utf-8")

    def seal(self, tenant_id: str, provider: str, plaintext_key: str) -> EncryptedKey:
        """Encrypts a tenant's provider API key with a fresh DEK and tenant|provider AAD."""
        if not isinstance(plaintext_key, str) or not plaintext_key.strip():
            raise ValueError("plaintext_key must be a non-empty string")
        aesgcm_cls = _import_aesgcm()
        dek = os.urandom(32)
        nonce = os.urandom(12)
        aad = self._build_aad(tenant_id, provider)
        ciphertext = aesgcm_cls(dek).encrypt(nonce, plaintext_key.encode("utf-8"), aad)
        wrapped_dek = self.wrapper.wrap(dek)
        last4 = plaintext_key[-4:] if len(plaintext_key) >= 4 else plaintext_key
        return EncryptedKey(
            ciphertext=ciphertext,
            nonce=nonce,
            wrapped_dek=wrapped_dek,
            kek_version=self.wrapper.kek_version,
            last4=last4,
        )

    def open(self, tenant_id: str, provider: str, encrypted: EncryptedKey) -> str:
        """Decrypts an EncryptedKey using the unwrapped DEK and strict tenant|provider AAD."""
        aesgcm_cls = _import_aesgcm()
        aad = self._build_aad(tenant_id, provider)
        dek = self.wrapper.unwrap(encrypted.wrapped_dek, encrypted.kek_version)
        plaintext = aesgcm_cls(dek).decrypt(
            bytes(encrypted.nonce),
            bytes(encrypted.ciphertext),
            aad,
        )
        return plaintext.decode("utf-8")
