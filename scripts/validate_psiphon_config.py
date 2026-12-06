#!/usr/bin/env python3
"""Fail the build early if the Psiphon values are in a shape tunnel-core rejects.

Reads the same environment variables the Gradle build reads. Run it right
before ./gradlew assembleRelease.
"""
import base64
import json
import os
import re
import sys

errors, warnings = [], []


def env(name):
    return os.environ.get(name, "").strip()


def b64(v):
    if len(v) % 4 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", v):
        return None
    try:
        return base64.b64decode(v, validate=True)
    except Exception:
        return None


def check_id(name):
    v = env(name)
    if not v:
        errors.append(f"{name} is empty")
    elif set(v.upper()) == {"F"}:
        warnings.append(f"{name} is the FFFF... placeholder")
    elif not re.fullmatch(r"[0-9A-Fa-f]{16}", v):
        warnings.append(f"{name} is not 16 hex characters")


def check_urls(name, required=True):
    v = env(name)
    if not v:
        (errors if required else warnings).append(f"{name} is empty")
        return
    try:
        arr = json.loads(v)
    except ValueError as e:
        errors.append(f"{name} is not valid JSON ({e})")
        return
    if not isinstance(arr, list) or not arr:
        errors.append(f"{name} must be a non-empty JSON array")
        return
    has_zero = False
    for i, item in enumerate(arr):
        if not isinstance(item, dict):
            errors.append(
                f'{name}[{i}] must be an object like {{"URL": "<base64>", "OnlyAfterAttempts": 0}}, '
                f"not {type(item).__name__}  (this is Go's 'cannot unmarshal string into TransferURL')"
            )
            continue
        raw = b64(str(item.get("URL", "")))
        if raw is None:
            errors.append(f"{name}[{i}].URL must be standard base64 of the URL (Go: 'illegal base64 data')")
        elif not raw.startswith((b"http://", b"https://")):
            errors.append(f"{name}[{i}].URL decodes to something that is not an http(s) URL")
        if item.get("OnlyAfterAttempts", 0) == 0:
            has_zero = True
    if not has_zero:
        errors.append(f"{name}: at least one entry needs OnlyAfterAttempts = 0")


def check_rsa(name):
    v = env(name)
    if not v:
        errors.append(f"{name} is empty")
        return None
    raw = b64(v)
    if raw is None:
        errors.append(f"{name} is not valid base64")
        return None
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        key = serialization.load_der_public_key(raw)
        if not isinstance(key, rsa.RSAPublicKey):
            errors.append(f"{name} is not an RSA public key")
    except ImportError:
        pass
    except Exception as e:
        errors.append(f"{name} is not a DER public key ({e})")
    return v


def check_ed25519(name):
    v = env(name)
    if not v:
        warnings.append(f"{name} is empty (signed server entries will not verify)")
        return
    raw = b64(v)
    if raw is None or len(raw) != 32:
        got = "invalid base64" if raw is None else f"{len(raw)} bytes"
        errors.append(f"{name} must be a base64 Ed25519 key of 32 bytes, got {got} (wrong key pasted?)")


check_id("PSIPHON_PROPAGATION_CHANNEL_ID")
check_id("PSIPHON_SPONSOR_ID")
check_urls("PSIPHON_REMOTE_SERVER_LIST_URLS_JSON")
check_urls("PSIPHON_FEEDBACK_UPLOAD_URLS_JSON")
check_urls("PSIPHON_OBFUSCATED_SERVER_LIST_ROOT_URLS_JSON", required=False)
rsl = check_rsa("PSIPHON_REMOTE_SERVER_LIST_SIGNATURE_PUBLIC_KEY")
fb = check_rsa("PSIPHON_FEEDBACK_ENCRYPTION_PUBLIC_KEY")
check_ed25519("PSIPHON_SERVER_ENTRY_SIGNATURE_PUBLIC_KEY")
if rsl and fb and rsl == fb:
    warnings.append("REMOTE_SERVER_LIST_SIGNATURE_PUBLIC_KEY and FEEDBACK_ENCRYPTION_PUBLIC_KEY are identical")

for w in warnings:
    print(f"::warning::{w}")
for e in errors:
    print(f"::error::{e}")
if errors:
    sys.exit(1)
print("Psiphon config values look structurally valid.")
