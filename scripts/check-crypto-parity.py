#!/usr/bin/env python3
"""Rust <-> mobile crypto parity guard (issue #79).

Mobile carries a second, Dart implementation of the vault crypto
(no FFI: that would cost binary size and a native build per
platform for a handful of primitives). The drift risk is real, so
the protocol constants that must agree byte-for-byte are checked
mechanically here, on top of the Rust-generated test vectors in
mobile/test/: wrap/member-wrap AAD strings, record AAD formats and
the current Argon2id parameters. Change one side without the
other and this fails in CI instead of at a user's unlock screen.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def expect(pattern, text, what, problems):
    match = re.search(pattern, text)
    if not match:
        problems.append(f"could not find {what}")
        return None
    return match.group(1)


def main():
    problems = []
    vault_rs = read("crates/veyhost-vault/src/lib.rs")
    sync_rs = read("crates/veyhost-sync/src/lib.rs")
    crypto_dart = read("mobile/lib/data/vault_crypto.dart")
    models_dart = read("mobile/lib/data/models.dart")

    pairs = [
        (
            "vault-key wrap AAD",
            expect(r'WRAP_AAD: &\[u8\] = b"([^"]+)"', vault_rs, "Rust WRAP_AAD", problems),
            expect(r"_wrapAad = '([^']+)'", crypto_dart, "Dart _wrapAad", problems),
        ),
        (
            "team member wrap info",
            expect(
                r'MEMBER_WRAP_INFO: &\[u8\] = b"([^"]+)"',
                vault_rs,
                "Rust MEMBER_WRAP_INFO",
                problems,
            ),
            expect(
                r"_memberWrapInfo = '([^']+)'",
                crypto_dart,
                "Dart _memberWrapInfo",
                problems,
            ),
        ),
    ]
    for what, rust, dart in pairs:
        if rust is not None and dart is not None and rust != dart:
            problems.append(f"{what} differs: Rust {rust!r} != Dart {dart!r}")

    # Record AAD formats: compare the literal scaffolding, with the
    # interpolated fields normalised away on both sides.
    for version in ("v2", "v1"):
        rust = expect(
            rf'"(veyhost/record/{version}/[^"]+)"', sync_rs, f"Rust record {version} AAD", problems
        )
        dart = expect(
            rf"'(veyhost/record/{version}/[^']+)'", models_dart, f"Dart record {version} AAD", problems
        )
        if rust is None or dart is None:
            continue
        rust_norm = re.sub(r"\{[^}]*\}", "{}", rust)
        dart_norm = re.sub(r"\$\{[^}]*\}|\$\w+", "{}", dart)
        if rust_norm != dart_norm:
            problems.append(
                f"record {version} AAD format differs: Rust {rust!r} != Dart {dart!r}"
            )

    # Current Argon2id parameters (m KiB, t, p) on both sides.
    rust_kdf = re.search(
        r"CURRENT: Self = Self \{\s*m_cost_kib:\s*([\d_]+).*?"
        r"t_cost:\s*([\d_]+).*?p_cost:\s*([\d_]+)",
        vault_rs,
        re.S,
    )
    dart_kdf = re.search(
        r"mCostKib:\s*(\d+).*?tCost:\s*(\d+).*?pCost:\s*(\d+)",
        models_dart,
        re.S,
    )
    if not rust_kdf:
        problems.append("could not find Rust current KdfParams")
    if not dart_kdf:
        problems.append("could not find Dart KdfParams.current")
    if rust_kdf and dart_kdf:
        rust_params = tuple(g.replace("_", "") for g in rust_kdf.groups())
        if rust_params != dart_kdf.groups():
            problems.append(
                f"Argon2id parameters differ: Rust {rust_params} != "
                f"Dart {dart_kdf.groups()}"
            )

    if problems:
        for problem in problems:
            print(f"::error::crypto parity: {problem}", file=sys.stderr)
        return 1
    print("crypto parity ok: Rust and mobile constants agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
