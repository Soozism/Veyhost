// Vault cryptography, byte-compatible with the Rust `veyhost-vault`
// crate (verified against Rust-generated vectors in
// test/vault_crypto_test.dart):
// - KEK = Argon2id(master password, salt, recorded KdfParams,
//   32 B); current/legacy parameters are m=19 MiB, t=2, p=1
//   (OWASP), stored beside the wrapped key since issue #59.
// - Vault key and records: XChaCha20-Poly1305, 24-byte nonce,
//   ciphertext||tag, AAD `veyhost/vault-key-wrap/v1` for the wrapped
//   key and, per record (format v2, issue #45),
//   `veyhost/record/v2/<vault>/<id>/<kind>/<deleted>/base-<rev>`
//   with the same fields repeated inside the encrypted wrapper.
// - Team keys: X25519 ephemeral-static + HKDF-SHA256 (salt = ephemeral
//   public || recipient public, info/AAD =
//   `veyhost/team-vault-key-wrap/v1/<vault>/epoch-<n>/<account>`).
// The master password and vault key never leave the device.
import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'models.dart';

class VaultCryptoException implements Exception {
  const VaultCryptoException(this.message);
  final String message;
  @override
  String toString() => message;
}

const _wrapAad = 'veyhost/vault-key-wrap/v1';
const _memberWrapInfo = 'veyhost/team-vault-key-wrap/v1';

final _aead = Xchacha20.poly1305Aead();

Uint8List _b64(String s, String what) {
  try {
    return base64Decode(s);
  } on FormatException {
    throw VaultCryptoException('Invalid encoded data ($what)');
  }
}

Future<Uint8List> _decrypt(
  List<int> key,
  EncryptedBlob blob,
  List<int> aad,
) async {
  final nonce = _b64(blob.nonceB64, 'nonce');
  if (nonce.length != 24) {
    throw const VaultCryptoException('Invalid encoded data (bad nonce length)');
  }
  final cipherText = _b64(blob.ciphertextB64, 'ciphertext');
  if (cipherText.length < 16) {
    throw const VaultCryptoException('Decryption failed');
  }
  try {
    final clear = await _aead.decrypt(
      SecretBox(
        cipherText.sublist(0, cipherText.length - 16),
        nonce: nonce,
        mac: Mac(cipherText.sublist(cipherText.length - 16)),
      ),
      secretKey: SecretKey(key),
      aad: aad,
    );
    return Uint8List.fromList(clear);
  } on SecretBoxAuthenticationError {
    throw const VaultCryptoException(
      'Decryption failed: wrong password or corrupted data',
    );
  }
}

/// Derive the KEK exactly like `veyhost_vault::derive_kek`
/// (current parameters unless recorded ones are passed, #59).
/// Out-of-range recorded parameters are refused, not attempted:
/// they can come from a malicious server and must not turn
/// unlock into a memory/CPU exhaustion.
Future<Uint8List> deriveKek(
  String masterPassword,
  List<int> salt, [
  KdfParams params = KdfParams.current,
]) async {
  final inRange =
      params.mCostKib >= 8192 &&
      params.mCostKib <= 262144 &&
      params.tCost >= 1 &&
      params.tCost <= 10 &&
      params.pCost >= 1 &&
      params.pCost <= 8 &&
      params.mCostKib >= 8 * params.pCost &&
      (params.version == 0x10 || params.version == 0x13);
  if (!inRange) {
    throw const VaultCryptoException(
      'Invalid encoded data (argon2 parameters out of accepted range)',
    );
  }
  final algorithm = Argon2id(
    parallelism: params.pCost,
    memory: params.mCostKib, // KiB blocks
    iterations: params.tCost,
    hashLength: 32,
  );
  final key = await algorithm.deriveKey(
    secretKey: SecretKey(utf8.encode(masterPassword)),
    nonce: salt,
  );
  return Uint8List.fromList(await key.extractBytes());
}

/// Unwrap the personal vault key with the master password.
/// Throws [VaultCryptoException] on a wrong password.
Future<Uint8List> unwrapVaultKey(
  WrappedVaultKey wrapped,
  String masterPassword,
) async {
  final salt = _b64(wrapped.saltB64, 'salt');
  if (salt.length != 16) {
    throw const VaultCryptoException('Invalid encoded data (bad salt length)');
  }
  final kek = await deriveKek(masterPassword, salt, wrapped.kdf ?? KdfParams.legacy);
  final key = await _decrypt(kek, wrapped.wrapped, utf8.encode(_wrapAad));
  if (key.length != 32) {
    throw const VaultCryptoException('Decryption failed');
  }
  return key;
}

/// Parse a grouped-hex recovery key like
/// `veyhost_vault::parse_recovery_key` (issue #59): 68 hex chars
/// = 32-byte key + 2-byte checksum (first bytes of
/// SHA-256("veyhost/recovery-key/v2" || key)), verified so a
/// transcription typo reads as malformed, not as a wrong key.
/// Legacy 64-hex keys without the checksum group still parse.
Future<Uint8List> parseRecoveryKey(String text) async {
  final cleaned = text.replaceAll(RegExp(r'[\s-]'), '');
  if (cleaned.length != 64 && cleaned.length != 68) {
    throw const VaultCryptoException('Recovery key is malformed');
  }
  final raw = Uint8List(cleaned.length ~/ 2);
  for (var i = 0; i < raw.length; i++) {
    final v = int.tryParse(cleaned.substring(i * 2, i * 2 + 2), radix: 16);
    if (v == null) {
      throw const VaultCryptoException('Recovery key is malformed');
    }
    raw[i] = v;
  }
  final bytes = Uint8List.fromList(raw.sublist(0, 32));
  if (cleaned.length == 68) {
    final digest = await Sha256().hash([
      ...utf8.encode('veyhost/recovery-key/v2'),
      ...bytes,
    ]);
    if (digest.bytes[0] != raw[32] || digest.bytes[1] != raw[33]) {
      throw const VaultCryptoException('Recovery key is malformed');
    }
  }
  return bytes;
}

Future<Uint8List> unwrapVaultKeyWithRecovery(
  EncryptedBlob wrapped,
  String recoveryKeyText,
) async {
  final recovery = await parseRecoveryKey(recoveryKeyText);
  final key = await _decrypt(recovery, wrapped, utf8.encode(_wrapAad));
  if (key.length != 32) {
    throw const VaultCryptoException('Decryption failed');
  }
  return key;
}

/// Decrypt and authenticate one record envelope (issue #45).
/// Returns the record body JSON text, or null for an authenticated
/// tombstone. Throws [VaultCryptoException] for legacy v1 records
/// (unauthenticated kind/deleted/tombstone — sync from desktop
/// first so they are re-uploaded as v2), for any envelope field
/// that disagrees with the encrypted wrapper, and for AEAD
/// failures. The caller additionally checks scope and monotonic
/// revisions before applying anything.
Future<String?> decryptRecord(List<int> vaultKey, RecordEnvelope record) async {
  if (record.formatVersion != 2) {
    throw VaultCryptoException(
      'Record is in the old unauthenticated format (v${record.formatVersion}); '
      'sync once from desktop so it is re-uploaded in the authenticated format.',
    );
  }
  if (record.nonceB64.isEmpty || record.ciphertextB64.isEmpty) {
    throw const VaultCryptoException(
      'Unauthenticated record (empty ciphertext) refused',
    );
  }
  final clear = await _decrypt(
    vaultKey,
    EncryptedBlob(
      nonceB64: record.nonceB64,
      ciphertextB64: record.ciphertextB64,
    ),
    utf8.encode(record.aad),
  );
  final wrapper = jsonDecode(utf8.decode(clear));
  if (wrapper is! Map ||
      wrapper['v'] != 2 ||
      wrapper['vault_id'] != record.vaultId ||
      wrapper['id'] != record.id ||
      wrapper['kind'] != record.kind ||
      wrapper['deleted'] != record.deleted ||
      wrapper['base_revision'] != record.baseRevision) {
    throw const VaultCryptoException(
      'Record envelope does not match its authenticated contents; refused',
    );
  }
  final body = wrapper['body'];
  if (record.deleted) {
    if (body != null) {
      throw const VaultCryptoException('Decryption failed');
    }
    return null;
  }
  if (body is! Map) {
    throw const VaultCryptoException('Decryption failed');
  }
  if (body['id'] != null && body['id'] != record.id) {
    throw const VaultCryptoException(
      'Record body belongs to a different record id; refused',
    );
  }
  if (body['vault_id'] != null && body['vault_id'] != record.vaultId) {
    throw const VaultCryptoException(
      'Record body belongs to a different vault; refused',
    );
  }
  return jsonEncode(body);
}

/// Context binding a wrapped team key to vault/epoch/account,
/// matching `veyhost_sync::member_wrap_context`.
String memberWrapContext(String vaultId, int keyEpoch, String accountId) =>
    '$vaultId/epoch-$keyEpoch/$accountId';

/// Unwrap a team vault key with the account sharing secret
/// (base64, from the personal vault's team_identity record).
Future<Uint8List> unwrapTeamVaultKey({
  required String sharingSecretB64,
  required MemberWrappedKey wrapped,
  required String context,
}) async {
  final secret = _b64(sharingSecretB64, 'sharing secret');
  if (secret.length != 32) {
    throw const VaultCryptoException(
      'Invalid encoded data (bad sharing secret length)',
    );
  }
  final ephemeralPublic = _b64(wrapped.ephemeralPublicB64, 'ephemeral key');
  if (ephemeralPublic.length != 32) {
    throw const VaultCryptoException(
      'Invalid encoded data (bad public key length)',
    );
  }
  final x25519 = X25519();
  final keyPair = await x25519.newKeyPairFromSeed(secret);
  final recipientPublic = await keyPair.extractPublicKey();
  final shared = await x25519.sharedSecretKey(
    keyPair: keyPair,
    remotePublicKey: SimplePublicKey(ephemeralPublic, type: KeyPairType.x25519),
  );
  final sharedBytes = await shared.extractBytes();
  if (sharedBytes.every((b) => b == 0)) {
    // Small-order ephemeral key: shared secret would be public.
    throw const VaultCryptoException('Decryption failed');
  }
  final info = utf8.encode('$_memberWrapInfo/$context');
  final kek = await Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
    secretKey: SecretKey(sharedBytes),
    nonce: [...ephemeralPublic, ...recipientPublic.bytes],
    info: info,
  );
  final key = await _decrypt(await kek.extractBytes(), wrapped.wrapped, info);
  if (key.length != 32) {
    throw const VaultCryptoException('Decryption failed');
  }
  return key;
}

/// OpenSSH SHA-256 host-key fingerprint (`SHA256:<base64, unpadded>`)
/// of the SSH wire-format host key blob — the same string the desktop
/// pins in known-host records.
Future<String> hostKeyFingerprintSha256(List<int> hostKeyBlob) async {
  final hash = await Sha256().hash(hostKeyBlob);
  return 'SHA256:${base64Encode(hash.bytes).replaceAll('=', '')}';
}
