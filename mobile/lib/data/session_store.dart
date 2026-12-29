// On-device persistence. Two tiers, neither holds plaintext secrets:
// - Secure storage (Keychain / EncryptedSharedPreferences): session
//   token, account/device/vault ids, the *wrapped* vault key, and
//   host-key pins trusted on this phone.
// - App-documents file: the encrypted record cache (ciphertext
//   envelopes exactly as the server holds them) so the vault opens
//   offline after unlock. Plaintext records live in memory only.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:path_provider/path_provider.dart';

import 'models.dart';

class PersistedSession {
  const PersistedSession({
    required this.serverUrl,
    required this.email,
    required this.accountId,
    required this.token,
    required this.deviceId,
    required this.vaultId,
    this.wrappedKey,
    this.recoveryWrapped,
  });
  final String serverUrl;
  final String email;
  final String accountId;
  final String token;
  final String deviceId;
  final String vaultId;
  final WrappedVaultKey? wrappedKey;
  final EncryptedBlob? recoveryWrapped;

  PersistedSession copyWith({
    String? token,
    String? deviceId,
    WrappedVaultKey? wrappedKey,
    EncryptedBlob? recoveryWrapped,
  }) => PersistedSession(
    serverUrl: serverUrl,
    email: email,
    accountId: accountId,
    token: token ?? this.token,
    deviceId: deviceId ?? this.deviceId,
    vaultId: vaultId,
    wrappedKey: wrappedKey ?? this.wrappedKey,
    recoveryWrapped: recoveryWrapped ?? this.recoveryWrapped,
  );

  Map<String, dynamic> toJson() => {
    'server_url': serverUrl,
    'email': email,
    'account_id': accountId,
    'token': token,
    'device_id': deviceId,
    'vault_id': vaultId,
    if (wrappedKey != null) 'wrapped_key': wrappedKey!.toJson(),
    if (recoveryWrapped != null) 'recovery_wrapped': recoveryWrapped!.toJson(),
  };

  factory PersistedSession.fromJson(Map<String, dynamic> j) => PersistedSession(
    serverUrl: j['server_url'] as String? ?? '',
    email: j['email'] as String? ?? '',
    accountId: j['account_id'] as String? ?? '',
    token: j['token'] as String? ?? '',
    deviceId: j['device_id'] as String? ?? '',
    vaultId: j['vault_id'] as String? ?? '',
    wrappedKey: j['wrapped_key'] is Map
        ? WrappedVaultKey.fromJson(
            (j['wrapped_key'] as Map).cast<String, dynamic>(),
          )
        : null,
    recoveryWrapped: j['recovery_wrapped'] is Map
        ? EncryptedBlob.fromJson(
            (j['recovery_wrapped'] as Map).cast<String, dynamic>(),
          )
        : null,
  );
}

/// Cached ciphertext for one vault: envelopes by id + the revision
/// they are current to, for delta pulls.
class VaultCache {
  VaultCache({
    required this.vaultId,
    required this.revision,
    required this.records,
  });
  final String vaultId;
  int revision;
  final Map<String, RecordEnvelope> records;

  Map<String, dynamic> toJson() => {
    'vault_id': vaultId,
    'revision': revision,
    'records': [for (final r in records.values) r.toJson()],
  };

  factory VaultCache.fromJson(Map<String, dynamic> j) {
    final records = <String, RecordEnvelope>{};
    for (final r in (j['records'] as List? ?? const [])) {
      final env = RecordEnvelope.fromJson((r as Map).cast<String, dynamic>());
      records[env.id] = env;
    }
    return VaultCache(
      vaultId: j['vault_id'] as String? ?? '',
      revision: (j['revision'] as num?)?.toInt() ?? 0,
      records: records,
    );
  }
}

abstract class SessionStore {
  Future<PersistedSession?> loadSession();
  Future<void> saveSession(PersistedSession session);
  Future<VaultCache?> loadCache(String vaultId);
  Future<void> saveCache(VaultCache cache);

  /// Host-key pins trusted on this phone: `hostname:port` -> SHA256 fp.
  Future<Map<String, String>> loadLocalPins();
  Future<void> saveLocalPin(String hostname, int port, String fingerprint);
  Future<void> wipe();
}

class SecureSessionStore implements SessionStore {
  SecureSessionStore({FlutterSecureStorage? storage})
    : _storage = storage ?? const FlutterSecureStorage();

  final FlutterSecureStorage _storage;
  static const _sessionKey = 'veyhost.session.v1';
  static const _pinsKey = 'veyhost.local_pins.v1';

  Future<File> _cacheFile(String vaultId) async {
    final dir = await getApplicationDocumentsDirectory();
    return File('${dir.path}/veyhost-cache-$vaultId.json');
  }

  @override
  Future<PersistedSession?> loadSession() async {
    final raw = await _storage.read(key: _sessionKey);
    if (raw == null) return null;
    try {
      return PersistedSession.fromJson(
        (jsonDecode(raw) as Map).cast<String, dynamic>(),
      );
    } on FormatException {
      return null;
    }
  }

  @override
  Future<void> saveSession(PersistedSession session) =>
      _storage.write(key: _sessionKey, value: jsonEncode(session.toJson()));

  @override
  Future<VaultCache?> loadCache(String vaultId) async {
    final file = await _cacheFile(vaultId);
    if (!await file.exists()) return null;
    try {
      final cache = VaultCache.fromJson(
        (jsonDecode(await file.readAsString()) as Map).cast<String, dynamic>(),
      );
      return cache.vaultId == vaultId ? cache : null;
    } on FormatException {
      return null;
    } on FileSystemException {
      return null;
    }
  }

  @override
  Future<void> saveCache(VaultCache cache) async {
    final file = await _cacheFile(cache.vaultId);
    // Atomic-ish: write temp, rename over.
    final tmp = File('${file.path}.tmp');
    await tmp.writeAsString(jsonEncode(cache.toJson()), flush: true);
    await tmp.rename(file.path);
  }

  @override
  Future<Map<String, String>> loadLocalPins() async {
    final raw = await _storage.read(key: _pinsKey);
    if (raw == null) return {};
    try {
      return (jsonDecode(raw) as Map).cast<String, String>();
    } on FormatException {
      return {};
    }
  }

  @override
  Future<void> saveLocalPin(
    String hostname,
    int port,
    String fingerprint,
  ) async {
    final pins = await loadLocalPins();
    pins['$hostname:$port'] = fingerprint;
    await _storage.write(key: _pinsKey, value: jsonEncode(pins));
  }

  @override
  Future<void> wipe() async {
    final session = await loadSession();
    await _storage.delete(key: _sessionKey);
    await _storage.delete(key: _pinsKey);
    if (session != null) {
      final file = await _cacheFile(session.vaultId);
      if (await file.exists()) await file.delete();
    }
    // Team caches are keyed by vault id and hold only ciphertext;
    // remove every cache file so sign-out leaves nothing behind.
    final dir = await getApplicationDocumentsDirectory();
    await for (final entity in dir.list()) {
      if (entity is File &&
          entity.path.split('/').last.startsWith('veyhost-cache-')) {
        await entity.delete();
      }
    }
  }
}

/// In-memory store for tests.
class MemorySessionStore implements SessionStore {
  PersistedSession? session;
  final caches = <String, VaultCache>{};
  final pins = <String, String>{};

  @override
  Future<PersistedSession?> loadSession() async => session;
  @override
  Future<void> saveSession(PersistedSession s) async => session = s;
  @override
  Future<VaultCache?> loadCache(String vaultId) async => caches[vaultId];
  @override
  Future<void> saveCache(VaultCache cache) async =>
      caches[cache.vaultId] = cache;
  @override
  Future<Map<String, String>> loadLocalPins() async => {...pins};
  @override
  Future<void> saveLocalPin(String h, int p, String fp) async =>
      pins['$h:$p'] = fp;
  @override
  Future<void> wipe() async {
    session = null;
    caches.clear();
    pins.clear();
  }
}
