// Repository: sign-in, vault unlock, record pull/decrypt, team vaults.
// The mobile companion is read/connect/run only in this stage: it
// never pushes records (no edits, no known-host pin sync), so there
// is no conflict surface on the phone. Pins trusted here are stored
// locally in secure storage.
import 'dart:convert';
import 'dart:io' show Platform;
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show compute;

import 'models.dart';
import 'session_store.dart';
import 'sync_api.dart';
import 'vault_crypto.dart';

/// Decrypted vault contents (memory only).
class VaultData {
  VaultData({
    this.meta,
    this.groups = const [],
    this.tags = const [],
    this.identities = const [],
    this.hosts = const [],
    this.snippets = const [],
    this.knownHosts = const [],
    this.teamIdentity,
    this.autoLockMinutes,
    this.undecryptable = 0,
  });
  final VaultMeta? meta;
  final List<Group> groups;
  final List<Tag> tags;
  final List<Identity> identities;
  final List<Host> hosts;
  final List<Snippet> snippets;
  final List<KnownHost> knownHosts;
  final TeamIdentity? teamIdentity;
  final int? autoLockMinutes;

  /// Records that failed AEAD/JSON decode (counted, never fatal:
  /// one corrupt record must not lock the user out of the rest).
  final int undecryptable;

  Identity? identityById(String? id) {
    if (id == null) return null;
    for (final i in identities) {
      if (i.id == id) return i;
    }
    return null;
  }

  Host? hostById(String id) {
    for (final h in hosts) {
      if (h.id == id) return h;
    }
    return null;
  }

  String? groupName(String? id) {
    if (id == null) return null;
    for (final g in groups) {
      if (g.id == id) return g.name;
    }
    return null;
  }

  KnownHost? knownHost(String hostname, int port) {
    for (final k in knownHosts) {
      if (k.hostname == hostname && k.port == port) return k;
    }
    return null;
  }
}

class TeamVaultData {
  const TeamVaultData({
    required this.info,
    required this.name,
    required this.hosts,
    required this.snippets,
    required this.identities,
    required this.groups,
    required this.tags,
  });
  final TeamVaultInfo info;
  final String name;
  final List<Host> hosts;
  final List<Snippet> snippets;
  final List<Identity> identities;
  final List<Group> groups;
  final List<Tag> tags;
}

class UnlockResult {
  const UnlockResult({
    required this.data,
    required this.teams,
    required this.invites,
    required this.syncError,
    required this.fromCacheOnly,
  });
  final VaultData data;
  final List<TeamVaultData> teams;
  final List<TeamVaultInfo> invites;

  /// Non-null when the refresh pull failed (offline etc.) and the
  /// data shown is the cached ciphertext decrypted locally.
  final String? syncError;
  final bool fromCacheOnly;
}

// Argon2id (19 MiB, t=2) in pure Dart takes a noticeable moment;
// run the unwrap in a background isolate so the UI stays responsive.
// Top-level for `compute`.
Future<String> _unwrapInIsolate(Map<String, String> args) async {
  try {
    final Uint8List key;
    if (args['mode'] == 'recovery') {
      key = await unwrapVaultKeyWithRecovery(
        EncryptedBlob.fromJson(
          (jsonDecode(args['blob']!) as Map).cast<String, dynamic>(),
        ),
        args['secret']!,
      );
    } else {
      key = await unwrapVaultKey(
        WrappedVaultKey.fromJson(
          (jsonDecode(args['blob']!) as Map).cast<String, dynamic>(),
        ),
        args['secret']!,
      );
    }
    return base64Encode(key);
  } on VaultCryptoException catch (e) {
    return 'error:${e.message}';
  }
}

class VaultRepository {
  VaultRepository({
    required this.store,
    SyncApi Function(String url)? apiFactory,
  }) : _apiFactory = apiFactory ?? ((url) => SyncApi(url));

  final SessionStore store;
  final SyncApi Function(String url) _apiFactory;

  PersistedSession? _session;
  Uint8List? _vaultKey;

  PersistedSession? get session => _session;
  bool get isUnlocked => _vaultKey != null;

  Future<PersistedSession?> restore() async {
    _session = await store.loadSession();
    return _session;
  }

  String get _deviceName {
    String os;
    try {
      os = Platform.isIOS
          ? 'iOS'
          : Platform.isAndroid
          ? 'Android'
          : 'Mobile';
    } catch (_) {
      os = 'Mobile';
    }
    return 'Veyhost Mobile ($os)';
  }

  /// Register or sign in, bind this device, and locate the synced
  /// personal vault. Does not unlock: the master password step is
  /// separate and local.
  Future<PersistedSession> signIn({
    required String serverUrl,
    required String email,
    required String accountPassword,
    required bool register,
  }) async {
    final api = _apiFactory(serverUrl);
    final auth = register
        ? await api.register(email.trim(), accountPassword)
        : await api.login(email.trim(), accountPassword);
    if (auth.token.isEmpty) {
      throw const SyncApiException('Unexpected sync server response');
    }
    final previous = await store.loadSession();
    final deviceId = await api.registerDevice(
      auth.token,
      _deviceName,
      (previous != null &&
              previous.serverUrl == api.baseUrl &&
              previous.email == email.trim())
          ? previous.deviceId
          : null,
    );
    final vaults = await api.listVaults(auth.token);
    final withKey = vaults.where((v) => v.wrappedKey != null).toList();
    if (withKey.isEmpty) {
      throw const SyncApiException(
        'This account has no synced vault yet. Create a vault in the '
        'desktop app and enable sync there first; the mobile app '
        'joins an existing vault.',
      );
    }
    final vault = withKey.first;
    final session = PersistedSession(
      serverUrl: api.baseUrl,
      email: email.trim(),
      accountId: auth.accountId,
      token: auth.token,
      deviceId: deviceId,
      vaultId: vault.vaultId,
      wrappedKey: vault.wrappedKey,
      recoveryWrapped: vault.recoveryWrapped,
    );
    await store.saveSession(session);
    _session = session;
    return session;
  }

  /// Unlock with the master password (or recovery key), decrypt the
  /// cached records, then refresh from the server when reachable.
  /// A wrong password fails AEAD before anything is touched.
  Future<UnlockResult> unlock(String secret, {bool recovery = false}) async {
    final session = _session ?? await restore();
    if (session == null) {
      throw const SyncApiException('Not signed in');
    }
    final String blob;
    if (recovery) {
      if (session.recoveryWrapped == null) {
        throw const VaultCryptoException(
          'This vault has no recovery-key slot on the server',
        );
      }
      blob = jsonEncode(session.recoveryWrapped!.toJson());
    } else {
      if (session.wrappedKey == null) {
        throw const VaultCryptoException('No wrapped vault key available');
      }
      blob = jsonEncode(session.wrappedKey!.toJson());
    }
    final result = await compute(_unwrapInIsolate, {
      'mode': recovery ? 'recovery' : 'password',
      'blob': blob,
      'secret': secret,
    });
    if (result.startsWith('error:')) {
      throw VaultCryptoException(result.substring('error:'.length));
    }
    _vaultKey = base64Decode(result);
    return refresh();
  }

  /// Pull deltas (personal + team), decrypt, and return fresh data.
  /// Offline: falls back to the ciphertext cache and says so.
  Future<UnlockResult> refresh() async {
    final session = _session!;
    final key = _vaultKey!;
    final api = _apiFactory(session.serverUrl);
    String? syncError;
    var fromCacheOnly = false;

    var cache = _freshCacheIfLegacy(
      await store.loadCache(session.vaultId) ??
          VaultCache(vaultId: session.vaultId, revision: 0, records: {}),
    );
    try {
      // Pick up a re-wrapped key (master-password change on desktop)
      // and the current vault list before pulling.
      final vaults = await api.listVaults(session.token);
      for (final v in vaults) {
        if (v.vaultId == session.vaultId && v.wrappedKey != null) {
          _session = session.copyWith(
            wrappedKey: v.wrappedKey,
            recoveryWrapped: v.recoveryWrapped,
          );
          await store.saveSession(_session!);
        }
      }
      final since = cache.revision;
      final pulled = await api.pullAll(session.token, session.vaultId, since);
      await _applyPulled(cache, pulled, key, sinceRevision: since, team: false);
      await store.saveCache(cache);
    } on VaultCryptoException catch (e) {
      // Forged/rolled-back/legacy records: keep the last verified
      // cache, surface why, never apply the tampered delta.
      syncError = e.message;
      fromCacheOnly = true;
      if (cache.records.isEmpty) {
        return UnlockResult(
          data: VaultData(),
          teams: const [],
          invites: const [],
          syncError: syncError,
          fromCacheOnly: true,
        );
      }
    } on SyncApiException catch (e) {
      syncError = e.message;
      fromCacheOnly = true;
      if (cache.records.isEmpty) {
        // Nothing cached and no server: unlock produced no data.
        // Keep the key (password was right) but surface the error.
        return UnlockResult(
          data: VaultData(),
          teams: const [],
          invites: const [],
          syncError: syncError,
          fromCacheOnly: true,
        );
      }
    }

    final data = await _decryptVault(key, cache.records.values);

    // Team vaults: unwrap each active vault with the sharing secret
    // from the personal vault, then pull + decrypt its records.
    final teams = <TeamVaultData>[];
    var invites = <TeamVaultInfo>[];
    if (!fromCacheOnly) {
      try {
        final teamInfos = await api.listTeamVaults(session.token);
        invites = teamInfos.where((t) => t.isInvited).toList();
        for (final info in teamInfos.where((t) => !t.isInvited)) {
          final team = await _loadTeam(api, session, data, info);
          if (team != null) teams.add(team);
        }
      } on SyncApiException catch (e) {
        syncError = syncError ?? e.message;
      } on VaultCryptoException catch (e) {
        syncError = syncError ?? e.message;
      }
    }
    // Offline team access from cache needs the wrapped keys, which
    // are not persisted; personal vault still opens. Documented gap.

    return UnlockResult(
      data: data,
      teams: teams,
      invites: invites,
      syncError: syncError,
      fromCacheOnly: fromCacheOnly,
    );
  }

  Future<TeamVaultData?> _loadTeam(
    SyncApi api,
    PersistedSession session,
    VaultData personal,
    TeamVaultInfo info,
  ) async {
    final identity = personal.teamIdentity;
    if (identity == null || info.wrappedKey == null) return null;
    final Uint8List teamKey;
    try {
      teamKey = await unwrapTeamVaultKey(
        sharingSecretB64: identity.secretB64,
        wrapped: info.wrappedKey!,
        context: memberWrapContext(
          info.vaultId,
          info.keyEpoch,
          session.accountId,
        ),
      );
    } on VaultCryptoException {
      return null; // e.g. key rotated before this device re-synced
    }
    var cache = _freshCacheIfLegacy(
      await store.loadCache(info.vaultId) ??
          VaultCache(vaultId: info.vaultId, revision: 0, records: {}),
    );
    // A rotation re-encrypts every record; cached ciphertext under
    // the old key would fail AEAD. Pull from scratch when the epoch
    // moved past what the cache could hold: cheapest correct rule is
    // a full pull if any cached record fails to decrypt (handled by
    // retry below), so first try the delta.
    final since = cache.revision;
    final pulled = await api.pullAll(session.token, info.vaultId, since);
    await _applyPulled(
      cache,
      pulled,
      teamKey,
      sinceRevision: since,
      team: true,
    );
    var data = await _decryptVault(teamKey, cache.records.values);
    if (data.undecryptable > 0 && cache.records.isNotEmpty) {
      // Likely a key rotation: refetch everything under the new key.
      final full = await api.pullAll(session.token, info.vaultId, 0);
      cache = VaultCache(vaultId: info.vaultId, revision: 0, records: {});
      await _applyPulled(cache, full, teamKey, sinceRevision: 0, team: true);
      data = await _decryptVault(teamKey, cache.records.values);
    }
    await store.saveCache(cache);
    final name = data.meta?.name ?? 'Team vault';
    return TeamVaultData(
      info: info,
      name: name,
      hosts: [for (final h in data.hosts) h.withTeam(name, info.roleLabel)],
      snippets: [for (final s in data.snippets) s.withTeam(name)],
      identities: data.identities,
      groups: data.groups,
      tags: data.tags,
    );
  }

  /// A cache holding legacy v1 envelopes cannot be trusted or
  /// delta-updated (issue #45): drop it and pull from scratch.
  /// The full pull then verifies every record as v2, or fails
  /// closed until a desktop sync migrates the vault.
  VaultCache _freshCacheIfLegacy(VaultCache cache) {
    if (cache.records.values.any((r) => r.formatVersion != 2)) {
      return VaultCache(vaultId: cache.vaultId, revision: 0, records: {});
    }
    return cache;
  }

  /// Verify and apply one pulled delta to [cache] (issue #45):
  /// vault revision never goes backwards, record revisions are
  /// strictly increasing and newer than the cache, every record
  /// belongs to this vault, personal-only kinds never arrive in a
  /// team vault, the authenticated base chain does not replay an
  /// old version over a newer known one (or resurrect a deleted
  /// record), and each envelope — tombstones included —
  /// authenticates under [key] before it changes anything.
  /// [sinceRevision] is what was asked for (0 for a full pull).
  Future<void> _applyPulled(
    VaultCache cache,
    PullResult pulled,
    List<int> key, {
    required int sinceRevision,
    required bool team,
  }) async {
    if (pulled.vaultRevision < cache.revision) {
      throw VaultCryptoException(
        'Sync server rolled this vault back from revision '
        '${cache.revision} to ${pulled.vaultRevision}; refusing to sync',
      );
    }
    var previous = sinceRevision;
    for (final r in pulled.records) {
      if (r.vaultId != cache.vaultId) {
        throw const VaultCryptoException(
          'Sync server sent a record for a different vault; refusing',
        );
      }
      if (team &&
          (r.kind == 'settings' ||
              r.kind == 'team_identity' ||
              r.kind == 'known_host')) {
        throw VaultCryptoException(
          'Sync server sent a personal-only ${r.kind} record inside a '
          'team vault; refusing',
        );
      }
      if (r.revision <= previous || r.revision > pulled.vaultRevision) {
        throw const VaultCryptoException(
          'Sync server sent records out of revision order; refusing',
        );
      }
      previous = r.revision;
      if (r.baseRevision >= r.revision) {
        throw const VaultCryptoException(
          'Sync server sent a record with an impossible revision; refusing',
        );
      }
      final known = cache.records[r.id];
      if (known != null) {
        if (known.kind != r.kind || r.baseRevision < known.revision) {
          throw const VaultCryptoException(
            'Sync server replayed an old record version; refusing',
          );
        }
      } else if (sinceRevision > 0 &&
          r.baseRevision != 0 &&
          r.baseRevision <= cache.revision) {
        // Not in cache but based on a revision we already passed:
        // it was deleted here (tombstones are not cached) or
        // withheld — either way, do not resurrect it.
        throw const VaultCryptoException(
          'Sync server replayed a deleted record; refusing',
        );
      }
      // Authenticate (throws on any forgery) before applying.
      await decryptRecord(key, r);
      if (r.deleted) {
        cache.records.remove(r.id);
      } else {
        cache.records[r.id] = r;
      }
    }
    cache.revision = pulled.vaultRevision;
  }

  Future<VaultData> _decryptVault(
    List<int> key,
    Iterable<RecordEnvelope> records,
  ) async {
    VaultMeta? meta;
    final groups = <Group>[];
    final tags = <Tag>[];
    final identities = <Identity>[];
    final hosts = <Host>[];
    final snippets = <Snippet>[];
    final knownHosts = <KnownHost>[];
    TeamIdentity? teamIdentity;
    int? autoLock;
    var undecryptable = 0;

    for (final record in records) {
      if (record.deleted) continue;
      final Map<String, dynamic> json;
      try {
        final text = await decryptRecord(key, record);
        if (text == null) continue; // authenticated tombstone
        json = (jsonDecode(text) as Map).cast<String, dynamic>();
      } catch (_) {
        undecryptable++;
        continue;
      }
      switch (record.kind) {
        case 'vault_meta':
          meta = VaultMeta.fromJson(json);
        case 'group':
          groups.add(Group.fromJson(json));
        case 'tag':
          tags.add(Tag.fromJson(json));
        case 'identity':
          identities.add(Identity.fromJson(json));
        case 'host':
          hosts.add(Host.fromJson(json));
        case 'snippet':
          snippets.add(Snippet.fromJson(json));
        case 'known_host':
          knownHosts.add(KnownHost.fromJson(json));
        case 'team_identity':
          teamIdentity = TeamIdentity.fromJson(json);
        case 'settings':
          final v = json['auto_lock_minutes'];
          if (v is num) autoLock = v.toInt();
        default:
          // tunnel_rule/workspace/note and future kinds: ignored on
          // mobile, never an error.
          break;
      }
    }
    int byName(String a, String b) =>
        a.toLowerCase().compareTo(b.toLowerCase());
    groups.sort((a, b) => byName(a.name, b.name));
    tags.sort((a, b) => byName(a.name, b.name));
    identities.sort((a, b) => byName(a.name, b.name));
    hosts.sort((a, b) => byName(a.name, b.name));
    snippets.sort((a, b) => byName(a.name, b.name));
    return VaultData(
      meta: meta,
      groups: groups,
      tags: tags,
      identities: identities,
      hosts: hosts,
      snippets: snippets,
      knownHosts: knownHosts,
      teamIdentity: teamIdentity,
      autoLockMinutes: autoLock,
      undecryptable: undecryptable,
    );
  }

  Future<void> acceptInvite(String vaultId) async {
    final session = _session!;
    await _apiFactory(session.serverUrl).acceptInvite(session.token, vaultId);
  }

  Future<void> declineInvite(String vaultId) async {
    final session = _session!;
    await _apiFactory(session.serverUrl).declineInvite(session.token, vaultId);
  }

  Future<List<DeviceInfo>> listDevices() {
    final session = _session!;
    return _apiFactory(session.serverUrl).listDevices(session.token);
  }

  Future<void> revokeDevice(String deviceId) {
    final session = _session!;
    return _apiFactory(session.serverUrl).revokeDevice(session.token, deviceId);
  }

  /// Drop the vault key and decrypted data (session stays for the
  /// next unlock).
  void lock() {
    _vaultKey?.fillRange(0, _vaultKey!.length, 0);
    _vaultKey = null;
  }

  Future<void> signOut() async {
    final session = _session;
    lock();
    if (session != null) {
      try {
        await _apiFactory(session.serverUrl).logout(session.token);
      } catch (_) {
        // Best effort: local wipe happens regardless.
      }
    }
    await store.wipe();
    _session = null;
  }
}
