// Domain models mirroring the Rust `veyhost-core` serde shapes and the
// `veyhost-sync` wire types. Parsing is tolerant (missing fields fall
// back to the same defaults serde uses) so records written by older or
// newer desktop builds keep opening; unknown fields are ignored.

String _str(Map<String, dynamic> j, String k, [String d = '']) =>
    j[k] is String ? j[k] as String : d;
String? _strOrNull(Map<String, dynamic> j, String k) =>
    j[k] is String ? j[k] as String : null;
int _int(Map<String, dynamic> j, String k, [int d = 0]) =>
    j[k] is num ? (j[k] as num).toInt() : d;
bool _bool(Map<String, dynamic> j, String k, [bool d = false]) =>
    j[k] is bool ? j[k] as bool : d;
List<String> _strList(Map<String, dynamic> j, String k) => j[k] is List
    ? [
        for (final e in j[k] as List)
          if (e is String) e,
      ]
    : const [];
DateTime? _date(Map<String, dynamic> j, String k) =>
    j[k] is String ? DateTime.tryParse(j[k] as String) : null;

class VaultMeta {
  const VaultMeta({required this.id, required this.name, required this.kind});
  final String id;
  final String name;
  final String kind; // personal | team
  factory VaultMeta.fromJson(Map<String, dynamic> j) => VaultMeta(
    id: _str(j, 'id'),
    name: _str(j, 'name', 'Vault'),
    kind: _str(j, 'kind', 'personal'),
  );
}

class Group {
  const Group({
    required this.id,
    required this.vaultId,
    this.parentId,
    required this.name,
  });
  final String id;
  final String vaultId;
  final String? parentId;
  final String name;
  factory Group.fromJson(Map<String, dynamic> j) => Group(
    id: _str(j, 'id'),
    vaultId: _str(j, 'vault_id'),
    parentId: _strOrNull(j, 'parent_id'),
    name: _str(j, 'name'),
  );
}

class Tag {
  const Tag({
    required this.id,
    required this.vaultId,
    required this.name,
    this.color,
  });
  final String id;
  final String vaultId;
  final String name;
  final String? color;
  factory Tag.fromJson(Map<String, dynamic> j) => Tag(
    id: _str(j, 'id'),
    vaultId: _str(j, 'vault_id'),
    name: _str(j, 'name'),
    color: _strOrNull(j, 'color'),
  );
}

/// Auth material from an identity record. Secret fields exist only in
/// memory after vault unlock; they are never persisted by the app.
sealed class AuthMethod {
  const AuthMethod();
  String get label;
}

class PasswordAuth extends AuthMethod {
  const PasswordAuth(this.password);
  final String password;
  @override
  String get label => 'Password';
}

class PrivateKeyAuth extends AuthMethod {
  const PrivateKeyAuth(this.keyPem, this.passphrase);
  final String keyPem;
  final String? passphrase;
  @override
  String get label => 'Private key';
}

class CertificateAuth extends AuthMethod {
  const CertificateAuth(this.keyPem, this.certificate, this.passphrase);
  final String keyPem;
  final String certificate;
  final String? passphrase;
  @override
  String get label => 'Certificate';
}

class SecurityKeyAuth extends AuthMethod {
  const SecurityKeyAuth();
  @override
  String get label => 'Security key';
}

class AgentAuth extends AuthMethod {
  const AgentAuth();
  @override
  String get label => 'SSH agent';
}

class InteractiveAuth extends AuthMethod {
  const InteractiveAuth();
  @override
  String get label => 'Ask at connect';
}

AuthMethod authFromJson(Object? raw) {
  if (raw is! Map<String, dynamic>) return const InteractiveAuth();
  switch (raw['type']) {
    case 'password':
      return PasswordAuth(_str(raw, 'password'));
    case 'private_key':
      return PrivateKeyAuth(
        _str(raw, 'key_pem'),
        _strOrNull(raw, 'passphrase'),
      );
    case 'certificate':
      return CertificateAuth(
        _str(raw, 'key_pem'),
        _str(raw, 'certificate'),
        _strOrNull(raw, 'passphrase'),
      );
    case 'security_key':
      return const SecurityKeyAuth();
    case 'agent':
      return const AgentAuth();
    default:
      return const InteractiveAuth();
  }
}

class Identity {
  const Identity({
    required this.id,
    required this.vaultId,
    required this.name,
    required this.username,
    required this.auth,
  });
  final String id;
  final String vaultId;
  final String name;
  final String username;
  final AuthMethod auth;
  factory Identity.fromJson(Map<String, dynamic> j) => Identity(
    id: _str(j, 'id'),
    vaultId: _str(j, 'vault_id'),
    name: _str(j, 'name'),
    username: _str(j, 'username'),
    auth: authFromJson(j['auth']),
  );
}

class Host {
  const Host({
    required this.id,
    required this.vaultId,
    this.groupId,
    required this.name,
    required this.hostname,
    required this.port,
    this.identityId,
    this.username,
    this.tagIds = const [],
    this.jumpHostIds = const [],
    this.hasProxy = false,
    this.startupCommand,
    this.environment = const {},
    this.keepaliveSecs,
    this.readOnly = false,
    this.lastConnectedAt,
    this.distroPrettyName,
    this.teamName,
    this.teamRole,
  });
  final String id;
  final String vaultId;
  final String? groupId;
  final String name;
  final String hostname;
  final int port;
  final String? identityId;
  final String? username;
  final List<String> tagIds;
  final List<String> jumpHostIds;
  final bool hasProxy;
  final String? startupCommand;
  final Map<String, String> environment;
  final int? keepaliveSecs;
  final bool readOnly;
  final DateTime? lastConnectedAt;
  final String? distroPrettyName;

  /// Set when this host lives in a team vault (badge in the list).
  final String? teamName;
  final String? teamRole;

  bool get isTeam => teamName != null;
  String get address => port == 22 ? hostname : '$hostname:$port';

  Host withTeam(String? team, String? role) => Host(
    id: id,
    vaultId: vaultId,
    groupId: groupId,
    name: name,
    hostname: hostname,
    port: port,
    identityId: identityId,
    username: username,
    tagIds: tagIds,
    jumpHostIds: jumpHostIds,
    hasProxy: hasProxy,
    startupCommand: startupCommand,
    environment: environment,
    keepaliveSecs: keepaliveSecs,
    readOnly: readOnly,
    lastConnectedAt: lastConnectedAt,
    distroPrettyName: distroPrettyName,
    teamName: team,
    teamRole: role,
  );

  factory Host.fromJson(Map<String, dynamic> j) {
    final env = <String, String>{};
    if (j['environment'] is List) {
      for (final pair in j['environment'] as List) {
        if (pair is List && pair.length == 2) {
          env['${pair[0]}'] = '${pair[1]}';
        }
      }
    }
    String? distro;
    if (j['distro'] is Map<String, dynamic>) {
      final d = j['distro'] as Map<String, dynamic>;
      distro = _strOrNull(d, 'pretty_name');
      if (distro != null && distro.isEmpty) distro = null;
    }
    return Host(
      id: _str(j, 'id'),
      vaultId: _str(j, 'vault_id'),
      groupId: _strOrNull(j, 'group_id'),
      name: _str(j, 'name'),
      hostname: _str(j, 'hostname'),
      port: _int(j, 'port', 22),
      identityId: _strOrNull(j, 'identity_id'),
      username: _strOrNull(j, 'username'),
      tagIds: _strList(j, 'tag_ids'),
      jumpHostIds: _strList(j, 'jump_host_ids'),
      hasProxy: j['proxy'] != null,
      startupCommand: _strOrNull(j, 'startup_command'),
      environment: env,
      keepaliveSecs: j['keepalive_secs'] is num
          ? (j['keepalive_secs'] as num).toInt()
          : null,
      readOnly: _bool(j, 'read_only'),
      lastConnectedAt: _date(j, 'last_connected_at'),
      distroPrettyName: distro,
    );
  }
}

class Snippet {
  const Snippet({
    required this.id,
    required this.vaultId,
    required this.name,
    required this.command,
    this.description = '',
    this.tags = const [],
    this.teamName,
  });
  final String id;
  final String vaultId;
  final String name;
  final String command;
  final String description;
  final List<String> tags;
  final String? teamName;
  factory Snippet.fromJson(Map<String, dynamic> j) => Snippet(
    id: _str(j, 'id'),
    vaultId: _str(j, 'vault_id'),
    name: _str(j, 'name'),
    command: _str(j, 'command'),
    description: _str(j, 'description'),
    tags: _strList(j, 'tags'),
  );
  Snippet withTeam(String? team) => Snippet(
    id: id,
    vaultId: vaultId,
    name: name,
    command: command,
    description: description,
    tags: tags,
    teamName: team,
  );
}

class KnownHost {
  const KnownHost({
    required this.hostname,
    required this.port,
    required this.keyType,
    required this.fingerprintSha256,
  });
  final String hostname;
  final int port;
  final String keyType;
  final String fingerprintSha256;
  factory KnownHost.fromJson(Map<String, dynamic> j) => KnownHost(
    hostname: _str(j, 'hostname'),
    port: _int(j, 'port', 22),
    keyType: _str(j, 'key_type'),
    fingerprintSha256: _str(j, 'fingerprint_sha256'),
  );
}

/// The account X25519 sharing secret, from the personal-vault
/// `team_identity` record. Field names follow `veyhost-store`.
class TeamIdentity {
  const TeamIdentity({required this.secretB64, required this.publicKeyB64});
  final String secretB64;
  final String publicKeyB64;
  factory TeamIdentity.fromJson(Map<String, dynamic> j) => TeamIdentity(
    secretB64: _str(j, 'secret_b64'),
    publicKeyB64: _str(j, 'public_key_b64'),
  );
}

/// One encrypted record envelope as exchanged with the sync server.
///
/// Format v2 (issue #45): kind/id/vault/deleted/base_revision are
/// bound into the AEAD AAD and repeated inside the encrypted
/// wrapper; tombstones carry an authenticated wrapper with a null
/// body. Legacy v1 envelopes (no `format_version`) are refused by
/// the repository — a desktop sync re-uploads them as v2.
class RecordEnvelope {
  const RecordEnvelope({
    required this.id,
    required this.vaultId,
    required this.kind,
    this.formatVersion = 1,
    required this.revision,
    this.baseRevision = 0,
    required this.deleted,
    required this.nonceB64,
    required this.ciphertextB64,
  });
  final String id;
  final String vaultId;
  final String kind;
  final int formatVersion;
  final int revision;
  final int baseRevision;
  final bool deleted;
  final String nonceB64;
  final String ciphertextB64;

  /// AAD binding ciphertext to this envelope, matching
  /// `veyhost-sync` (`RecordEnvelope::aad`).
  String get aad => formatVersion >= 2
      ? 'veyhost/record/v2/$vaultId/$id/$kind/${deleted ? 1 : 0}/base-$baseRevision'
      : 'veyhost/record/v1/$vaultId/$id';

  factory RecordEnvelope.fromJson(Map<String, dynamic> j) => RecordEnvelope(
    id: _str(j, 'id'),
    vaultId: _str(j, 'vault_id'),
    kind: _str(j, 'kind'),
    formatVersion: _int(j, 'format_version', 1),
    revision: _int(j, 'revision'),
    baseRevision: _int(j, 'base_revision'),
    deleted: _bool(j, 'deleted'),
    nonceB64: _str(j, 'nonce_b64'),
    ciphertextB64: _str(j, 'ciphertext_b64'),
  );

  Map<String, dynamic> toJson() => {
    'id': id,
    'vault_id': vaultId,
    'kind': kind,
    'format_version': formatVersion,
    'revision': revision,
    'base_revision': baseRevision,
    'deleted': deleted,
    'nonce_b64': nonceB64,
    'ciphertext_b64': ciphertextB64,
  };
}

class EncryptedBlob {
  const EncryptedBlob({required this.nonceB64, required this.ciphertextB64});
  final String nonceB64;
  final String ciphertextB64;
  factory EncryptedBlob.fromJson(Map<String, dynamic> j) => EncryptedBlob(
    nonceB64: _str(j, 'nonce_b64'),
    ciphertextB64: _str(j, 'ciphertext_b64'),
  );
  Map<String, dynamic> toJson() => {
    'nonce_b64': nonceB64,
    'ciphertext_b64': ciphertextB64,
  };
}

/// Argon2id parameters recorded beside a wrapped vault key
/// (issue #59, mirrors Rust `KdfParams`). Absent in blobs written
/// before parameters were recorded; those derive with [legacy].
class KdfParams {
  const KdfParams({
    required this.mCostKib,
    required this.tCost,
    required this.pCost,
    required this.version,
  });
  final int mCostKib;
  final int tCost;
  final int pCost;
  final int version;

  static const current = KdfParams(
    mCostKib: 19456,
    tCost: 2,
    pCost: 1,
    version: 0x13,
  );
  static const legacy = current;

  factory KdfParams.fromJson(Map<String, dynamic> j) => KdfParams(
    mCostKib: _int(j, 'm_cost_kib'),
    tCost: _int(j, 't_cost'),
    pCost: _int(j, 'p_cost'),
    version: _int(j, 'version'),
  );
  Map<String, dynamic> toJson() => {
    'm_cost_kib': mCostKib,
    't_cost': tCost,
    'p_cost': pCost,
    'version': version,
  };
}

/// Vault key wrapped under an Argon2id KEK from the master password.
class WrappedVaultKey {
  const WrappedVaultKey({
    required this.saltB64,
    required this.wrapped,
    this.kdf,
  });
  final String saltB64;
  final EncryptedBlob wrapped;
  final KdfParams? kdf;
  factory WrappedVaultKey.fromJson(Map<String, dynamic> j) => WrappedVaultKey(
    saltB64: _str(j, 'salt_b64'),
    wrapped: EncryptedBlob.fromJson(
      (j['wrapped'] as Map?)?.cast<String, dynamic>() ?? const {},
    ),
    kdf: j['kdf'] is Map
        ? KdfParams.fromJson((j['kdf'] as Map).cast<String, dynamic>())
        : null,
  );
  Map<String, dynamic> toJson() => {
    'salt_b64': saltB64,
    'wrapped': wrapped.toJson(),
    if (kdf != null) 'kdf': kdf!.toJson(),
  };
}

/// Team vault key wrapped for one member (X25519 + HKDF + AEAD).
class MemberWrappedKey {
  const MemberWrappedKey({
    required this.ephemeralPublicB64,
    required this.wrapped,
  });
  final String ephemeralPublicB64;
  final EncryptedBlob wrapped;
  factory MemberWrappedKey.fromJson(Map<String, dynamic> j) => MemberWrappedKey(
    ephemeralPublicB64: _str(j, 'ephemeral_public_b64'),
    wrapped: EncryptedBlob.fromJson(
      (j['wrapped'] as Map?)?.cast<String, dynamic>() ?? const {},
    ),
  );
  Map<String, dynamic> toJson() => {
    'ephemeral_public_b64': ephemeralPublicB64,
    'wrapped': wrapped.toJson(),
  };
}

class VaultInfo {
  const VaultInfo({
    required this.vaultId,
    required this.revision,
    this.wrappedKey,
    this.recoveryWrapped,
  });
  final String vaultId;
  final int revision;
  final WrappedVaultKey? wrappedKey;
  final EncryptedBlob? recoveryWrapped;
  factory VaultInfo.fromJson(Map<String, dynamic> j) => VaultInfo(
    vaultId: _str(j, 'vault_id'),
    revision: _int(j, 'revision'),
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

class TeamVaultInfo {
  const TeamVaultInfo({
    required this.vaultId,
    required this.role,
    required this.status,
    required this.keyEpoch,
    required this.revision,
    this.wrappedKey,
    this.invitedByEmail,
  });
  final String vaultId;
  final String role; // owner|admin|editor|viewer
  final String status; // invited|active
  final int keyEpoch;
  final int revision;
  final MemberWrappedKey? wrappedKey;
  final String? invitedByEmail;
  bool get isInvited => status == 'invited';
  String get roleLabel =>
      role.isEmpty ? role : '${role[0].toUpperCase()}${role.substring(1)}';
  factory TeamVaultInfo.fromJson(Map<String, dynamic> j) => TeamVaultInfo(
    vaultId: _str(j, 'vault_id'),
    role: _str(j, 'role', 'viewer'),
    status: _str(j, 'status', 'active'),
    keyEpoch: _int(j, 'key_epoch', 1),
    revision: _int(j, 'revision'),
    wrappedKey: j['wrapped_key'] is Map
        ? MemberWrappedKey.fromJson(
            (j['wrapped_key'] as Map).cast<String, dynamic>(),
          )
        : null,
    invitedByEmail: _strOrNull(j, 'invited_by_email'),
  );
}

class DeviceInfo {
  const DeviceInfo({
    required this.deviceId,
    required this.name,
    this.lastSeenAt,
    required this.revoked,
  });
  final String deviceId;
  final String name;
  final DateTime? lastSeenAt;
  final bool revoked;
  factory DeviceInfo.fromJson(Map<String, dynamic> j) => DeviceInfo(
    deviceId: _str(j, 'device_id'),
    name: _str(j, 'name'),
    lastSeenAt: _date(j, 'last_seen_at'),
    revoked: _bool(j, 'revoked'),
  );
}
