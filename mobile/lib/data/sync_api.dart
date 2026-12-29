// HTTP client for the Veyhost sync API, mirroring
// `veyhost-sync::client`. Only account credentials, a bearer token,
// device names and encrypted envelopes ever leave the device; the
// master password, vault key and record plaintext never do.
import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import 'models.dart';

const defaultServerUrl = 'https://sync.veyhost.app';

class SyncApiException implements Exception {
  const SyncApiException(this.message, {this.status, this.offline = false});
  final String message;
  final int? status;
  final bool offline;
  @override
  String toString() => message;
}

/// Normalize a user-entered server URL exactly like the desktop client:
/// trim, drop trailing slashes, require http(s) with a host and no
/// embedded credentials. Plain http is allowed for self-hosted LAN
/// installs (records stay end-to-end encrypted; the UI warns that the
/// account password and token would not be TLS-protected).
String normalizeServerUrl(String raw) {
  var url = raw.trim();
  while (url.endsWith('/')) {
    url = url.substring(0, url.length - 1);
  }
  if (url.isEmpty) {
    throw const SyncApiException('Server URL is empty');
  }
  final parsed = Uri.tryParse(url);
  if (parsed == null || !parsed.hasScheme) {
    throw SyncApiException('$url is not a valid URL');
  }
  if (parsed.scheme != 'http' && parsed.scheme != 'https') {
    throw SyncApiException('Scheme ${parsed.scheme} is not http or https');
  }
  if (parsed.host.isEmpty) {
    throw const SyncApiException('Server URL has no host');
  }
  if (parsed.userInfo.isNotEmpty) {
    throw const SyncApiException('Server URL must not contain credentials');
  }
  return url;
}

bool isPlainHttp(String serverUrl) => Uri.tryParse(serverUrl)?.scheme == 'http';

class AuthResult {
  const AuthResult({required this.accountId, required this.token});
  final String accountId;
  final String token;
}

class PullResult {
  const PullResult({
    required this.records,
    required this.vaultRevision,
    required this.hasMore,
    this.keyEpoch,
  });
  final List<RecordEnvelope> records;
  final int vaultRevision;
  final bool hasMore;
  final int? keyEpoch;
}

class SyncApi {
  SyncApi(String serverUrl, {http.Client? client})
    : baseUrl = normalizeServerUrl(serverUrl),
      _client = client ?? http.Client();

  final String baseUrl;
  final http.Client _client;

  static const _timeout = Duration(seconds: 30);

  Map<String, String> _headers(String? token) => {
    'content-type': 'application/json',
    'user-agent': 'veyhost-mobile/0.1.0',
    if (token != null) 'authorization': 'Bearer $token',
  };

  Future<dynamic> _send(Future<http.Response> Function() run) async {
    http.Response response;
    try {
      response = await run().timeout(_timeout);
    } on TimeoutException {
      throw const SyncApiException(
        'Sync server unreachable (timed out)',
        offline: true,
      );
    } on http.ClientException catch (e) {
      throw SyncApiException(
        'Sync server unreachable: ${e.message}',
        offline: true,
      );
    }
    dynamic body;
    try {
      body = response.body.isEmpty ? null : jsonDecode(response.body);
    } on FormatException {
      body = null;
    }
    if (response.statusCode < 200 || response.statusCode >= 300) {
      final message = (body is Map && body['error'] is String)
          ? body['error'] as String
          : 'Sync server error (${response.statusCode})';
      throw SyncApiException(message, status: response.statusCode);
    }
    if (body == null) {
      throw const SyncApiException('Unexpected sync server response');
    }
    return body;
  }

  Future<dynamic> _post(String path, String? token, Object body) => _send(
    () => _client.post(
      Uri.parse('$baseUrl$path'),
      headers: _headers(token),
      body: jsonEncode(body),
    ),
  );

  Future<dynamic> _get(String path, String token) => _send(
    () => _client.get(Uri.parse('$baseUrl$path'), headers: _headers(token)),
  );

  Future<dynamic> _delete(String path, String token) => _send(
    () => _client.delete(Uri.parse('$baseUrl$path'), headers: _headers(token)),
  );

  Future<AuthResult> _auth(String path, String email, String password) async {
    final body = await _post(path, null, {
      'email': email,
      'password': password,
    });
    return AuthResult(
      accountId: (body as Map)['account_id'] as String? ?? '',
      token: body['token'] as String? ?? '',
    );
  }

  Future<AuthResult> register(String email, String accountPassword) =>
      _auth('/v1/accounts/register', email, accountPassword);

  Future<AuthResult> login(String email, String accountPassword) =>
      _auth('/v1/accounts/login', email, accountPassword);

  Future<void> logout(String token) async {
    await _post('/v1/accounts/logout', token, const <String, dynamic>{});
  }

  /// Register this device, or re-bind an existing device id so the
  /// server can revoke exactly this device's sessions.
  Future<String> registerDevice(
    String token,
    String name,
    String? deviceId,
  ) async {
    final body = await _post('/v1/devices', token, {
      'name': name,
      if (deviceId != null) 'device_id': deviceId,
    });
    return (body as Map)['device_id'] as String? ?? '';
  }

  Future<List<DeviceInfo>> listDevices(String token) async {
    final body = await _get('/v1/devices', token) as Map;
    return [
      for (final d in (body['devices'] as List? ?? const []))
        DeviceInfo.fromJson((d as Map).cast<String, dynamic>()),
    ];
  }

  Future<void> revokeDevice(String token, String deviceId) async {
    await _delete('/v1/devices/$deviceId', token);
  }

  Future<List<VaultInfo>> listVaults(String token) async {
    final body = await _get('/v1/vaults', token) as Map;
    return [
      for (final v in (body['vaults'] as List? ?? const []))
        VaultInfo.fromJson((v as Map).cast<String, dynamic>()),
    ];
  }

  Future<PullResult> pull(
    String token,
    String vaultId,
    int sinceRevision,
  ) async {
    final body =
        await _post('/v1/sync/pull', token, {
              'vault_id': vaultId,
              'since_revision': sinceRevision,
            })
            as Map;
    return PullResult(
      records: [
        for (final r in (body['records'] as List? ?? const []))
          RecordEnvelope.fromJson((r as Map).cast<String, dynamic>()),
      ],
      vaultRevision: (body['vault_revision'] as num?)?.toInt() ?? sinceRevision,
      hasMore: body['has_more'] == true,
      keyEpoch: (body['key_epoch'] as num?)?.toInt(),
    );
  }

  /// Pull every page newer than [sinceRevision].
  Future<PullResult> pullAll(
    String token,
    String vaultId,
    int sinceRevision,
  ) async {
    final records = <RecordEnvelope>[];
    var since = sinceRevision;
    var vaultRevision = sinceRevision;
    int? keyEpoch;
    while (true) {
      final page = await pull(token, vaultId, since);
      records.addAll(page.records);
      vaultRevision = page.vaultRevision;
      keyEpoch = page.keyEpoch ?? keyEpoch;
      if (!page.hasMore || page.records.isEmpty) break;
      since = page.records
          .map((r) => r.revision)
          .reduce((a, b) => a > b ? a : b);
    }
    return PullResult(
      records: records,
      vaultRevision: vaultRevision,
      hasMore: false,
      keyEpoch: keyEpoch,
    );
  }

  Future<List<TeamVaultInfo>> listTeamVaults(String token) async {
    final body = await _get('/v1/team-vaults', token) as Map;
    return [
      for (final v in (body['vaults'] as List? ?? const []))
        TeamVaultInfo.fromJson((v as Map).cast<String, dynamic>()),
    ];
  }

  Future<TeamVaultInfo> acceptInvite(String token, String vaultId) async {
    final body = await _post(
      '/v1/team-vaults/$vaultId/accept',
      token,
      const <String, dynamic>{},
    );
    return TeamVaultInfo.fromJson((body as Map).cast<String, dynamic>());
  }

  Future<void> declineInvite(String token, String vaultId) async {
    await _post(
      '/v1/team-vaults/$vaultId/decline',
      token,
      const <String, dynamic>{},
    );
  }
}
