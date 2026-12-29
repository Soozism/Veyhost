// End-to-end Dart flow against a fake sync server (MockClient):
// sign in -> device bind -> vault list -> unlock (Argon2id) ->
// pull -> decrypt hosts/snippets/known-hosts. Encryption here uses
// the same primitives the Rust vectors pin down, so this tests the
// repository wiring, not the crypto constants.
import 'dart:convert';
import 'dart:math';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:veyhost_mobile/data/session_store.dart';
import 'package:veyhost_mobile/data/sync_api.dart';
import 'package:veyhost_mobile/data/vault_crypto.dart';
import 'package:veyhost_mobile/data/vault_repository.dart';

final _aead = Xchacha20.poly1305Aead();
final _random = Random(42);

Future<Map<String, String>> encryptBlob(
  List<int> key,
  List<int> plain,
  List<int> aad,
) async {
  final nonce = List.generate(24, (_) => _random.nextInt(256));
  final box = await _aead.encrypt(
    plain,
    secretKey: SecretKey(key),
    nonce: nonce,
    aad: aad,
  );
  return {
    'nonce_b64': base64Encode(nonce),
    'ciphertext_b64': base64Encode([...box.cipherText, ...box.mac.bytes]),
  };
}

void main() {
  test('sign in, unlock and decrypt synced records', () async {
    const vaultId = '11111111-1111-4111-8111-111111111111';
    final vaultKey = List.generate(32, (i) => i);
    final salt = List.generate(16, (i) => i * 3);
    final kek = await deriveKek('master-pw', salt);
    final wrappedKey = {
      'salt_b64': base64Encode(salt),
      'wrapped': await encryptBlob(
        kek,
        vaultKey,
        utf8.encode('veyhost/vault-key-wrap/v1'),
      ),
    };

    Future<Map<String, dynamic>> record(
      String id,
      String kind,
      Map<String, dynamic> json,
      int rev,
    ) async {
      final wrapper = {
        'v': 2,
        'vault_id': vaultId,
        'id': id,
        'kind': kind,
        'deleted': false,
        'base_revision': 0,
        'body': json,
      };
      final blob = await encryptBlob(
        vaultKey,
        utf8.encode(jsonEncode(wrapper)),
        utf8.encode('veyhost/record/v2/$vaultId/$id/$kind/0/base-0'),
      );
      return {
        'id': id,
        'vault_id': vaultId,
        'kind': kind,
        'format_version': 2,
        'revision': rev,
        'base_revision': 0,
        'deleted': false,
        'nonce_b64': blob['nonce_b64'],
        'ciphertext_b64': blob['ciphertext_b64'],
        'updated_at': '2026-12-28T00:00:00Z',
        'updated_by_device': 'd1',
      };
    }

    final records = [
      await record(vaultId, 'vault_meta', {
        'id': vaultId,
        'name': 'Personal',
        'kind': 'personal',
      }, 1),
      await record('h1', 'host', {
        'id': 'h1',
        'vault_id': vaultId,
        'name': 'web',
        'hostname': '10.0.0.1',
        'port': 22,
        'identity_id': 'i1',
        'tag_ids': [],
        'jump_host_ids': [],
        'environment': [],
        'read_only': false,
      }, 2),
      await record('i1', 'identity', {
        'id': 'i1',
        'vault_id': vaultId,
        'name': 'deploy',
        'username': 'deploy',
        'auth': {'type': 'password', 'password': 's3cret'},
      }, 3),
      await record('s1', 'snippet', {
        'id': 's1',
        'vault_id': vaultId,
        'name': 'disk',
        'command': 'df -h {{path=/}}',
      }, 4),
      await record('k1', 'known_host', {
        'id': 'k1',
        'vault_id': vaultId,
        'hostname': '10.0.0.1',
        'port': 22,
        'key_type': 'ssh-ed25519',
        'fingerprint_sha256': 'SHA256:abc',
      }, 5),
    ];

    http.Response json(Object body, [int status = 200]) => http.Response(
      jsonEncode(body),
      status,
      headers: {'content-type': 'application/json'},
    );

    final client = MockClient((request) async {
      switch (request.url.path) {
        case '/v1/accounts/login':
          final body = jsonDecode(request.body) as Map;
          expect(body['email'], 'user@example.com');
          return json({'account_id': 'a1', 'token': 'tok'});
        case '/v1/devices':
          expect(request.headers['authorization'], 'Bearer tok');
          return json({'device_id': 'd-mobile'});
        case '/v1/vaults':
          return json({
            'vaults': [
              {
                'vault_id': vaultId,
                'revision': 5,
                'wrapped_key': wrappedKey,
                'recovery_wrapped': null,
              },
            ],
          });
        case '/v1/sync/pull':
          final body = jsonDecode(request.body) as Map;
          final since = body['since_revision'] as int;
          return json({
            'records': records
                .where((r) => (r['revision'] as int) > since)
                .toList(),
            'vault_revision': 5,
            'has_more': false,
          });
        case '/v1/team-vaults':
          return json({'vaults': []});
        default:
          return json({'error': 'not found'}, 404);
      }
    });

    final store = MemorySessionStore();
    final repo = VaultRepository(
      store: store,
      apiFactory: (url) => SyncApi(url, client: client),
    );

    final session = await repo.signIn(
      serverUrl: 'https://sync.example.com',
      email: 'user@example.com',
      accountPassword: 'account-pw',
      register: false,
    );
    expect(session.deviceId, 'd-mobile');
    expect(store.session?.vaultId, vaultId);

    // Wrong master password must fail before touching data.
    await expectLater(repo.unlock('wrong'), throwsA(anything));

    final result = await repo.unlock('master-pw');
    expect(result.syncError, isNull);
    expect(result.data.meta?.name, 'Personal');
    expect(result.data.hosts.single.name, 'web');
    expect(result.data.hosts.single.hostname, '10.0.0.1');
    expect(result.data.identities.single.username, 'deploy');
    expect(result.data.snippets.single.command, 'df -h {{path=/}}');
    expect(
      result.data.knownHost('10.0.0.1', 22)?.fingerprintSha256,
      'SHA256:abc',
    );
    // Ciphertext cache persisted for offline unlock.
    expect(store.caches[vaultId]?.records.length, 5);

    repo.lock();
    expect(repo.isUnlocked, isFalse);
  });

  test('account without a synced vault gets an honest error', () async {
    final client = MockClient((request) async {
      switch (request.url.path) {
        case '/v1/accounts/register':
          return http.Response(
            jsonEncode({'account_id': 'a1', 'token': 'tok'}),
            200,
          );
        case '/v1/devices':
          return http.Response(jsonEncode({'device_id': 'd1'}), 200);
        case '/v1/vaults':
          return http.Response(jsonEncode({'vaults': []}), 200);
        default:
          return http.Response(jsonEncode({'error': 'nf'}), 404);
      }
    });
    final repo = VaultRepository(
      store: MemorySessionStore(),
      apiFactory: (url) => SyncApi(url, client: client),
    );
    await expectLater(
      repo.signIn(
        serverUrl: 'https://sync.example.com',
        email: 'new@example.com',
        accountPassword: 'pw',
        register: true,
      ),
      throwsA(predicate((e) => '$e'.contains('no synced vault'))),
    );
  });
}
