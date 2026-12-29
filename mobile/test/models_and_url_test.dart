import 'package:flutter_test/flutter_test.dart';
import 'package:veyhost_mobile/data/models.dart';
import 'package:veyhost_mobile/data/sync_api.dart';

void main() {
  test('server URL normalization matches desktop rules', () {
    expect(
      normalizeServerUrl(' https://sync.example.com/ '),
      'https://sync.example.com',
    );
    expect(
      normalizeServerUrl('http://127.0.0.1:8787'),
      'http://127.0.0.1:8787',
    );
    expect(() => normalizeServerUrl(''), throwsA(isA<SyncApiException>()));
    expect(
      () => normalizeServerUrl('ftp://example.com'),
      throwsA(isA<SyncApiException>()),
    );
    expect(
      () => normalizeServerUrl('https://user:pass@example.com'),
      throwsA(isA<SyncApiException>()),
    );
    expect(
      () => normalizeServerUrl('not a url'),
      throwsA(isA<SyncApiException>()),
    );
  });

  test('host record parses desktop serde shape with defaults', () {
    final host = Host.fromJson(const {
      'id': 'h1',
      'vault_id': 'v1',
      'group_id': null,
      'name': 'web',
      'hostname': 'example.com',
      'port': 2222,
      'identity_id': 'i1',
      'username': null,
      'tag_ids': ['t1'],
      'jump_host_ids': [],
      'proxy': null,
      'startup_command': null,
      'environment': [
        ['TERM', 'xterm-256color'],
      ],
      'keepalive_secs': 30,
      'agent_forwarding': false,
      'read_only': true,
      'inventory': {'provider': null},
      'created_at': '2026-12-28T00:00:00Z',
      'updated_at': '2026-12-28T00:00:00Z',
      // no last_connected_at / distro: older vault
    });
    expect(host.address, 'example.com:2222');
    expect(host.environment['TERM'], 'xterm-256color');
    expect(host.readOnly, isTrue);
    expect(host.lastConnectedAt, isNull);
    expect(host.distroPrettyName, isNull);
  });

  test('identity auth variants parse', () {
    Identity parse(Object auth) => Identity.fromJson({
      'id': 'i',
      'vault_id': 'v',
      'name': 'n',
      'username': 'u',
      'auth': auth,
    });
    expect(
      parse({'type': 'password', 'password': 'x'}).auth,
      isA<PasswordAuth>(),
    );
    expect(
      parse({'type': 'private_key', 'key_pem': 'PEM', 'passphrase': null}).auth,
      isA<PrivateKeyAuth>(),
    );
    expect(parse({'type': 'agent'}).auth, isA<AgentAuth>());
    expect(
      parse({'type': 'security_key', 'key_pem': 'h'}).auth,
      isA<SecurityKeyAuth>(),
    );
    expect(parse({'type': 'interactive'}).auth, isA<InteractiveAuth>());
    expect(parse({'type': 'future_kind'}).auth, isA<InteractiveAuth>());
  });

  test('snippet without description/tags still parses', () {
    final snippet = Snippet.fromJson(const {
      'id': 's1',
      'vault_id': 'v1',
      'name': 'disk',
      'command': 'df -h',
    });
    expect(snippet.description, '');
    expect(snippet.tags, isEmpty);
  });
}
