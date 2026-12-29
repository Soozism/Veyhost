// Live SSH check against a real sshd. Skipped unless run with:
//   flutter test test/live_ssh_test.dart \
//     --dart-define=VEYHOST_SSH_HOST=127.0.0.1 \
//     --dart-define=VEYHOST_SSH_PORT=12222 \
//     --dart-define=VEYHOST_SSH_USER=root \
//     --dart-define=VEYHOST_SSH_KEY_FILE=/path/to/user_key \
//     --dart-define=VEYHOST_SSH_FINGERPRINT=SHA256:...
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:veyhost_mobile/data/models.dart';
import 'package:veyhost_mobile/data/ssh_service.dart';
import 'package:veyhost_mobile/data/vault_repository.dart';

const _host = String.fromEnvironment('VEYHOST_SSH_HOST');
const _port = int.fromEnvironment('VEYHOST_SSH_PORT', defaultValue: 22);
const _user = String.fromEnvironment('VEYHOST_SSH_USER');
const _keyFile = String.fromEnvironment('VEYHOST_SSH_KEY_FILE');
const _fingerprint = String.fromEnvironment('VEYHOST_SSH_FINGERPRINT');

void main() {
  test(
    'connect with key identity, TOFU fingerprint, exec + shell',
    () async {
      final keyPem = await File(_keyFile).readAsString();
      final host = Host(
        id: 'h1',
        vaultId: 'v1',
        name: 'live',
        hostname: _host,
        port: _port,
        identityId: 'i1',
      );
      final data = VaultData(
        identities: [
          Identity(
            id: 'i1',
            vaultId: 'v1',
            name: 'live-key',
            username: _user,
            auth: PrivateKeyAuth(keyPem, null),
          ),
        ],
      );
      String? presented;
      final service = SshService(
        data: data,
        teams: const [],
        localPins: const {},
        onTrustPin: (_, __, ___) async {},
        askHostKey: (decision) async {
          presented = decision.fingerprint;
          return true; // first-contact trust in the test harness
        },
        askCredentials: (_, __) async => null,
      );
      final connection = await service.connect(host);
      try {
        // The fingerprint we computed from the host key blob must be
        // the OpenSSH SHA256 fingerprint (same string desktop pins).
        expect(presented, _fingerprint);

        final result = await connection.exec('echo hello-from-snippet; exit 3');
        expect(result.stdout, contains('hello-from-snippet'));
        expect(result.exitCode, 3);

        final session = await connection.shell(width: 80, height: 24);
        final output = StringBuffer();
        final sub = session.stdout
            .cast<List<int>>()
            .transform(const Utf8Decoder(allowMalformed: true))
            .listen(output.write);
        session.write(utf8.encode('echo shell-ok\n'));
        await Future<void>.delayed(const Duration(seconds: 2));
        await sub.cancel();
        expect(output.toString(), contains('shell-ok'));
        // ignore: avoid_print
        print('LIVE SSH fingerprint=$presented execExit=${result.exitCode}');
      } finally {
        connection.close();
      }
    },
    skip: _host.isEmpty ? 'VEYHOST_SSH_HOST not set' : false,
  );
}
