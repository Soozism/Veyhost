// Live interop check against a real veyhost-server seeded by the
// desktop sync_device example. Skipped unless run with:
//   flutter test test/live_server_test.dart \
//     --dart-define=VEYHOST_LIVE_URL=http://127.0.0.1:18787 \
//     --dart-define=VEYHOST_LIVE_EMAIL=mobile@example.com \
//     --dart-define=VEYHOST_LIVE_ACCOUNT_PW=... \
//     --dart-define=VEYHOST_LIVE_MASTER_PW=...
import 'package:flutter_test/flutter_test.dart';
import 'package:veyhost_mobile/data/session_store.dart';
import 'package:veyhost_mobile/data/vault_repository.dart';

const _url = String.fromEnvironment('VEYHOST_LIVE_URL');
const _email = String.fromEnvironment('VEYHOST_LIVE_EMAIL');
const _accountPw = String.fromEnvironment('VEYHOST_LIVE_ACCOUNT_PW');
const _masterPw = String.fromEnvironment('VEYHOST_LIVE_MASTER_PW');

void main() {
  test(
    'sign in + unlock against real server, decrypt desktop records',
    () async {
      final repo = VaultRepository(store: MemorySessionStore());
      await repo.signIn(
        serverUrl: _url,
        email: _email,
        accountPassword: _accountPw,
        register: false,
      );
      final result = await repo.unlock(_masterPw);
      expect(result.syncError, isNull);
      expect(result.data.hosts, isNotEmpty);
      expect(result.data.snippets, isNotEmpty);
      expect(result.data.undecryptable, 0);
      // Print names only (seeded throwaway data) for the stage report.
      // ignore: avoid_print
      print(
        'LIVE hosts=${result.data.hosts.map((h) => h.name).toList()} '
        'snippets=${result.data.snippets.map((s) => s.name).toList()} '
        'identities=${result.data.identities.length} '
        'autoLock=${result.data.autoLockMinutes} '
        'teams=${result.teams.map((t) => '${t.name}:${t.hosts.length}').toList()}',
      );
    },
    skip: _url.isEmpty ? 'VEYHOST_LIVE_URL not set' : false,
  );
}
