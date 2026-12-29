import 'package:flutter/foundation.dart';

import 'data/models.dart';
import 'data/session_store.dart';
import 'data/ssh_service.dart';
import 'data/vault_repository.dart';

enum AppPhase { loading, signedOut, locked, unlocked }

/// Single view model for the companion: phase machine
/// signedOut -> locked -> unlocked, plus decrypted data while
/// unlocked. Locking drops every decrypted record and the vault key.
class AppState extends ChangeNotifier {
  AppState(this.repository);

  final VaultRepository repository;

  AppPhase phase = AppPhase.loading;
  VaultData? data;
  List<TeamVaultData> teams = const [];
  List<TeamVaultInfo> invites = const [];
  String? syncError;
  bool fromCacheOnly = false;
  bool busy = false;
  Map<String, String> localPins = {};

  PersistedSession? get session => repository.session;

  List<Host> get allHosts => [
    ...?data?.hosts,
    for (final t in teams) ...t.hosts,
  ];

  List<Snippet> get allSnippets => [
    ...?data?.snippets,
    for (final t in teams) ...t.snippets,
  ];

  Identity? identityFor(Host host) {
    final personal = data?.identityById(host.identityId);
    if (personal != null) return personal;
    for (final team in teams) {
      for (final identity in team.identities) {
        if (identity.id == host.identityId) return identity;
      }
    }
    return null;
  }

  String? groupNameFor(Host host) {
    final personal = data?.groupName(host.groupId);
    if (personal != null) return personal;
    for (final team in teams) {
      for (final group in team.groups) {
        if (group.id == host.groupId) return group.name;
      }
    }
    return null;
  }

  Future<void> init() async {
    final session = await repository.restore();
    localPins = await repository.store.loadLocalPins();
    phase = session == null ? AppPhase.signedOut : AppPhase.locked;
    notifyListeners();
  }

  Future<void> signIn({
    required String serverUrl,
    required String email,
    required String accountPassword,
    required bool register,
  }) async {
    await repository.signIn(
      serverUrl: serverUrl,
      email: email,
      accountPassword: accountPassword,
      register: register,
    );
    phase = AppPhase.locked;
    notifyListeners();
  }

  Future<void> unlock(String secret, {bool recovery = false}) async {
    final result = await repository.unlock(secret, recovery: recovery);
    _apply(result);
    phase = AppPhase.unlocked;
    notifyListeners();
  }

  Future<void> refresh() async {
    if (phase != AppPhase.unlocked || busy) return;
    busy = true;
    notifyListeners();
    try {
      _apply(await repository.refresh());
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  void _apply(UnlockResult result) {
    data = result.data;
    teams = result.teams;
    invites = result.invites;
    syncError = result.syncError;
    fromCacheOnly = result.fromCacheOnly;
  }

  Future<void> acceptInvite(TeamVaultInfo invite) async {
    await repository.acceptInvite(invite.vaultId);
    await refresh();
  }

  Future<void> declineInvite(TeamVaultInfo invite) async {
    await repository.declineInvite(invite.vaultId);
    invites = invites.where((i) => i.vaultId != invite.vaultId).toList();
    notifyListeners();
  }

  SshService sshService({
    required HostKeyAsk askHostKey,
    required CredentialAsk askCredentials,
  }) => SshService(
    data: data!,
    teams: teams,
    localPins: localPins,
    onTrustPin: (hostname, port, fingerprint) async {
      localPins = {...localPins, '$hostname:$port': fingerprint};
      await repository.store.saveLocalPin(hostname, port, fingerprint);
    },
    askHostKey: askHostKey,
    askCredentials: askCredentials,
  );

  void lock() {
    repository.lock();
    data = null;
    teams = const [];
    invites = const [];
    syncError = null;
    phase = session == null ? AppPhase.signedOut : AppPhase.locked;
    notifyListeners();
  }

  Future<void> signOut() async {
    await repository.signOut();
    data = null;
    teams = const [];
    invites = const [];
    localPins = {};
    phase = AppPhase.signedOut;
    notifyListeners();
  }
}
