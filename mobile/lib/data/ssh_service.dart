// SSH connections from the phone (dartssh2), mirroring desktop rules:
// - TOFU host keys: a pin from the synced known-host records (or a
//   pin trusted earlier on this phone) auto-accepts on exact SHA-256
//   fingerprint match; an unknown key asks the user with the
//   fingerprint shown; a *changed* key blocks the connection — it is
//   never a routine accept.
// - Auth: password, private key (passphrase), certificate key where
//   the parser accepts it, keyboard-interactive answered with the
//   stored password, and a connect-time prompt for interactive /
//   credential-less hosts. Agent and FIDO2 security-key identities
//   cannot work on mobile (no ssh-agent) and say so.
// - Jump hosts chain through forwardLocal channels, each hop with
//   its own identity and TOFU check. Proxies are not implemented on
//   desktop either; a host with a proxy gets an honest error.
import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';

import 'models.dart';
import 'vault_crypto.dart';
import 'vault_repository.dart';

class HostKeyDecision {
  const HostKeyDecision({
    required this.hostname,
    required this.port,
    required this.keyType,
    required this.fingerprint,
    required this.previouslyTrusted,
  });
  final String hostname;
  final int port;
  final String keyType;
  final String fingerprint;
  final String? previouslyTrusted;
  bool get isChanged =>
      previouslyTrusted != null && previouslyTrusted != fingerprint;
}

/// Returns true to trust an unknown host key.
typedef HostKeyAsk = Future<bool> Function(HostKeyDecision decision);

/// Ask for username/password at connect time (interactive auth or a
/// host without an identity). Return null to cancel.
typedef CredentialAsk =
    Future<({String username, String password})?> Function(
      Host host,
      String? suggestedUsername,
    );

class SshConnectException implements Exception {
  const SshConnectException(this.message);
  final String message;
  @override
  String toString() => message;
}

class ExecResult {
  const ExecResult({
    required this.exitCode,
    required this.stdout,
    required this.stderr,
    required this.timedOut,
  });
  final int? exitCode;
  final String stdout;
  final String stderr;
  final bool timedOut;
}

/// One authenticated connection plus its jump chain (kept alive).
class SshConnection {
  SshConnection(this.client, this._jumps, this.host);
  final SSHClient client;
  final List<SSHClient> _jumps;
  final Host host;

  Future<SSHSession> shell({required int width, required int height}) async {
    final session = await client.shell(
      pty: SSHPtyConfig(width: width, height: height),
      environment: host.environment.isEmpty ? null : host.environment,
    );
    final startup = host.startupCommand;
    if (startup != null && startup.trim().isNotEmpty) {
      session.write(utf8.encode('$startup\n'));
    }
    return session;
  }

  Future<ExecResult> exec(
    String command, {
    Duration timeout = const Duration(seconds: 60),
  }) async {
    final session = await client.execute(command);
    final out = BytesBuilder();
    final err = BytesBuilder();
    final subs = [
      session.stdout.listen(out.add),
      session.stderr.listen(err.add),
    ];
    var timedOut = false;
    try {
      await session.done.timeout(timeout);
    } on TimeoutException {
      timedOut = true;
      session.close();
    }
    for (final s in subs) {
      await s.cancel();
    }
    return ExecResult(
      exitCode: session.exitCode,
      stdout: utf8.decode(out.takeBytes(), allowMalformed: true),
      stderr: utf8.decode(err.takeBytes(), allowMalformed: true),
      timedOut: timedOut,
    );
  }

  void close() {
    client.close();
    for (final jump in _jumps.reversed) {
      jump.close();
    }
  }
}

class SshService {
  SshService({
    required this.data,
    required this.teams,
    required this.localPins,
    required this.onTrustPin,
    required this.askHostKey,
    required this.askCredentials,
  });

  final VaultData data;
  final List<TeamVaultData> teams;

  /// `hostname:port` -> fingerprint, trusted on this phone.
  final Map<String, String> localPins;
  final Future<void> Function(String hostname, int port, String fingerprint)
  onTrustPin;
  final HostKeyAsk askHostKey;
  final CredentialAsk askCredentials;

  Identity? _identityFor(Host host) {
    final personal = data.identityById(host.identityId);
    if (personal != null) return personal;
    for (final team in teams) {
      for (final identity in team.identities) {
        if (identity.id == host.identityId) return identity;
      }
    }
    return null;
  }

  Host? _hostById(String id) {
    final personal = data.hostById(id);
    if (personal != null) return personal;
    for (final team in teams) {
      for (final host in team.hosts) {
        if (host.id == id) return host;
      }
    }
    return null;
  }

  String? _pinFor(String hostname, int port) =>
      data.knownHost(hostname, port)?.fingerprintSha256 ??
      localPins['$hostname:$port'];

  Future<SshConnection> connect(Host host) async {
    if (host.hasProxy) {
      throw const SshConnectException(
        'This host uses a proxy, which Veyhost does not support yet '
        '(desktop or mobile).',
      );
    }
    // Resolve the jump chain nearest-first, guarding cycles.
    final chain = <Host>[];
    final seen = {host.id};
    var cursor = host;
    while (cursor.jumpHostIds.isNotEmpty) {
      final jumpId = cursor.jumpHostIds.first;
      if (!seen.add(jumpId)) {
        throw const SshConnectException('Jump host chain contains a cycle');
      }
      final jump = _hostById(jumpId);
      if (jump == null) {
        throw const SshConnectException(
          'A jump host in the chain is missing from the vault',
        );
      }
      chain.add(jump);
      if (chain.length > 5) {
        throw const SshConnectException('Jump host chain is too deep (max 5)');
      }
      cursor = jump;
    }

    final jumps = <SSHClient>[];
    try {
      SSHSocket? socket;
      // Connect outermost jump first, then tunnel inward.
      for (final hop in chain.reversed) {
        final client = await _connectOne(hop, socket);
        jumps.add(client);
        final next = hop == chain.first ? host : chain[chain.indexOf(hop) - 1];
        socket = await client.forwardLocal(next.hostname, next.port);
      }
      final client = await _connectOne(host, socket);
      return SshConnection(client, jumps, host);
    } catch (_) {
      for (final jump in jumps.reversed) {
        jump.close();
      }
      rethrow;
    }
  }

  Future<SSHClient> _connectOne(Host host, SSHSocket? socket) async {
    final identity = _identityFor(host);
    var username = identity?.username ?? host.username;
    String? password;
    List<SSHKeyPair>? identities;

    switch (identity?.auth) {
      case PasswordAuth(password: final stored):
        password = stored;
      case PrivateKeyAuth(:final keyPem, :final passphrase):
        identities = _parseKey(keyPem, passphrase, host);
      case CertificateAuth(:final keyPem, :final passphrase):
        // dartssh2 parses the private key; OpenSSH user-certificate
        // presentation is attempted via the key file when it embeds
        // the cert, otherwise this is plain key auth. The desktop
        // remains the reference for certificate identities.
        identities = _parseKey(keyPem, passphrase, host);
      case SecurityKeyAuth():
        throw SshConnectException(
          '${host.name} uses a FIDO2 security key, which needs a '
          'desktop ssh-agent. Connect from the desktop app.',
        );
      case AgentAuth():
        throw SshConnectException(
          '${host.name} uses ssh-agent auth, which is not available '
          'on mobile. Attach a password or key identity on desktop.',
        );
      case InteractiveAuth() || null:
        final asked = await askCredentials(host, username);
        if (asked == null) {
          throw const SshConnectException('Connection cancelled');
        }
        username = asked.username;
        password = asked.password;
    }
    if (username == null || username.isEmpty) {
      throw SshConnectException('No username for ${host.name}');
    }

    final sock =
        socket ??
        await SSHSocket.connect(
          host.hostname,
          host.port,
          timeout: const Duration(seconds: 15),
        );
    final client = SSHClient(
      sock,
      username: username,
      identities: identities,
      ident: 'VeyhostMobile_0.1',
      keepAliveInterval: Duration(seconds: host.keepaliveSecs ?? 30),
      handshakeTimeout: const Duration(seconds: 30),
      authTimeout: const Duration(seconds: 30),
      onPasswordRequest: password == null ? null : () => password,
      onUserInfoRequest: password == null
          ? null
          : (request) async => [
              for (final prompt in request.prompts)
                prompt.echo ? '' : password!,
            ],
      onVerifyHostKeyBlob: (type, fingerprint, hostKey) async {
        final presented = await hostKeyFingerprintSha256(hostKey);
        final pinned = _pinFor(host.hostname, host.port);
        if (pinned == presented) return true;
        final decision = HostKeyDecision(
          hostname: host.hostname,
          port: host.port,
          keyType: type,
          fingerprint: presented,
          previouslyTrusted: pinned,
        );
        if (decision.isChanged) {
          // Blocked, like desktop: never offer a routine accept.
          await askHostKey(decision);
          return false;
        }
        final trusted = await askHostKey(decision);
        if (trusted) {
          await onTrustPin(host.hostname, host.port, presented);
        }
        return trusted;
      },
    );
    try {
      await client.authenticated.timeout(const Duration(seconds: 45));
    } catch (e) {
      client.close();
      throw SshConnectException(_friendlyError(host, e));
    }
    return client;
  }

  List<SSHKeyPair> _parseKey(String pem, String? passphrase, Host host) {
    try {
      return SSHKeyPair.fromPem(pem, passphrase);
    } catch (_) {
      throw SshConnectException(
        'The private key for ${host.name} could not be parsed '
        '(wrong passphrase or unsupported key format).',
      );
    }
  }

  String _friendlyError(Host host, Object e) {
    final text = '$e';
    if (text.contains('SSHAuthFailError') || text.contains('auth')) {
      return 'Authentication failed for ${host.name}. '
          'Check the identity in the vault.';
    }
    if (text.contains('SocketException') || text.contains('timed out')) {
      return 'Could not reach ${host.hostname}:${host.port}. '
          'Check the network and that SSH is listening.';
    }
    return 'Connection to ${host.name} failed: $text';
  }
}
