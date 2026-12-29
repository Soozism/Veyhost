import 'package:flutter/material.dart';

import '../app_state.dart';
import '../data/sync_api.dart';
import '../theme.dart';

class _Brand extends StatelessWidget {
  const _Brand({required this.subtitle});
  final String subtitle;
  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Column(
      children: [
        Container(
          width: 72,
          height: 72,
          decoration: BoxDecoration(
            color: scheme.primary.withValues(alpha: 0.14),
            borderRadius: BorderRadius.circular(18),
          ),
          child: Icon(Icons.terminal, size: 38, color: scheme.primary),
        ),
        const SizedBox(height: 16),
        Text('Veyhost', style: Theme.of(context).textTheme.headlineMedium),
        const SizedBox(height: 4),
        Text(
          subtitle,
          textAlign: TextAlign.center,
          style: TextStyle(color: context.tokens.textMuted),
        ),
      ],
    );
  }
}

class _ErrorBanner extends StatelessWidget {
  const _ErrorBanner(this.message);
  final String message;
  @override
  Widget build(BuildContext context) {
    final tokens = context.tokens;
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: tokens.danger.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: tokens.danger.withValues(alpha: 0.4)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.error_outline, color: tokens.danger, size: 20),
          const SizedBox(width: 8),
          Expanded(child: Text(message)),
        ],
      ),
    );
  }
}

/// Sign in (or register) to the sync server. The account password
/// only authenticates; it cannot decrypt the vault.
class LoginScreen extends StatefulWidget {
  const LoginScreen({super.key, required this.state});
  final AppState state;
  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _server = TextEditingController(text: defaultServerUrl);
  final _email = TextEditingController();
  final _password = TextEditingController();
  bool _register = false;
  bool _busy = false;
  bool _showServer = false;
  String? _error;

  @override
  void dispose() {
    _server.dispose();
    _email.dispose();
    _password.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_email.text.trim().isEmpty || _password.text.isEmpty) {
      setState(() => _error = 'Enter your email and account password.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.state.signIn(
        serverUrl: _server.text,
        email: _email.text,
        accountPassword: _password.text,
        register: _register,
      );
    } catch (e) {
      if (mounted) setState(() => _error = '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final plainHttp = isPlainHttp(_server.text.trim());
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 420),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const _Brand(
                    subtitle:
                        'Sign in to sync your encrypted vault to this phone',
                  ),
                  const SizedBox(height: 32),
                  SegmentedButton<bool>(
                    segments: const [
                      ButtonSegment(value: false, label: Text('Sign in')),
                      ButtonSegment(value: true, label: Text('Register')),
                    ],
                    selected: {_register},
                    onSelectionChanged: _busy
                        ? null
                        : (s) => setState(() => _register = s.first),
                  ),
                  const SizedBox(height: 20),
                  TextField(
                    controller: _email,
                    keyboardType: TextInputType.emailAddress,
                    autocorrect: false,
                    autofillHints: const [AutofillHints.email],
                    decoration: const InputDecoration(
                      labelText: 'Email',
                      prefixIcon: Icon(Icons.mail_outline),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: _password,
                    obscureText: true,
                    autofillHints: const [AutofillHints.password],
                    decoration: const InputDecoration(
                      labelText: 'Account password',
                      prefixIcon: Icon(Icons.key_outlined),
                      helperText:
                          'Authenticates to the sync server only; it cannot decrypt your vault.',
                    ),
                    onSubmitted: (_) {
                      if (!_busy) _submit();
                    },
                  ),
                  const SizedBox(height: 8),
                  Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: TextButton.icon(
                      onPressed: () =>
                          setState(() => _showServer = !_showServer),
                      icon: Icon(
                        _showServer ? Icons.expand_less : Icons.expand_more,
                      ),
                      label: const Text('Sync server'),
                    ),
                  ),
                  if (_showServer) ...[
                    TextField(
                      controller: _server,
                      keyboardType: TextInputType.url,
                      autocorrect: false,
                      onChanged: (_) => setState(() {}),
                      decoration: const InputDecoration(
                        labelText: 'Server URL',
                        prefixIcon: Icon(Icons.cloud_outlined),
                        helperText:
                            'Hosted default, or your self-hosted veyhost-server.',
                      ),
                    ),
                    if (plainHttp) ...[
                      const SizedBox(height: 8),
                      Text(
                        'Plain http: records stay end-to-end encrypted, '
                        'but the account password and session token are '
                        'not TLS-protected. Use only on a trusted LAN.',
                        style: TextStyle(color: context.tokens.warning),
                      ),
                    ],
                  ],
                  if (_error != null) ...[
                    const SizedBox(height: 16),
                    _ErrorBanner(_error!),
                  ],
                  const SizedBox(height: 24),
                  FilledButton(
                    onPressed: _busy ? null : _submit,
                    child: _busy
                        ? const SizedBox(
                            width: 20,
                            height: 20,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : Text(_register ? 'Create account' : 'Sign in'),
                  ),
                  if (_register) ...[
                    const SizedBox(height: 12),
                    Text(
                      'A new account has no vault until you create one in '
                      'the desktop app and enable sync there.',
                      textAlign: TextAlign.center,
                      style: TextStyle(color: context.tokens.textMuted),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Vault unlock: master password (or recovery key) unwraps the vault
/// key locally with Argon2id. It is never sent anywhere.
class UnlockScreen extends StatefulWidget {
  const UnlockScreen({super.key, required this.state});
  final AppState state;
  @override
  State<UnlockScreen> createState() => _UnlockScreenState();
}

class _UnlockScreenState extends State<UnlockScreen> {
  final _secret = TextEditingController();
  bool _recovery = false;
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _secret.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_secret.text.isEmpty) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.state.unlock(_secret.text, recovery: _recovery);
      _secret.clear();
    } catch (e) {
      if (mounted) {
        setState(
          () => _error = _recovery
              ? 'That recovery key did not unlock the vault.'
              : 'Wrong master password, or the vault data is corrupted.',
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final session = widget.state.session;
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 420),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  _Brand(
                    subtitle: session == null
                        ? 'Unlock your vault'
                        : 'Unlock the vault for ${session.email}',
                  ),
                  const SizedBox(height: 32),
                  TextField(
                    controller: _secret,
                    obscureText: !_recovery,
                    autofocus: true,
                    autocorrect: false,
                    decoration: InputDecoration(
                      labelText: _recovery ? 'Recovery key' : 'Master password',
                      prefixIcon: const Icon(Icons.lock_outline),
                      helperText: _recovery
                          ? 'The grouped hex key shown when the vault was created.'
                          : 'Decrypts on this phone only; never sent to the server.',
                    ),
                    onSubmitted: (_) {
                      if (!_busy) _submit();
                    },
                  ),
                  if (_error != null) ...[
                    const SizedBox(height: 16),
                    _ErrorBanner(_error!),
                  ],
                  const SizedBox(height: 24),
                  FilledButton(
                    onPressed: _busy ? null : _submit,
                    child: _busy
                        ? const Row(
                            mainAxisAlignment: MainAxisAlignment.center,
                            children: [
                              SizedBox(
                                width: 18,
                                height: 18,
                                child: CircularProgressIndicator(
                                  strokeWidth: 2,
                                ),
                              ),
                              SizedBox(width: 10),
                              Text('Unlocking…'),
                            ],
                          )
                        : const Text('Unlock'),
                  ),
                  const SizedBox(height: 8),
                  TextButton(
                    onPressed: _busy
                        ? null
                        : () => setState(() {
                            _recovery = !_recovery;
                            _error = null;
                            _secret.clear();
                          }),
                    child: Text(
                      _recovery
                          ? 'Use master password instead'
                          : 'Use recovery key instead',
                    ),
                  ),
                  TextButton(
                    onPressed: _busy
                        ? null
                        : () async {
                            final ok = await showDialog<bool>(
                              context: context,
                              builder: (context) => AlertDialog(
                                title: const Text('Sign out?'),
                                content: const Text(
                                  'The session, wrapped key and cached '
                                  'ciphertext are removed from this phone. '
                                  'Your vault stays on the server and '
                                  'other devices.',
                                ),
                                actions: [
                                  TextButton(
                                    onPressed: () =>
                                        Navigator.pop(context, false),
                                    child: const Text('Cancel'),
                                  ),
                                  FilledButton(
                                    onPressed: () =>
                                        Navigator.pop(context, true),
                                    child: const Text('Sign out'),
                                  ),
                                ],
                              ),
                            );
                            if (ok == true) await widget.state.signOut();
                          },
                    child: const Text('Sign out'),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
