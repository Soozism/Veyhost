import 'package:flutter/material.dart';

import '../data/models.dart';
import '../data/ssh_service.dart';
import '../theme.dart';

/// TOFU prompt. Unknown key: show fingerprint, Trust/Cancel.
/// Changed key: blocking warning, no trust option (desktop parity).
Future<bool> showHostKeyDialog(
  BuildContext context,
  HostKeyDecision decision,
) async {
  final tokens = context.tokens;
  final result = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (context) => AlertDialog(
      icon: Icon(
        decision.isChanged ? Icons.warning_amber_rounded : Icons.fingerprint,
        color: decision.isChanged ? tokens.danger : null,
        size: 32,
      ),
      title: Text(
        decision.isChanged ? 'Host key changed' : 'Trust this host key?',
      ),
      content: SingleChildScrollView(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              decision.isChanged
                  ? 'The key for ${decision.hostname}:${decision.port} '
                        'does not match the pinned key. This can mean the '
                        'server was reinstalled — or a man-in-the-middle. '
                        'The connection is blocked. If the change is '
                        'expected, update the pin in the desktop app.'
                  : 'First connection to '
                        '${decision.hostname}:${decision.port}. Verify the '
                        'fingerprint against the server (for example '
                        '`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) '
                        'before trusting it.',
            ),
            const SizedBox(height: 16),
            Text('Key type', style: Theme.of(context).textTheme.labelMedium),
            SelectableText(decision.keyType),
            const SizedBox(height: 8),
            Text(
              'Presented fingerprint',
              style: Theme.of(context).textTheme.labelMedium,
            ),
            SelectableText(
              decision.fingerprint,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
            ),
            if (decision.isChanged) ...[
              const SizedBox(height: 8),
              Text(
                'Pinned fingerprint',
                style: Theme.of(context).textTheme.labelMedium,
              ),
              SelectableText(
                decision.previouslyTrusted!,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
              ),
            ],
            if (!decision.isChanged) ...[
              const SizedBox(height: 12),
              Text(
                'Trusting stores the pin on this phone. The desktop '
                'pin is not changed by the mobile app.',
                style: TextStyle(color: tokens.textMuted, fontSize: 12),
              ),
            ],
          ],
        ),
      ),
      actions: decision.isChanged
          ? [
              FilledButton(
                onPressed: () => Navigator.pop(context, false),
                child: const Text('Disconnect'),
              ),
            ]
          : [
              TextButton(
                onPressed: () => Navigator.pop(context, false),
                child: const Text('Cancel'),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(context, true),
                child: const Text('Trust and connect'),
              ),
            ],
    ),
  );
  return result ?? false;
}

/// Connect-time username/password for interactive or
/// credential-less hosts. Nothing is stored.
Future<({String username, String password})?> showCredentialDialog(
  BuildContext context,
  Host host,
  String? suggestedUsername,
) {
  final userController = TextEditingController(text: suggestedUsername ?? '');
  final passwordController = TextEditingController();
  return showDialog<({String username, String password})>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text('Connect to ${host.name}'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            '${host.address} has no stored credential. '
            'What you type here is used for this connection only.',
            style: TextStyle(color: context.tokens.textMuted),
          ),
          const SizedBox(height: 16),
          TextField(
            controller: userController,
            autocorrect: false,
            decoration: const InputDecoration(labelText: 'Username'),
          ),
          const SizedBox(height: 12),
          TextField(
            controller: passwordController,
            obscureText: true,
            autofocus: suggestedUsername != null,
            decoration: const InputDecoration(labelText: 'Password'),
            onSubmitted: (_) {
              if (userController.text.trim().isNotEmpty) {
                Navigator.pop(context, (
                  username: userController.text.trim(),
                  password: passwordController.text,
                ));
              }
            },
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () {
            if (userController.text.trim().isEmpty) return;
            Navigator.pop(context, (
              username: userController.text.trim(),
              password: passwordController.text,
            ));
          },
          child: const Text('Connect'),
        ),
      ],
    ),
  );
}

Future<bool> showConfirmDialog(
  BuildContext context, {
  required String title,
  required String body,
  required String confirmLabel,
  bool destructive = false,
}) async {
  final result = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(title),
      content: Text(body),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context, false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          style: destructive
              ? FilledButton.styleFrom(
                  backgroundColor: Theme.of(context).colorScheme.error,
                  foregroundColor: Theme.of(context).colorScheme.onError,
                )
              : null,
          onPressed: () => Navigator.pop(context, true),
          child: Text(confirmLabel),
        ),
      ],
    ),
  );
  return result ?? false;
}
