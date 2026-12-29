import 'package:flutter/material.dart';

import '../app_state.dart';
import '../data/models.dart';
import '../theme.dart';
import 'dialogs.dart';
import 'snippet_run.dart';
import 'terminal_screen.dart';

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key, required this.state});
  final AppState state;
  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  int _tab = 0;

  @override
  Widget build(BuildContext context) {
    final state = widget.state;
    return Scaffold(
      appBar: AppBar(
        title: Text(switch (_tab) {
          0 => state.data?.meta?.name ?? 'Hosts',
          1 => 'Snippets',
          _ => 'Settings',
        }),
        actions: [
          if (state.busy)
            const Padding(
              padding: EdgeInsets.all(16),
              child: SizedBox(
                width: 18,
                height: 18,
                child: CircularProgressIndicator(strokeWidth: 2),
              ),
            )
          else
            IconButton(
              tooltip: 'Sync now',
              icon: const Icon(Icons.sync),
              onPressed: state.refresh,
            ),
          IconButton(
            tooltip: 'Lock vault',
            icon: const Icon(Icons.lock_outline),
            onPressed: state.lock,
          ),
        ],
      ),
      body: Column(
        children: [
          if (state.syncError != null)
            _SyncBanner(
              message: state.fromCacheOnly
                  ? 'Offline — showing the cached vault. ${state.syncError}'
                  : 'Sync issue: ${state.syncError}',
              onRetry: state.refresh,
            ),
          if (state.invites.isNotEmpty && _tab == 0)
            for (final invite in state.invites)
              _InviteBanner(state: state, invite: invite),
          Expanded(
            child: switch (_tab) {
              0 => _HostsTab(state: state),
              1 => _SnippetsTab(state: state),
              _ => _SettingsTab(state: state),
            },
          ),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tab,
        onDestinationSelected: (i) => setState(() => _tab = i),
        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.dns_outlined),
            selectedIcon: Icon(Icons.dns),
            label: 'Hosts',
          ),
          NavigationDestination(
            icon: Icon(Icons.code_outlined),
            selectedIcon: Icon(Icons.code),
            label: 'Snippets',
          ),
          NavigationDestination(
            icon: Icon(Icons.settings_outlined),
            selectedIcon: Icon(Icons.settings),
            label: 'Settings',
          ),
        ],
      ),
    );
  }
}

class _SyncBanner extends StatelessWidget {
  const _SyncBanner({required this.message, required this.onRetry});
  final String message;
  final VoidCallback onRetry;
  @override
  Widget build(BuildContext context) {
    final tokens = context.tokens;
    return Container(
      width: double.infinity,
      color: tokens.warning.withValues(alpha: 0.14),
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
      child: Row(
        children: [
          Icon(Icons.cloud_off_outlined, color: tokens.warning, size: 20),
          const SizedBox(width: 10),
          Expanded(child: Text(message)),
          TextButton(onPressed: onRetry, child: const Text('Retry')),
        ],
      ),
    );
  }
}

class _InviteBanner extends StatelessWidget {
  const _InviteBanner({required this.state, required this.invite});
  final AppState state;
  final TeamVaultInfo invite;
  @override
  Widget build(BuildContext context) {
    return Card(
      margin: const EdgeInsets.fromLTRB(16, 12, 16, 0),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Team vault invitation',
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 4),
            Text(
              '${invite.invitedByEmail ?? 'A teammate'} invited you as '
              '${invite.roleLabel}. The vault name and hosts stay '
              'encrypted until you accept.',
              style: TextStyle(color: context.tokens.textMuted),
            ),
            const SizedBox(height: 12),
            Row(
              mainAxisAlignment: MainAxisAlignment.end,
              children: [
                TextButton(
                  onPressed: () async {
                    try {
                      await state.declineInvite(invite);
                    } catch (e) {
                      if (context.mounted) {
                        ScaffoldMessenger.of(
                          context,
                        ).showSnackBar(SnackBar(content: Text('$e')));
                      }
                    }
                  },
                  child: const Text('Decline'),
                ),
                const SizedBox(width: 8),
                FilledButton(
                  onPressed: () async {
                    try {
                      await state.acceptInvite(invite);
                    } catch (e) {
                      if (context.mounted) {
                        ScaffoldMessenger.of(
                          context,
                        ).showSnackBar(SnackBar(content: Text('$e')));
                      }
                    }
                  },
                  child: const Text('Accept'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _SearchField extends StatelessWidget {
  const _SearchField({required this.hint, required this.onChanged});
  final String hint;
  final ValueChanged<String> onChanged;
  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
      child: TextField(
        onChanged: onChanged,
        autocorrect: false,
        decoration: InputDecoration(
          hintText: hint,
          prefixIcon: const Icon(Icons.search),
          isDense: true,
        ),
      ),
    );
  }
}

class _EmptyState extends StatelessWidget {
  const _EmptyState({
    required this.icon,
    required this.title,
    required this.body,
  });
  final IconData icon;
  final String title;
  final String body;
  @override
  Widget build(BuildContext context) {
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(32),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 48, color: context.tokens.textMuted),
            const SizedBox(height: 16),
            Text(title, style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 6),
            Text(
              body,
              textAlign: TextAlign.center,
              style: TextStyle(color: context.tokens.textMuted),
            ),
          ],
        ),
      ),
    );
  }
}

class _HostsTab extends StatefulWidget {
  const _HostsTab({required this.state});
  final AppState state;
  @override
  State<_HostsTab> createState() => _HostsTabState();
}

class _HostsTabState extends State<_HostsTab> {
  String _query = '';

  @override
  Widget build(BuildContext context) {
    final state = widget.state;
    final hosts = state.allHosts.where((h) {
      if (_query.isEmpty) return true;
      final q = _query.toLowerCase();
      return h.name.toLowerCase().contains(q) ||
          h.hostname.toLowerCase().contains(q) ||
          (state.groupNameFor(h)?.toLowerCase().contains(q) ?? false) ||
          (h.teamName?.toLowerCase().contains(q) ?? false);
    }).toList();
    // Recent connections first, then name.
    hosts.sort((a, b) {
      final at = a.lastConnectedAt, bt = b.lastConnectedAt;
      if (at != null && bt != null) return bt.compareTo(at);
      if (at != null) return -1;
      if (bt != null) return 1;
      return a.name.toLowerCase().compareTo(b.name.toLowerCase());
    });

    if (state.allHosts.isEmpty) {
      return const _EmptyState(
        icon: Icons.dns_outlined,
        title: 'No hosts yet',
        body:
            'Hosts you add in the desktop app appear here after sync. '
            'The mobile app connects and runs snippets; editing stays '
            'on desktop in this stage.',
      );
    }
    return Column(
      children: [
        _SearchField(
          hint: 'Search hosts',
          onChanged: (v) => setState(() => _query = v.trim()),
        ),
        Expanded(
          child: hosts.isEmpty
              ? const _EmptyState(
                  icon: Icons.search_off,
                  title: 'No matches',
                  body: 'No host matches that search.',
                )
              : RefreshIndicator(
                  onRefresh: state.refresh,
                  child: ListView.builder(
                    padding: const EdgeInsets.fromLTRB(16, 8, 16, 24),
                    itemCount: hosts.length,
                    itemBuilder: (context, i) =>
                        _HostCard(state: state, host: hosts[i]),
                  ),
                ),
        ),
      ],
    );
  }
}

class _HostCard extends StatelessWidget {
  const _HostCard({required this.state, required this.host});
  final AppState state;
  final Host host;

  @override
  Widget build(BuildContext context) {
    final tokens = context.tokens;
    final identity = state.identityFor(host);
    final user = identity?.username ?? host.username;
    final group = state.groupNameFor(host);
    final subtitle = [
      if (user != null && user.isNotEmpty)
        '$user@${host.address}'
      else
        host.address,
      if (group != null) group,
      if (host.distroPrettyName != null) host.distroPrettyName!,
    ].join(' · ');
    return Card(
      margin: const EdgeInsets.only(bottom: 10),
      child: ListTile(
        contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
        leading: Container(
          width: 44,
          height: 44,
          decoration: BoxDecoration(
            color: Theme.of(
              context,
            ).colorScheme.primary.withValues(alpha: 0.12),
            borderRadius: BorderRadius.circular(10),
          ),
          child: Icon(
            Icons.dns_outlined,
            color: Theme.of(context).colorScheme.primary,
          ),
        ),
        title: Row(
          children: [
            Flexible(child: Text(host.name, overflow: TextOverflow.ellipsis)),
            if (host.readOnly) ...[
              const SizedBox(width: 8),
              Icon(Icons.lock_outline, size: 15, color: tokens.warning),
            ],
          ],
        ),
        subtitle: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              subtitle,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(color: tokens.textMuted),
            ),
            if (host.isTeam) ...[
              const SizedBox(height: 6),
              Chip(
                visualDensity: VisualDensity.compact,
                avatar: const Icon(Icons.group_outlined, size: 15),
                label: Text('${host.teamName} · ${host.teamRole}'),
              ),
            ],
          ],
        ),
        trailing: PopupMenuButton<String>(
          tooltip: 'Host actions',
          onSelected: (action) {
            switch (action) {
              case 'terminal':
                _openTerminal(context);
              case 'snippet':
                _pickSnippet(context);
              case 'details':
                _showDetails(context);
            }
          },
          itemBuilder: (context) => const [
            PopupMenuItem(value: 'terminal', child: Text('Open terminal')),
            PopupMenuItem(value: 'snippet', child: Text('Run snippet…')),
            PopupMenuItem(value: 'details', child: Text('Details')),
          ],
        ),
        onTap: () => _openTerminal(context),
      ),
    );
  }

  void _openTerminal(BuildContext context) {
    Navigator.push(
      context,
      MaterialPageRoute(
        builder: (_) => TerminalScreen(state: state, host: host),
      ),
    );
  }

  void _pickSnippet(BuildContext context) {
    final snippets = state.allSnippets;
    if (snippets.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('No snippets in the vault yet.')),
      );
      return;
    }
    showModalBottomSheet<void>(
      context: context,
      builder: (sheetContext) => SafeArea(
        child: ListView(
          shrinkWrap: true,
          children: [
            const ListTile(title: Text('Run snippet')),
            for (final snippet in snippets)
              ListTile(
                leading: const Icon(Icons.code),
                title: Text(snippet.name),
                subtitle: Text(
                  snippet.command,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
                onTap: () {
                  Navigator.pop(sheetContext);
                  showSnippetRunSheet(
                    context,
                    state: state,
                    snippet: snippet,
                    initialHost: host,
                  );
                },
              ),
          ],
        ),
      ),
    );
  }

  void _showDetails(BuildContext context) {
    final identity = state.identityFor(host);
    final pin = state.data?.knownHost(host.hostname, host.port);
    final localPin = state.localPins['${host.hostname}:${host.port}'];
    showModalBottomSheet<void>(
      context: context,
      builder: (context) => SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(host.name, style: Theme.of(context).textTheme.titleLarge),
              const SizedBox(height: 12),
              _detail(context, 'Address', host.address),
              _detail(
                context,
                'Username',
                identity?.username ?? host.username ?? '(ask at connect)',
              ),
              _detail(
                context,
                'Authentication',
                identity?.auth.label ?? 'Ask at connect',
              ),
              if (state.groupNameFor(host) != null)
                _detail(context, 'Group', state.groupNameFor(host)!),
              if (host.isTeam)
                _detail(
                  context,
                  'Team vault',
                  '${host.teamName} · ${host.teamRole}',
                ),
              if (host.jumpHostIds.isNotEmpty)
                _detail(
                  context,
                  'Jump hosts',
                  '${host.jumpHostIds.length} hop(s)',
                ),
              if (host.hasProxy)
                _detail(context, 'Proxy', 'Configured (not supported yet)'),
              if (host.distroPrettyName != null)
                _detail(context, 'OS', host.distroPrettyName!),
              _detail(
                context,
                'Host key pin',
                pin?.fingerprintSha256 ??
                    localPin ??
                    'Not pinned yet (trust on first connect)',
              ),
              const SizedBox(height: 16),
              FilledButton.icon(
                onPressed: () {
                  Navigator.pop(context);
                  _openTerminal(context);
                },
                icon: const Icon(Icons.terminal),
                label: const Text('Open terminal'),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _detail(BuildContext context, String label, String value) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 130,
            child: Text(
              label,
              style: TextStyle(color: context.tokens.textMuted),
            ),
          ),
          Expanded(child: SelectableText(value)),
        ],
      ),
    );
  }
}

class _SnippetsTab extends StatefulWidget {
  const _SnippetsTab({required this.state});
  final AppState state;
  @override
  State<_SnippetsTab> createState() => _SnippetsTabState();
}

class _SnippetsTabState extends State<_SnippetsTab> {
  String _query = '';

  @override
  Widget build(BuildContext context) {
    final state = widget.state;
    final snippets = state.allSnippets.where((s) {
      if (_query.isEmpty) return true;
      final q = _query.toLowerCase();
      return s.name.toLowerCase().contains(q) ||
          s.command.toLowerCase().contains(q) ||
          s.tags.any((t) => t.toLowerCase().contains(q));
    }).toList();
    if (state.allSnippets.isEmpty) {
      return const _EmptyState(
        icon: Icons.code_outlined,
        title: 'No snippets yet',
        body:
            'Snippets saved in the desktop app sync here and can run '
            'on any host from the phone.',
      );
    }
    return Column(
      children: [
        _SearchField(
          hint: 'Search snippets',
          onChanged: (v) => setState(() => _query = v.trim()),
        ),
        Expanded(
          child: snippets.isEmpty
              ? const _EmptyState(
                  icon: Icons.search_off,
                  title: 'No matches',
                  body: 'No snippet matches that search.',
                )
              : RefreshIndicator(
                  onRefresh: state.refresh,
                  child: ListView.builder(
                    padding: const EdgeInsets.fromLTRB(16, 8, 16, 24),
                    itemCount: snippets.length,
                    itemBuilder: (context, i) {
                      final snippet = snippets[i];
                      return Card(
                        margin: const EdgeInsets.only(bottom: 10),
                        child: ListTile(
                          contentPadding: const EdgeInsets.symmetric(
                            horizontal: 16,
                            vertical: 8,
                          ),
                          leading: const Icon(Icons.code),
                          title: Text(snippet.name),
                          subtitle: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                snippet.command,
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  fontFamily: 'monospace',
                                  fontSize: 12.5,
                                  color: context.tokens.textMuted,
                                ),
                              ),
                              if (snippet.description.isNotEmpty)
                                Text(
                                  snippet.description,
                                  maxLines: 2,
                                  overflow: TextOverflow.ellipsis,
                                ),
                              if (snippet.tags.isNotEmpty ||
                                  snippet.teamName != null) ...[
                                const SizedBox(height: 6),
                                Wrap(
                                  spacing: 6,
                                  children: [
                                    if (snippet.teamName != null)
                                      Chip(
                                        visualDensity: VisualDensity.compact,
                                        avatar: const Icon(
                                          Icons.group_outlined,
                                          size: 15,
                                        ),
                                        label: Text(snippet.teamName!),
                                      ),
                                    for (final tag in snippet.tags)
                                      Chip(
                                        visualDensity: VisualDensity.compact,
                                        label: Text(tag),
                                      ),
                                  ],
                                ),
                              ],
                            ],
                          ),
                          trailing: const Icon(Icons.play_arrow),
                          onTap: () => showSnippetRunSheet(
                            context,
                            state: state,
                            snippet: snippet,
                          ),
                        ),
                      );
                    },
                  ),
                ),
        ),
      ],
    );
  }
}

class _SettingsTab extends StatelessWidget {
  const _SettingsTab({required this.state});
  final AppState state;

  @override
  Widget build(BuildContext context) {
    final session = state.session;
    final data = state.data;
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 24),
      children: [
        Card(
          child: Column(
            children: [
              ListTile(
                leading: const Icon(Icons.cloud_outlined),
                title: const Text('Sync server'),
                subtitle: Text(session?.serverUrl ?? ''),
              ),
              ListTile(
                leading: const Icon(Icons.mail_outline),
                title: const Text('Account'),
                subtitle: Text(session?.email ?? ''),
              ),
              ListTile(
                leading: const Icon(Icons.lock_outline),
                title: const Text('Vault'),
                subtitle: Text(
                  '${data?.meta?.name ?? 'Personal vault'} · '
                  '${state.allHosts.length} hosts · '
                  '${state.allSnippets.length} snippets'
                  '${state.fromCacheOnly ? ' · offline cache' : ''}',
                ),
              ),
              if (data != null && data.undecryptable > 0)
                ListTile(
                  leading: Icon(
                    Icons.warning_amber_rounded,
                    color: context.tokens.warning,
                  ),
                  title: Text(
                    '${data.undecryptable} record(s) could not be decrypted',
                  ),
                  subtitle: const Text(
                    'They are skipped on mobile; check them on desktop.',
                  ),
                ),
            ],
          ),
        ),
        const SizedBox(height: 16),
        Card(
          child: Column(
            children: [
              ListTile(
                leading: const Icon(Icons.devices_outlined),
                title: const Text('Devices'),
                subtitle: const Text('See and revoke devices on this account'),
                trailing: const Icon(Icons.chevron_right),
                onTap: () => _showDevices(context),
              ),
              ListTile(
                leading: const Icon(Icons.sync),
                title: const Text('Sync now'),
                subtitle: const Text('Pull the latest encrypted records'),
                onTap: state.busy ? null : state.refresh,
              ),
              ListTile(
                leading: const Icon(Icons.lock_outline),
                title: const Text('Lock vault'),
                subtitle: const Text(
                  'Drop the vault key and decrypted data from memory',
                ),
                onTap: state.lock,
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),
        Card(
          child: ListTile(
            leading: Icon(Icons.logout, color: context.tokens.danger),
            title: Text(
              'Sign out',
              style: TextStyle(color: context.tokens.danger),
            ),
            subtitle: const Text(
              'Remove the session and cached ciphertext from this phone',
            ),
            onTap: () async {
              final ok = await showConfirmDialog(
                context,
                title: 'Sign out?',
                body:
                    'The session, wrapped key and cached ciphertext '
                    'are removed from this phone. Your vault stays on '
                    'the server and other devices.',
                confirmLabel: 'Sign out',
                destructive: true,
              );
              if (ok) await state.signOut();
            },
          ),
        ),
        const SizedBox(height: 20),
        Text(
          'Veyhost Mobile 0.1.0 — companion app. Records are decrypted '
          'on this phone only; the sync server stores ciphertext. '
          'Editing hosts, identities and snippets stays on desktop in '
          'this stage.',
          textAlign: TextAlign.center,
          style: TextStyle(color: context.tokens.textMuted, fontSize: 12.5),
        ),
      ],
    );
  }

  void _showDevices(BuildContext context) {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (sheetContext) => SafeArea(
        child: FutureBuilder<List<DeviceInfo>>(
          future: state.repository.listDevices(),
          builder: (context, snapshot) {
            if (snapshot.connectionState != ConnectionState.done) {
              return const Padding(
                padding: EdgeInsets.all(32),
                child: Center(child: CircularProgressIndicator()),
              );
            }
            if (snapshot.hasError) {
              return Padding(
                padding: const EdgeInsets.all(24),
                child: Text('Could not load devices: ${snapshot.error}'),
              );
            }
            final devices = snapshot.data ?? const [];
            return ListView(
              shrinkWrap: true,
              children: [
                const ListTile(title: Text('Devices')),
                for (final device in devices)
                  ListTile(
                    leading: Icon(
                      device.deviceId == state.session?.deviceId
                          ? Icons.phone_iphone
                          : Icons.devices_other_outlined,
                    ),
                    title: Text(
                      '${device.name}${device.deviceId == state.session?.deviceId ? ' (this phone)' : ''}',
                    ),
                    subtitle: Text(
                      device.revoked
                          ? 'Revoked'
                          : device.lastSeenAt == null
                          ? 'Never seen'
                          : 'Last seen ${device.lastSeenAt!.toLocal()}',
                    ),
                    trailing:
                        device.revoked ||
                            device.deviceId == state.session?.deviceId
                        ? null
                        : TextButton(
                            child: const Text('Revoke'),
                            onPressed: () async {
                              final ok = await showConfirmDialog(
                                sheetContext,
                                title: 'Revoke ${device.name}?',
                                body:
                                    'Its sessions are deleted and it can '
                                    'no longer sync. Its local vault copy '
                                    'is not erased remotely.',
                                confirmLabel: 'Revoke',
                                destructive: true,
                              );
                              if (!ok) return;
                              try {
                                await state.repository.revokeDevice(
                                  device.deviceId,
                                );
                                if (sheetContext.mounted) {
                                  Navigator.pop(sheetContext);
                                }
                              } catch (e) {
                                if (sheetContext.mounted) {
                                  ScaffoldMessenger.of(
                                    sheetContext,
                                  ).showSnackBar(SnackBar(content: Text('$e')));
                                }
                              }
                            },
                          ),
                  ),
                const SizedBox(height: 12),
              ],
            );
          },
        ),
      ),
    );
  }
}
