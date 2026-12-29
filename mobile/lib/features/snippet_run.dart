import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../app_state.dart';
import '../data/models.dart';
import '../data/snippet_expand.dart';
import '../data/ssh_service.dart';
import '../theme.dart';
import 'dialogs.dart';

/// Run a snippet on one host over an exec channel: pick host, fill
/// variables (built-ins resolve per host), preview the exact expanded
/// command, then run and show exit code + stdout/stderr.
Future<void> showSnippetRunSheet(
  BuildContext context, {
  required AppState state,
  required Snippet snippet,
  Host? initialHost,
}) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    builder: (context) => _SnippetRunSheet(
      state: state,
      snippet: snippet,
      initialHost: initialHost,
    ),
  );
}

class _SnippetRunSheet extends StatefulWidget {
  const _SnippetRunSheet({
    required this.state,
    required this.snippet,
    this.initialHost,
  });
  final AppState state;
  final Snippet snippet;
  final Host? initialHost;
  @override
  State<_SnippetRunSheet> createState() => _SnippetRunSheetState();
}

class _SnippetRunSheetState extends State<_SnippetRunSheet> {
  Host? _host;
  final _controllers = <String, TextEditingController>{};
  List<SnippetVariable> _variables = const [];
  String? _parseError;
  bool _running = false;
  ExecResult? _result;
  String? _runError;

  @override
  void initState() {
    super.initState();
    _host =
        widget.initialHost ??
        (widget.state.allHosts.isNotEmpty ? widget.state.allHosts.first : null);
    try {
      _variables = extractSnippetVariables(
        widget.snippet.command,
      ).where((v) => !snippetBuiltinNames.contains(v.name)).toList();
      for (final v in _variables) {
        _controllers[v.name] = TextEditingController(
          text: v.defaultValue ?? '',
        );
      }
    } on SnippetException catch (e) {
      _parseError = e.message;
    }
  }

  @override
  void dispose() {
    for (final c in _controllers.values) {
      c.dispose();
    }
    super.dispose();
  }

  String? get _expanded {
    if (_parseError != null) return null;
    final host = _host;
    final identity = host == null ? null : widget.state.identityFor(host);
    final values = <String, String>{
      for (final e in _controllers.entries)
        if (e.value.text.isNotEmpty) e.key: e.value.text,
      ...snippetBuiltins(
        hostName: host?.name,
        hostname: host?.hostname,
        port: host?.port,
        user: identity?.username ?? host?.username,
      ),
    };
    try {
      return expandSnippet(widget.snippet.command, values);
    } on SnippetException {
      return null;
    }
  }

  bool get _missingValues => _variables.any(
    (v) => _controllers[v.name]!.text.isEmpty && v.defaultValue == null,
  );

  Future<void> _run() async {
    final host = _host;
    final command = _expanded;
    if (host == null || command == null) return;
    setState(() {
      _running = true;
      _result = null;
      _runError = null;
    });
    final service = widget.state.sshService(
      askHostKey: (d) =>
          mounted ? showHostKeyDialog(context, d) : Future.value(false),
      askCredentials: (h, s) =>
          mounted ? showCredentialDialog(context, h, s) : Future.value(null),
    );
    SshConnection? connection;
    try {
      connection = await service.connect(host);
      final result = await connection.exec(command);
      if (mounted) setState(() => _result = result);
    } catch (e) {
      if (mounted) setState(() => _runError = '$e');
    } finally {
      connection?.close();
      if (mounted) setState(() => _running = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final tokens = context.tokens;
    final hosts = widget.state.allHosts;
    final expanded = _expanded;
    return Padding(
      padding: EdgeInsets.only(
        left: 20,
        right: 20,
        top: 20,
        bottom: MediaQuery.viewInsetsOf(context).bottom + 20,
      ),
      child: SingleChildScrollView(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              'Run “${widget.snippet.name}”',
              style: Theme.of(context).textTheme.titleLarge,
            ),
            if (widget.snippet.description.isNotEmpty) ...[
              const SizedBox(height: 4),
              Text(
                widget.snippet.description,
                style: TextStyle(color: tokens.textMuted),
              ),
            ],
            const SizedBox(height: 16),
            if (hosts.isEmpty)
              const Text('No hosts in the vault to run this on.')
            else
              DropdownButtonFormField<Host>(
                initialValue: _host,
                decoration: const InputDecoration(labelText: 'Host'),
                items: [
                  for (final h in hosts)
                    DropdownMenuItem(
                      value: h,
                      child: Text(
                        '${h.name} (${h.address})${h.isTeam ? ' · ${h.teamName}' : ''}',
                      ),
                    ),
                ],
                onChanged: _running ? null : (h) => setState(() => _host = h),
              ),
            for (final v in _variables) ...[
              const SizedBox(height: 12),
              TextField(
                controller: _controllers[v.name],
                autocorrect: false,
                onChanged: (_) => setState(() {}),
                decoration: InputDecoration(
                  labelText: v.name,
                  hintText: v.defaultValue == null
                      ? 'Required'
                      : 'Default: ${v.defaultValue}',
                ),
              ),
            ],
            const SizedBox(height: 16),
            Text('Command', style: Theme.of(context).textTheme.labelLarge),
            const SizedBox(height: 6),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: tokens.inset,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: tokens.stroke),
              ),
              child: SelectableText(
                _parseError ?? expanded ?? widget.snippet.command,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
              ),
            ),
            if (_host?.readOnly == true) ...[
              const SizedBox(height: 10),
              Text(
                'This host is marked read-only in the vault. Running a '
                'snippet can still change it — the command above is '
                'exactly what will execute.',
                style: TextStyle(color: tokens.warning),
              ),
            ],
            const SizedBox(height: 16),
            FilledButton.icon(
              onPressed:
                  (_running ||
                      _host == null ||
                      expanded == null ||
                      _missingValues)
                  ? null
                  : _run,
              icon: _running
                  ? const SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.play_arrow),
              label: Text(_running ? 'Running…' : 'Run'),
            ),
            if (_runError != null) ...[
              const SizedBox(height: 16),
              Text(_runError!, style: TextStyle(color: tokens.danger)),
            ],
            if (_result != null) ...[
              const SizedBox(height: 16),
              _ResultView(result: _result!),
            ],
          ],
        ),
      ),
    );
  }
}

class _ResultView extends StatelessWidget {
  const _ResultView({required this.result});
  final ExecResult result;
  @override
  Widget build(BuildContext context) {
    final tokens = context.tokens;
    final ok = result.exitCode == 0 && !result.timedOut;
    Widget block(String label, String text) => Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            Text(label, style: Theme.of(context).textTheme.labelLarge),
            const Spacer(),
            IconButton(
              tooltip: 'Copy $label',
              icon: const Icon(Icons.copy, size: 18),
              onPressed: () => Clipboard.setData(ClipboardData(text: text)),
            ),
          ],
        ),
        Container(
          constraints: const BoxConstraints(maxHeight: 240),
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: tokens.inset,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: tokens.stroke),
          ),
          child: SingleChildScrollView(
            child: SelectableText(
              text.isEmpty ? '(empty)' : text,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5),
            ),
          ),
        ),
      ],
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            Icon(
              ok ? Icons.check_circle : Icons.error,
              color: ok ? tokens.success : tokens.danger,
            ),
            const SizedBox(width: 8),
            Text(
              result.timedOut
                  ? 'Timed out after 60s'
                  : 'Exit code ${result.exitCode ?? 'unknown'}',
            ),
          ],
        ),
        const SizedBox(height: 12),
        block('stdout', result.stdout),
        if (result.stderr.isNotEmpty) ...[
          const SizedBox(height: 12),
          block('stderr', result.stderr),
        ],
      ],
    );
  }
}
