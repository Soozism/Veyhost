import 'dart:async';
import 'dart:convert';

import 'package:dartssh2/dartssh2.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:xterm/xterm.dart';

import '../app_state.dart';
import '../data/models.dart';
import '../data/ssh_service.dart';
import 'dialogs.dart';

// One Dark terminal scheme, matching the desktop default
// (docs/themes.md): bg/text/muted/accent + ANSI 16 from theme.rs.
const _oneDark = TerminalTheme(
  cursor: Color(0xFF61AFEF),
  selection: Color(0xFF3E4451),
  foreground: Color(0xFFD7DAE0),
  background: Color(0xFF1C1C1C),
  black: Color(0xFF3A3A3A),
  red: Color(0xFFE06C75),
  green: Color(0xFF98C379),
  yellow: Color(0xFFE5C07B),
  blue: Color(0xFF61AFEF),
  magenta: Color(0xFFC678DD),
  cyan: Color(0xFF56B6C2),
  white: Color(0xFFD7DAE0),
  brightBlack: Color(0xFF5C6370),
  brightRed: Color(0xFFFF7B86),
  brightGreen: Color(0xFFB5E48C),
  brightYellow: Color(0xFFFFD479),
  brightBlue: Color(0xFF82B4FF),
  brightMagenta: Color(0xFFE39BFF),
  brightCyan: Color(0xFF7EE0E8),
  brightWhite: Color(0xFFFFFFFF),
  searchHitBackground: Color(0xFF61AFEF),
  searchHitBackgroundCurrent: Color(0xFFFFD479),
  searchHitForeground: Color(0xFF1C1C1C),
);

enum _ConnState { connecting, connected, closed, failed }

class TerminalScreen extends StatefulWidget {
  const TerminalScreen({super.key, required this.state, required this.host});
  final AppState state;
  final Host host;
  @override
  State<TerminalScreen> createState() => _TerminalScreenState();
}

class _TerminalScreenState extends State<TerminalScreen> {
  final _terminal = Terminal(maxLines: 10000);
  SshConnection? _connection;
  SSHSession? _session;
  _ConnState _connState = _ConnState.connecting;
  String? _error;
  bool _ctrlArmed = false;
  double _fontSize = 13;
  final _subs = <StreamSubscription<dynamic>>[];

  @override
  void initState() {
    super.initState();
    _terminal.write(
      'Connecting to ${widget.host.name} '
      '(${widget.host.address})…\r\n',
    );
    _connect();
  }

  Future<void> _connect() async {
    final service = widget.state.sshService(
      askHostKey: (decision) =>
          mounted ? showHostKeyDialog(context, decision) : Future.value(false),
      askCredentials: (host, suggested) => mounted
          ? showCredentialDialog(context, host, suggested)
          : Future.value(null),
    );
    try {
      final connection = await service.connect(widget.host);
      if (!mounted) {
        connection.close();
        return;
      }
      _connection = connection;
      final session = await connection.shell(
        width: _terminal.viewWidth,
        height: _terminal.viewHeight,
      );
      if (!mounted) {
        connection.close();
        return;
      }
      _session = session;
      _terminal.buffer.clear();
      _terminal.buffer.setCursor(0, 0);
      _terminal.onResize = (width, height, pixelWidth, pixelHeight) {
        session.resizeTerminal(width, height, pixelWidth, pixelHeight);
      };
      _terminal.onOutput = (data) {
        if (_ctrlArmed && data.length == 1) {
          final code = data.toLowerCase().codeUnitAt(0);
          if (code >= 0x61 && code <= 0x7a) {
            session.write(Uint8List.fromList([code - 0x60]));
            setState(() => _ctrlArmed = false);
            return;
          }
        }
        session.write(utf8.encode(data));
      };
      _subs.add(
        session.stdout
            .cast<List<int>>()
            .transform(const Utf8Decoder(allowMalformed: true))
            .listen(_terminal.write),
      );
      _subs.add(
        session.stderr
            .cast<List<int>>()
            .transform(const Utf8Decoder(allowMalformed: true))
            .listen(_terminal.write),
      );
      _subs.add(
        session.done.asStream().listen((_) {
          if (!mounted) return;
          _terminal.write('\r\n[connection closed]\r\n');
          setState(() => _connState = _ConnState.closed);
        }),
      );
      setState(() => _connState = _ConnState.connected);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _connState = _ConnState.failed;
        _error = '$e';
      });
      _terminal.write('\r\n$e\r\n');
    }
  }

  void _send(String data) => _session?.write(utf8.encode(data));

  @override
  void dispose() {
    for (final s in _subs) {
      s.cancel();
    }
    _connection?.close();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final host = widget.host;
    return Scaffold(
      backgroundColor: _oneDark.background,
      appBar: AppBar(
        backgroundColor: _oneDark.background,
        foregroundColor: _oneDark.foreground,
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(host.name, style: const TextStyle(fontSize: 16)),
            Text(switch (_connState) {
              _ConnState.connecting => 'Connecting…',
              _ConnState.connected => host.address,
              _ConnState.closed => 'Disconnected',
              _ConnState.failed => 'Connection failed',
            }, style: TextStyle(fontSize: 12, color: _oneDark.brightBlack)),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Smaller text',
            icon: const Icon(Icons.text_decrease),
            onPressed: () =>
                setState(() => _fontSize = (_fontSize - 1).clamp(9, 22)),
          ),
          IconButton(
            tooltip: 'Larger text',
            icon: const Icon(Icons.text_increase),
            onPressed: () =>
                setState(() => _fontSize = (_fontSize + 1).clamp(9, 22)),
          ),
          IconButton(
            tooltip: 'Paste',
            icon: const Icon(Icons.content_paste),
            onPressed: _connState == _ConnState.connected
                ? () async {
                    final data = await Clipboard.getData(Clipboard.kTextPlain);
                    if (data?.text != null) _terminal.paste(data!.text!);
                  }
                : null,
          ),
          if (_connState == _ConnState.connected)
            IconButton(
              tooltip: 'Disconnect',
              icon: const Icon(Icons.power_settings_new),
              onPressed: () {
                _connection?.close();
                setState(() => _connState = _ConnState.closed);
              },
            ),
        ],
      ),
      body: Column(
        children: [
          if (_connState == _ConnState.failed && _error != null)
            MaterialBanner(
              content: Text(_error!),
              actions: [
                TextButton(
                  onPressed: () {
                    setState(() {
                      _connState = _ConnState.connecting;
                      _error = null;
                    });
                    _terminal.write('Reconnecting…\r\n');
                    _connect();
                  },
                  child: const Text('Retry'),
                ),
                TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: const Text('Back'),
                ),
              ],
            ),
          Expanded(
            child: TerminalView(
              _terminal,
              theme: _oneDark,
              textStyle: TerminalStyle(fontSize: _fontSize),
              autofocus: true,
              backgroundOpacity: 1,
            ),
          ),
          _ExtraKeys(
            ctrlArmed: _ctrlArmed,
            onCtrl: () => setState(() => _ctrlArmed = !_ctrlArmed),
            onKey: _send,
          ),
        ],
      ),
    );
  }
}

/// Keys a phone keyboard lacks: Esc, Tab, Ctrl (one-shot modifier),
/// arrows and shell punctuation.
class _ExtraKeys extends StatelessWidget {
  const _ExtraKeys({
    required this.ctrlArmed,
    required this.onCtrl,
    required this.onKey,
  });
  final bool ctrlArmed;
  final VoidCallback onCtrl;
  final void Function(String data) onKey;

  @override
  Widget build(BuildContext context) {
    Widget key(String label, String data, {String? tooltip}) => Padding(
      padding: const EdgeInsets.symmetric(horizontal: 2),
      child: Tooltip(
        message: tooltip ?? label,
        child: OutlinedButton(
          style: OutlinedButton.styleFrom(
            minimumSize: const Size(44, 40),
            padding: const EdgeInsets.symmetric(horizontal: 8),
            foregroundColor: _oneDark.foreground,
            side: BorderSide(color: _oneDark.brightBlack),
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(8),
            ),
          ),
          onPressed: () => onKey(data),
          child: Text(label),
        ),
      ),
    );
    return Container(
      color: _oneDark.background,
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 6),
      child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        child: Row(
          children: [
            key('Esc', '\x1b'),
            key('Tab', '\t'),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 2),
              child: OutlinedButton(
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(44, 40),
                  padding: const EdgeInsets.symmetric(horizontal: 8),
                  foregroundColor: ctrlArmed
                      ? _oneDark.background
                      : _oneDark.foreground,
                  backgroundColor: ctrlArmed ? _oneDark.cursor : null,
                  side: BorderSide(color: _oneDark.brightBlack),
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(8),
                  ),
                ),
                onPressed: onCtrl,
                child: const Text('Ctrl'),
              ),
            ),
            key('←', '\x1b[D', tooltip: 'Left'),
            key('↑', '\x1b[A', tooltip: 'Up'),
            key('↓', '\x1b[B', tooltip: 'Down'),
            key('→', '\x1b[C', tooltip: 'Right'),
            key('Home', '\x1b[H'),
            key('End', '\x1b[F'),
            key('PgUp', '\x1b[5~'),
            key('PgDn', '\x1b[6~'),
            key('|', '|'),
            key('~', '~'),
            key('/', '/'),
            key('-', '-'),
            key('_', '_'),
          ],
        ),
      ),
    );
  }
}
