import 'package:flutter/material.dart';

import 'app_state.dart';
import 'data/session_store.dart';
import 'data/vault_repository.dart';
import 'features/auth_screens.dart';
import 'features/home_screen.dart';
import 'theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  final state = AppState(VaultRepository(store: SecureSessionStore()));
  runApp(VeyhostApp(state: state));
}

class VeyhostApp extends StatefulWidget {
  const VeyhostApp({super.key, required this.state});
  final AppState state;
  @override
  State<VeyhostApp> createState() => _VeyhostAppState();
}

class _VeyhostAppState extends State<VeyhostApp> with WidgetsBindingObserver {
  DateTime? _backgroundedAt;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    widget.state.init();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState lifecycle) {
    final state = widget.state;
    if (lifecycle == AppLifecycleState.paused ||
        lifecycle == AppLifecycleState.hidden) {
      _backgroundedAt ??= DateTime.now();
    } else if (lifecycle == AppLifecycleState.resumed) {
      final since = _backgroundedAt;
      _backgroundedAt = null;
      if (since != null && state.phase == AppPhase.unlocked) {
        // Honor the vault's synced auto-lock setting; default 5 min.
        final minutes = state.data?.autoLockMinutes ?? 5;
        if (minutes > 0 &&
            DateTime.now().difference(since) > Duration(minutes: minutes)) {
          state.lock();
        }
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Veyhost',
      debugShowCheckedModeBanner: false,
      theme: veyhostTheme(Brightness.light),
      darkTheme: veyhostTheme(Brightness.dark),
      themeMode: ThemeMode.system,
      home: ListenableBuilder(
        listenable: widget.state,
        builder: (context, _) => switch (widget.state.phase) {
          AppPhase.loading => const Scaffold(
            body: Center(child: CircularProgressIndicator()),
          ),
          AppPhase.signedOut => LoginScreen(state: widget.state),
          AppPhase.locked => UnlockScreen(state: widget.state),
          AppPhase.unlocked => HomeScreen(state: widget.state),
        },
      ),
    );
  }
}
