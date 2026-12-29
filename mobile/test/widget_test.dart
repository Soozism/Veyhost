import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:veyhost_mobile/app_state.dart';
import 'package:veyhost_mobile/data/session_store.dart';
import 'package:veyhost_mobile/data/vault_repository.dart';
import 'package:veyhost_mobile/features/auth_screens.dart';
import 'package:veyhost_mobile/theme.dart';

void main() {
  testWidgets('login screen shows account vs master password distinction', (
    tester,
  ) async {
    final state = AppState(VaultRepository(store: MemorySessionStore()));
    await tester.pumpWidget(
      MaterialApp(
        theme: veyhostTheme(Brightness.dark),
        home: LoginScreen(state: state),
      ),
    );
    expect(find.text('Veyhost'), findsOneWidget);
    expect(find.text('Account password'), findsOneWidget);
    expect(find.textContaining('cannot decrypt'), findsOneWidget);
    expect(find.text('Sign in'), findsWidgets);
  });

  testWidgets('unlock screen asks for master password, offers recovery', (
    tester,
  ) async {
    final store = MemorySessionStore()
      ..session = const PersistedSession(
        serverUrl: 'https://sync.example.com',
        email: 'user@example.com',
        accountId: 'a1',
        token: 'tok',
        deviceId: 'd1',
        vaultId: 'v1',
      );
    final state = AppState(VaultRepository(store: store));
    await state.init();
    await tester.pumpWidget(
      MaterialApp(
        theme: veyhostTheme(Brightness.dark),
        home: UnlockScreen(state: state),
      ),
    );
    expect(find.text('Master password'), findsOneWidget);
    expect(find.textContaining('user@example.com'), findsOneWidget);
    await tester.tap(find.text('Use recovery key instead'));
    await tester.pump();
    expect(find.text('Recovery key'), findsOneWidget);
  });
}
