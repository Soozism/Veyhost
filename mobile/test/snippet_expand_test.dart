// Mirrors the Rust snippet grammar tests in veyhost-core / veyhost-ops.
import 'package:flutter_test/flutter_test.dart';
import 'package:veyhost_mobile/data/snippet_expand.dart';

void main() {
  test('variables extracted once in order with defaults', () {
    final vars = extractSnippetVariables(
      'systemctl restart {{service}} && journalctl -u {{ service }} -n {{lines=100}}',
    );
    expect(vars.map((v) => v.name), ['service', 'lines']);
    expect(vars[0].defaultValue, isNull);
    expect(vars[1].defaultValue, '100');
  });

  test('default may contain = and spaces; later default fills bare use', () {
    final vars = extractSnippetVariables(
      'echo {{msg=hello = world}} {{port}} {{ port = 22 }}',
    );
    expect(vars[0].defaultValue, 'hello = world');
    expect(vars[1].defaultValue, '22');
  });

  test('malformed placeholders are errors', () {
    for (final bad in [
      'echo {{}}',
      'echo {{1port}}',
      'echo {{port}',
      'echo {{po rt}}',
      'echo {{port;rm}}',
      'echo {{port=22}} {{port=23}}',
    ]) {
      expect(
        () => extractSnippetVariables(bad),
        throwsA(isA<SnippetException>()),
        reason: bad,
      );
    }
  });

  test('expand substitutes values and defaults verbatim', () {
    expect(
      expandSnippet('systemctl restart {{service}} -n {{lines=100}}', {
        'service': 'nginx php-fpm',
      }),
      'systemctl restart nginx php-fpm -n 100',
    );
    expect(expandSnippet('echo {a,b} \$HOME', const {}), 'echo {a,b} \$HOME');
  });

  test('expand reports every missing variable', () {
    expect(
      () => expandSnippet('echo {{a}} {{b}} {{c=1}}', const {}),
      throwsA(predicate((e) => '$e'.contains('a') && '$e'.contains('b'))),
    );
  });

  test('builtins resolve per host', () {
    final builtins = snippetBuiltins(
      hostName: 'web',
      hostname: '10.0.0.1',
      port: 2222,
      user: 'deploy',
      now: DateTime(2026, 12, 28, 9, 5, 3),
    );
    expect(
      expandSnippet(
        'echo {{host}} {{hostname}}:{{port}} {{user}} {{date}} {{time}}',
        builtins,
      ),
      'echo web 10.0.0.1:2222 deploy 2026-12-28 09:05:03',
    );
  });
}
