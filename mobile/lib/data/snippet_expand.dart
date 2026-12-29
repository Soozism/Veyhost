// Snippet placeholder grammar + expansion, mirroring `veyhost-core`
// (`extract_snippet_variables`) and `veyhost-ops::snippets::expand`:
// `{{name}}` / `{{name=default}}`, names `[A-Za-z_][A-Za-z0-9_-]*`,
// no brace escaping, conflicting defaults are an error, and every
// missing variable is reported at once. Expansion is plain
// substitution (values are the user's own shell words, not escaped).

class SnippetVariable {
  const SnippetVariable(this.name, this.defaultValue);
  final String name;
  final String? defaultValue;
}

class SnippetException implements Exception {
  const SnippetException(this.message);
  final String message;
  @override
  String toString() => message;
}

final _validName = RegExp(r'^[A-Za-z_][A-Za-z0-9_-]*$');

List<SnippetVariable> extractSnippetVariables(String command) {
  final vars = <SnippetVariable>[];
  var rest = command;
  while (true) {
    final start = rest.indexOf('{{');
    if (start < 0) break;
    final after = rest.substring(start + 2);
    final end = after.indexOf('}}');
    if (end < 0) {
      throw SnippetException('Unclosed placeholder in "$command"');
    }
    final inner = after.substring(0, end).trim();
    final eq = inner.indexOf('=');
    final name = eq < 0 ? inner : inner.substring(0, eq).trim();
    final def = eq < 0 ? null : inner.substring(eq + 1).trim();
    if (!_validName.hasMatch(name)) {
      throw SnippetException(
        '{{$inner}} is not a valid variable (use letters, digits, _ or -, '
        'starting with a letter or _)',
      );
    }
    final i = vars.indexWhere((v) => v.name == name);
    if (i >= 0) {
      final existing = vars[i];
      if (existing.defaultValue != null &&
          def != null &&
          existing.defaultValue != def) {
        throw SnippetException('Variable $name has conflicting defaults');
      }
      if (existing.defaultValue == null && def != null) {
        vars[i] = SnippetVariable(name, def);
      }
    } else {
      vars.add(SnippetVariable(name, def));
    }
    rest = after.substring(end + 2);
  }
  return vars;
}

/// Substitute placeholders from [values], falling back to defaults.
/// Throws listing every variable with neither a value nor a default.
String expandSnippet(String command, Map<String, String> values) {
  final variables = extractSnippetVariables(command);
  final missing = [
    for (final v in variables)
      if (!values.containsKey(v.name) && v.defaultValue == null) v.name,
  ];
  if (missing.isNotEmpty) {
    throw SnippetException(
      'Missing values for snippet variables: ${missing.join(', ')}',
    );
  }
  final out = StringBuffer();
  var rest = command;
  while (true) {
    final start = rest.indexOf('{{');
    if (start < 0) {
      out.write(rest);
      break;
    }
    out.write(rest.substring(0, start));
    final after = rest.substring(start + 2);
    final end = after.indexOf('}}'); // validated above
    final inner = after.substring(0, end).trim();
    final eq = inner.indexOf('=');
    final name = eq < 0 ? inner : inner.substring(0, eq).trim();
    final siteDefault = eq < 0 ? null : inner.substring(eq + 1).trim();
    final declared = variables.firstWhere((v) => v.name == name).defaultValue;
    out.write(values[name] ?? siteDefault ?? declared ?? '');
    rest = after.substring(end + 2);
  }
  return out.toString();
}

/// Built-ins the desktop resolves per host (host/hostname/port/user/
/// date/time). They win over prompted values, like the desktop.
Map<String, String> snippetBuiltins({
  String? hostName,
  String? hostname,
  int? port,
  String? user,
  DateTime? now,
}) {
  final n = now ?? DateTime.now();
  String two(int v) => v.toString().padLeft(2, '0');
  return {
    'host': hostName ?? '<host name>',
    'hostname': hostname ?? '<hostname>',
    'port': port?.toString() ?? '<port>',
    'user': user ?? '<user>',
    'date': '${n.year}-${two(n.month)}-${two(n.day)}',
    'time': '${two(n.hour)}:${two(n.minute)}:${two(n.second)}',
  };
}

const snippetBuiltinNames = [
  'host',
  'hostname',
  'port',
  'user',
  'date',
  'time',
];
