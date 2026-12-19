import 'dart:async';
import 'dart:typed_data';

import 'backend.dart';
import 'who.dart';

/// The largest integer a value may carry: past it, Dart on the web loses
/// digits.
const maxSafeInteger = 9007199254740991;

/// Throws [BackendError] `bad_answer` unless [value] keeps the rules of
/// [Backend]: JSON-shaped, no bytes, integers within 2^53.
void checkValue(Object? value) {
  switch (value) {
    case null || bool() || String() || double():
      return;
    case int(:final abs) when abs() > maxSafeInteger:
      throw BackendError('bad_answer', message: 'integer past 2^53: $value');
    case int():
      return;
    // Bytes go by upload and download, never in a value.
    case TypedData():
      throw const BackendError('bad_answer', message: 'bytes in a value');
    case List():
      value.forEach(checkValue);
    case Map():
      for (final MapEntry(:key, value: v) in value.entries) {
        if (key is! String) {
          throw BackendError('bad_answer', message: 'map key $key');
        }
        checkValue(v);
      }
    default:
      throw BackendError('bad_answer', message: '${value.runtimeType}');
  }
}

/// A [Backend] for tests: each contract method answered by a handler, each
/// stream fed by [emit], every answer checked by [checkValue].
final class FakeBackend implements Backend {
  final Map<(String, String), Object? Function(Object? args)> _handlers = {};
  final Map<(String, String), List<StreamController<Event>>> _streams = {};
  final List<Event> _log = [];
  int _resume = 0;

  /// Calls made, as `contract method`.
  final List<String> calls = [];

  void on(
    String contract,
    String method,
    Object? Function(Object? args) answer,
  ) => _handlers[(contract, method)] = answer;

  @override
  Future<Object?> call(String contract, String method, [Object? args]) async {
    calls.add('$contract $method');
    checkValue(args);
    final handler = _handlers[(contract, method)];
    if (handler == null) throw const BackendError('not_found');
    final answer = handler(args);
    checkValue(answer);
    return answer;
  }

  @override
  Stream<Event> open(
    String contract,
    String method, {
    Object? args,
    String? from,
  }) {
    late final StreamController<Event> c;
    c = StreamController<Event>(
      onListen: () {
        if (from != null && !_log.any((e) => e.resume == from)) {
          c.addError(const BackendError('resume_expired'));
          c.close();
          return;
        }
        c.add(Event(resume: '$_resume', kind: 'ready'));
        final start = from == null
            ? _log.length
            : _log.indexWhere((e) => e.resume == from) + 1;
        _log.skip(start).forEach(c.add);
        (_streams[(contract, method)] ??= []).add(c);
      },
      onCancel: () => _streams[(contract, method)]?.remove(c),
    );
    return c.stream;
  }

  /// Sends [kind] with [data] to every open stream of the method.
  void emit(String contract, String method, String kind, [Object? data]) {
    checkValue(data);
    final e = Event(resume: '${++_resume}', kind: kind, data: data);
    _log.add(e);
    for (final c in [...?_streams[(contract, method)]]) {
      c.add(e);
    }
  }

  /// Forgets every event, as a service that cleared its log.
  void forget() => _log.clear();

  /// Breaks every open stream, as a dropped connection.
  void drop() {
    for (final list in _streams.values) {
      for (final c in [...list]) {
        c.addError(const BackendError('unavailable', offline: true));
        c.close();
      }
    }
  }

  @override
  Transfer upload(
    String contract,
    String method,
    Stream<List<int>> bytes, {
    required String name,
    required String type,
    required int length,
    Object? args,
  }) {
    checkValue(args);
    return _FakeTransfer(
      bytes,
      (sent) => {'id': 'att_${++_uploads}', 'name': name, 'size': sent},
    );
  }

  int _uploads = 0;

  @override
  Download download(String contract, String id) =>
      throw const BackendError('not_found');
}

final class _FakeTransfer implements Transfer {
  _FakeTransfer(Stream<List<int>> bytes, this._answer) {
    var sent = 0;
    _sub = bytes.listen(
      (chunk) => _progress.add(_sent = sent += chunk.length),
      onError: (Object e) => _finish(error: e),
      onDone: () => _finish(),
    );
  }

  final Object? Function(int sent) _answer;
  int _sent = 0;
  late final StreamSubscription<List<int>> _sub;
  final _progress = StreamController<int>.broadcast();
  final _done = Completer<Object?>();

  void _finish({Object? error}) {
    if (_done.isCompleted) return;
    error == null ? _done.complete(_answer(_sent)) : _done.completeError(error);
    _progress.close();
  }

  @override
  Stream<int> get progress => _progress.stream;

  @override
  Future<Object?> get done => _done.future;

  @override
  void cancel() {
    _sub.cancel();
    _finish(error: const BackendError('cancelled'));
  }
}

/// A [Who] for tests: [sign] changes who is here.
final class FakeWho implements Who {
  FakeWho([this._me]);

  Dot? _me;
  final _listeners = <StreamController<Dot?>>{};
  final Set<String> allowed = {};

  @override
  Dot? get me => _me;

  /// [me] as it is listened to, then each change: nothing can slip between
  /// the first value and the next.
  @override
  Stream<Dot?> get changes {
    late final StreamController<Dot?> c;
    c = StreamController<Dot?>(
      onListen: () {
        c.add(_me);
        _listeners.add(c);
      },
      onCancel: () => _listeners.remove(c),
    );
    return c.stream;
  }

  void sign(Dot? dot) {
    _me = dot;
    for (final c in [..._listeners]) {
      c.add(dot);
    }
  }

  @override
  bool may(String action, {String? on}) => allowed.contains(action);

  @override
  Future<({List<Dot> dots, String? next})> reachable(
    String query, {
    String? cursor,
  }) async => (dots: const <Dot>[], next: null);

  Future<void> dispose() async {
    for (final c in [..._listeners]) {
      await c.close();
    }
  }
}
