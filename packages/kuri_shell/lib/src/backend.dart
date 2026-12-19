import 'dart:async';

/// How a package reaches its service, by contract and method
/// (`chat/1`, `messages.list`). The shell picks the transport and the
/// encoding (JSON or CBOR); the package sees values.
///
/// Values are JSON-shaped only: Map with String keys, List, String, num,
/// bool, null. No bytes: those go by [upload] and [download].
/// Integers stay within 2^53, as Dart on the web holds them in a double: a
/// contract sends a larger number as a String, and an answer with a larger
/// integer fails with `bad_answer`, never rounded.
///
/// The shell never retries [call]: a create carries an idempotency key the
/// package makes, and the package retries with the same key. It
/// does reconnect [open].
abstract interface class Backend {
  Future<Object?> call(String contract, String method, [Object? args]);

  /// A stream of events. Its first event is `ready`, with the resume as of
  /// now; then `heartbeat`s keep idle proxies from closing it, and the
  /// contract's own events follow. Opened [from] a resume, it
  /// replays what came after; if that resume is too old, it ends with
  /// [BackendError] `resume_expired`, and the package reads everything
  /// again.
  Stream<Event> open(
    String contract,
    String method, {
    Object? args,
    String? from,
  });

  /// Sends a file to [method] of [contract], with [args] beside it as a
  /// call's. [Transfer.done] gives what the method answers, as [call]
  /// does: a message's attachment, a drive's file.
  Transfer upload(
    String contract,
    String method,
    Stream<List<int>> bytes, {
    required String name,
    required String type,
    required int length,
    Object? args,
  });

  Download download(String contract, String id);
}

/// One event of a stream. [resume] is opaque: given back as `from`, the
/// stream goes on after it. Streams resume each on their own.
final class Event {
  const Event({required this.resume, required this.kind, this.data});

  final String resume;

  /// `ready`, `heartbeat`, or the contract's own kind.
  final String kind;
  final Object? data;

  bool get isReady => kind == 'ready';
  bool get isHeartbeat => kind == 'heartbeat';
}

/// The one shape every refusal has (`{"code", "message", "request_id"}`).
final class BackendError implements Exception {
  const BackendError(
    this.code, {
    this.message,
    this.requestId,
    this.retryAfter,
    this.offline = false,
  });

  /// The contract's code: `not_found`, `rate_limited`, `resume_expired`,
  /// `bad_answer` (the answer broke the rules above), …
  final String code;
  final String? message;
  final String? requestId;

  /// How long the service asks to be left before it is asked again.
  final Duration? retryAfter;

  /// Never reached the backend.
  final bool offline;

  @override
  String toString() =>
      'BackendError($code${message == null ? '' : ': $message'})';
}

/// A file on its way up.
abstract interface class Transfer {
  /// Bytes sent so far.
  Stream<int> get progress;

  /// What the method answered; a [BackendError] if it failed, or, once
  /// cancelled, one whose code is `cancelled`.
  Future<Object?> get done;

  void cancel();
}

/// A file on its way down.
abstract interface class Download {
  int get length;
  String get type;
  Stream<List<int>> get bytes;
  void cancel();
}
