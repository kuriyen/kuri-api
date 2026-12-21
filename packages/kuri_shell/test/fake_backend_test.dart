import 'dart:async';
import 'dart:typed_data';

import 'package:kuri_shell/kuri_shell.dart';
import 'package:test/test.dart';

void main() {
  group('values', () {
    test('JSON shapes pass', () {
      checkValue({
        'a': [1, 2.5, 'x', true, null, maxSafeInteger],
        'b': {'c': -maxSafeInteger},
      });
    });

    test('an integer past 2^53 is a bad answer, not rounded', () {
      expect(
        () => checkValue({'n': maxSafeInteger + 1}),
        throwsA(
          isA<BackendError>().having((e) => e.code, 'code', 'bad_answer'),
        ),
      );
    });

    test('bytes and other types are bad answers', () {
      for (final bad in [
        DateTime(2026),
        {1: 'x'},
        Object(),
        {'file': Uint8List(3)},
        double.nan,
        [double.infinity],
        {'n': double.negativeInfinity},
      ]) {
        expect(() => checkValue(bad), throwsA(isA<BackendError>()));
      }
    });
  });

  group('streams', () {
    test('open says ready first, then the events', () async {
      final b = FakeBackend();
      final seen = <String>[];
      final sub = b.open('chat/1', 'events').listen((e) => seen.add(e.kind));
      await pumpEventQueue();
      b.emit('chat/1', 'events', 'received', {'id': 'thr_1'});
      await pumpEventQueue();
      expect(seen, ['ready', 'received']);
      await sub.cancel();
    });

    test('from a resume, replays what came after it', () async {
      final b = FakeBackend();
      final first = <Event>[];
      final sub = b.open('chat/1', 'events').listen(first.add);
      await pumpEventQueue();
      b.emit('chat/1', 'events', 'a');
      b.emit('chat/1', 'events', 'b');
      await pumpEventQueue();
      await sub.cancel();
      final again = await b
          .open('chat/1', 'events', from: first[1].resume)
          .take(2)
          .map((e) => e.kind)
          .toList();
      expect(again, ['ready', 'b']);
    });

    test('a resume too old ends with resume_expired', () async {
      final b = FakeBackend();
      b.emit('chat/1', 'events', 'a');
      b.emit('chat/1', 'events', 'b');
      b.forget();
      // 'b' came after it and is gone.
      await expectLater(
        b.open('chat/1', 'events', from: '1'),
        emitsError(
          isA<BackendError>().having((e) => e.code, 'code', 'resume_expired'),
        ),
      );
    });
  });

  group('resuming', () {
    test('each stream resumes on its own', () async {
      final b = FakeBackend();
      b.emit('chat/1', 'other', 'not mine');
      b.emit('chat/1', 'events', 'mine');
      b.emit('chat/1', 'other', 'not mine either');
      b.emit('chat/1', 'events', 'mine too');
      final again = await b
          .open('chat/1', 'events', from: '0')
          .take(3)
          .map((e) => e.kind)
          .toList();
      expect(again, ['ready', 'mine', 'mine too']);
    });

    test('a ready point given before any event is good', () async {
      final b = FakeBackend();
      final ready = await b.open('chat/1', 'events').first;
      final again = await b.open('chat/1', 'events', from: ready.resume).first;
      expect(again.kind, 'ready');
    });

    test('a resume nothing gave is too old', () async {
      final b = FakeBackend();
      for (final from in ['5', 'x', '0x0', '+0', ' 0 ', '00']) {
        await expectLater(
          b.open('chat/1', 'events', from: from),
          emitsError(
            isA<BackendError>().having((e) => e.code, 'code', 'resume_expired'),
          ),
        );
      }
    });
  });

  group('downloads', () {
    test('a file served comes down whole, with its type', () async {
      final b = FakeBackend();
      final data = List.generate(10, (i) => i);
      b.serve('drive/1', 'f_1', data, type: 'text/plain');
      final d = b.download('drive/1', 'f_1');
      expect(d.length, 10);
      expect(d.type, 'text/plain');
      expect(await d.bytes.expand((c) => c).toList(), data);
    });

    test('a download cancelled ends with cancelled', () async {
      final b = FakeBackend();
      b.serve('drive/1', 'f_1', List.filled(10, 0));
      final d = b.download('drive/1', 'f_1');
      final got = <int>[];
      final done = Completer<Object>();
      d.bytes.listen((c) {
        got.addAll(c);
        d.cancel();
      }, onError: (Object e) => done.complete(e));
      final e = await done.future;
      expect(e, isA<BackendError>().having((e) => e.code, 'code', 'cancelled'));
      expect(got, hasLength(4));
    });

    test('a download sends nothing while paused', () async {
      final b = FakeBackend();
      b.serve('drive/1', 'f_1', List.filled(10, 0));
      final d = b.download('drive/1', 'f_1');
      final got = <int>[];
      Object? error;
      try {
        await for (final chunk in d.bytes) {
          got.addAll(chunk);
          await Future<void>.delayed(const Duration(milliseconds: 1));
          d.cancel();
        }
      } on BackendError catch (e) {
        error = e;
      }
      expect(got, hasLength(4));
      expect(
        error,
        isA<BackendError>().having((e) => e.code, 'code', 'cancelled'),
      );
    });

    test('a download cancelled leaves no timer behind', () async {
      final timers = <Timer>[];
      await runZoned(
        () async {
          final b = FakeBackend();
          b.serve('drive/1', 'f_1', List.filled(64, 1));
          final d = b.download('drive/1', 'f_1');
          final sub = d.bytes.listen((_) {});
          await sub.cancel();
        },
        zoneSpecification: ZoneSpecification(
          createTimer: (self, parent, zone, duration, f) {
            final t = parent.createTimer(zone, duration, f);
            timers.add(t);
            return t;
          },
        ),
      );
      expect(timers.where((t) => t.isActive), isEmpty);
    });

    test('a download paused or cancelled mid-way leaves no timer', () async {
      for (final stop in ['pause', 'cancel']) {
        final timers = <Timer>[];
        await runZoned(
          () async {
            final b = FakeBackend();
            b.serve('drive/1', 'f_1', List.filled(64, 1));
            final d = b.download('drive/1', 'f_1');
            final got = Completer<void>();
            late final StreamSubscription<List<int>> sub;
            sub = d.bytes.listen((_) {
              if (got.isCompleted) return;
              stop == 'pause' ? sub.pause() : sub.cancel();
              got.complete();
            });
            await got.future;
            expect(timers.where((t) => t.isActive), isEmpty, reason: stop);
            await sub.cancel();
          },
          zoneSpecification: ZoneSpecification(
            createTimer: (self, parent, zone, duration, f) {
              final t = parent.createTimer(zone, duration, f);
              timers.add(t);
              return t;
            },
          ),
        );
      }
    });

    test('a download is one stream, listened to once', () async {
      final b = FakeBackend();
      b.serve('drive/1', 'f_1', List.filled(10, 1));
      final d = b.download('drive/1', 'f_1');
      expect(identical(d.bytes, d.bytes), isTrue);
      final first = d.bytes.listen((_) {});
      expect(() => d.bytes.listen((_) {}), throwsStateError);
      await first.cancel();
    });

    test('cancelling a download and its subscription raises nothing', () async {
      final b = FakeBackend();
      b.serve('drive/1', 'f_1', List.filled(64, 1));
      final d = b.download('drive/1', 'f_1');
      final sub = d.bytes.listen((_) {});
      await Future<void>.delayed(Duration.zero);
      d.cancel();
      await sub.cancel();
    });

    test('an empty download cancelled ends with cancelled', () async {
      final b = FakeBackend();
      b.serve('drive/1', 'empty', const []);
      final d = b.download('drive/1', 'empty')..cancel();
      await expectLater(
        d.bytes,
        emitsError(
          isA<BackendError>().having((e) => e.code, 'code', 'cancelled'),
        ),
      );
      final whole = b.download('drive/1', 'empty');
      expect(await whole.bytes.toList(), isEmpty);
    });

    test('a file not served is not found', () {
      expect(
        () => FakeBackend().download('drive/1', 'f_9'),
        throwsA(isA<BackendError>().having((e) => e.code, 'code', 'not_found')),
      );
    });
  });

  test('an upload reports progress and can be cancelled', () async {
    final b = FakeBackend();
    final chunks = StreamController<List<int>>();
    final t = b.upload(
      'chat/1',
      'upload',
      chunks.stream,
      name: 'a.txt',
      type: 'text/plain',
      length: 6,
    );
    final sent = <int>[];
    t.progress.listen(sent.add);
    chunks.add([1, 2, 3]);
    await pumpEventQueue();
    t.cancel();
    await expectLater(
      t.done,
      throwsA(isA<BackendError>().having((e) => e.code, 'code', 'cancelled')),
    );
    expect(sent, [3]);
  });

  test('who changes: now first, another dot, then nobody', () async {
    final who = FakeWho(const Dot(id: 'dot_1', name: '王芳'));
    final seen = <String?>[];
    who.changes.listen((d) => seen.add(d?.id));
    // Signed in again as someone else at once: not missed.
    who.sign(const Dot(id: 'dot_2', name: '李军'));
    who.sign(null);
    await pumpEventQueue();
    expect(seen, ['dot_1', 'dot_2', null]);
    await who.dispose();
  });

  test('an upload answers what its method answers', () async {
    final b = FakeBackend();
    final t = b.upload(
      'chat/1',
      'upload',
      Stream.value([1, 2, 3]),
      name: 'a.txt',
      type: 'text/plain',
      length: 3,
    );
    expect(await t.done, {'id': 'att_1', 'name': 'a.txt', 'size': 3});
  });

  test('an upload with a value no contract takes is refused', () {
    final b = FakeBackend();
    expect(
      () => b.upload(
        'chat/1',
        'upload',
        const Stream.empty(),
        name: 'a',
        type: 'x',
        length: 0,
        args: {'n': 1 << 60},
      ),
      throwsA(isA<BackendError>()),
    );
  });
}
