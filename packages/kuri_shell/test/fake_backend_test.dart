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
      b.forget();
      await expectLater(
        b.open('chat/1', 'events', from: '1'),
        emitsError(
          isA<BackendError>().having((e) => e.code, 'code', 'resume_expired'),
        ),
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
