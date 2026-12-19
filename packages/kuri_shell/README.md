# kuri_shell

What a business package (mail, chat, a drive) asks of the shell it is
mounted in, as two Dart interfaces:

- `Who`: who is signed in now, what they may do, and each change of either.
- `Backend`: how to reach the package's service, by contract and method.
  Calls and streams carry JSON-shaped values only; files go by `upload` and
  `download`.

The shell implements both and picks the transport; a package only uses them.
`FakeBackend` and `FakeWho` stand in for a shell in a package's tests.

It depends on nothing but the Dart SDK, so it is used alike from Flutter and
from plain Dart.

```sh
dart pub get
dart analyze --fatal-infos
dart test
```

Licensed, as the rest of this repository, under either of MIT or Apache-2.0,
at your option.
