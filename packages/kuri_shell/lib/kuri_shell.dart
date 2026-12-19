/// The two things a business package asks of the shell it is mounted in:
/// [Who] is here, and how to reach the [Backend]. The shell (Kuri's app,
/// or any other) implements them; packages only use them.
library;

export 'src/backend.dart';
export 'src/fake_backend.dart';
export 'src/who.dart';
