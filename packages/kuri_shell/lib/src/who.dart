/// A dot: an account, a person's or an agent's. Chat draws lines between
/// dots. Anything grouped over them, such as an organisation, is another
/// layer's, not carried here.
final class Dot {
  const Dot({
    required this.id,
    required this.name,
    this.kind = DotKind.person,
    this.agentOf,
  });

  /// The id the backend's contracts use for it, handed to [Backend] as it
  /// is. Opaque: never parsed, never shown.
  final String id;
  final String name;
  final DotKind kind;

  /// For an agent, the id of the dot it acts for.
  final String? agentOf;

  /// Equal in every field: whether it is the same dot is [id]'s to say.
  @override
  bool operator ==(Object other) =>
      other is Dot &&
      other.id == id &&
      other.name == name &&
      other.kind == kind &&
      other.agentOf == agentOf;

  @override
  int get hashCode => Object.hash(id, name, kind, agentOf);
}

enum DotKind { person, agent }

/// Who is signed in, and what they may do.
abstract interface class Who {
  /// Who is signed in now, or null when nobody is.
  Dot? get me;

  /// [me] now, as soon as it is listened to, then each time it changes: a
  /// different dot when another account is chosen, null when signed out.
  /// The first value closes the gap between reading [me] and listening.
  /// Never an error; done only when the
  /// shell is disposed.
  ///
  /// A package that sees a different id, or null, drops everything it
  /// holds for the one before, and every answer still on its way to them.
  /// Only the id counts: a dot renamed is the same dot,
  /// and nothing is dropped. Each package tests this.
  Stream<Dot?> get changes;

  /// Whether [me] may do [action] (`chat.send`), on [on] if given.
  bool may(String action, {String? on});

  /// Dots [me] can reach whose name or address matches [query], a page at
  /// a time.
  Future<({List<Dot> dots, String? next})> reachable(
    String query, {
    String? cursor,
  });
}
