/// Pure Dart Argon2id version 1.3, with PHC password hashes and byte-oriented
/// key derivation.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:argon2id/src/argon2id_core.dart';
import 'package:argon2id/src/phc.dart';

/// Argon2id password hashing and key derivation (RFC 9106).
///
/// Computation is synchronous. The `parallelism` argument on each operation
/// selects the number of algorithmic lanes, which are processed sequentially.
abstract final class Argon2id {
  const Argon2id._();

  static const _memory = 19 * 1024;
  static const _iterations = 2;
  static const _lanes = 1;
  static const _length = 32;

  /// Hashes the UTF-8 encoding of [password] and returns a PHC string.
  ///
  /// Omitting [salt] generates 16 bytes with [Random.secure]. [memoryKiB] is
  /// the total memory cost, [iterations] the number of passes, [parallelism]
  /// the number of lanes, and [hashLength] the tag length in bytes.
  /// Supply the same [secret] and [associatedData] when verifying.
  static String hashPassword(
    String password, {
    Uint8List? salt,
    Uint8List? secret,
    Uint8List? associatedData,
    int memoryKiB = _memory,
    int iterations = _iterations,
    int parallelism = _lanes,
    int hashLength = _length,
  }) {
    final actualSalt = salt ?? _generateSalt();
    final tag = deriveKey(
      utf8.encode(password),
      salt: actualSalt,
      secret: secret,
      associatedData: associatedData,
      memoryKiB: memoryKiB,
      iterations: iterations,
      parallelism: parallelism,
      hashLength: hashLength,
    );
    return PhcHash(
      memoryKiB,
      iterations,
      parallelism,
      actualSalt,
      tag,
    ).encode();
  }

  /// Derives [hashLength] bytes from the exact input bytes and explicit [salt].
  ///
  /// Throws [RangeError] for invalid costs, a salt shorter than 8 bytes, or a
  /// tag shorter than 4 bytes. [memoryKiB] must be at least 8 × [parallelism].
  static Uint8List deriveKey(
    Uint8List password, {
    required Uint8List salt,
    Uint8List? secret,
    Uint8List? associatedData,
    int memoryKiB = _memory,
    int iterations = _iterations,
    int parallelism = _lanes,
    int hashLength = _length,
  }) => deriveArgon2id(
    password,
    salt,
    secret,
    associatedData,
    memoryKiB,
    iterations,
    parallelism,
    hashLength,
  );

  /// Verifies [password] using the parameters in [encoded].
  ///
  /// Returns false for a mismatch. Throws [FormatException] for malformed or
  /// unsupported hashes and hashes exceeding the caller's resource limits.
  /// Raise the limits explicitly to verify larger trusted profiles.
  static bool verifyPassword(
    String password,
    String encoded, {
    Uint8List? secret,
    Uint8List? associatedData,
    int maxMemoryKiB = 256 * 1024,
    int maxIterations = 10,
    int maxParallelism = 16,
    int maxEncodedLength = 4096,
  }) {
    final hash = PhcHash.parse(encoded, maxEncodedLength);
    if (hash.memoryKiB > maxMemoryKiB ||
        hash.iterations > maxIterations ||
        hash.parallelism > maxParallelism) {
      throw const FormatException('Argon2id costs exceed verification limits');
    }
    final actual = deriveKey(
      utf8.encode(password),
      salt: hash.salt,
      memoryKiB: hash.memoryKiB,
      iterations: hash.iterations,
      parallelism: hash.parallelism,
      hashLength: hash.tag.length,
      secret: secret,
      associatedData: associatedData,
    );
    var difference = 0;
    for (var i = 0; i < actual.length; i++) {
      difference |= actual[i] ^ hash.tag[i];
    }
    return difference == 0;
  }

  /// Whether the stored costs or tag length differ from the desired profile.
  /// Use after successful verification. Throws [FormatException] for invalid PHC.
  static bool needsRehash(
    String encoded, {
    int memoryKiB = _memory,
    int iterations = _iterations,
    int parallelism = _lanes,
    int hashLength = _length,
    int maxEncodedLength = 4096,
  }) {
    final error = parameterError(
      memoryKiB,
      iterations,
      parallelism,
      hashLength,
    );
    if (error != null) throw error;
    final hash = PhcHash.parse(encoded, maxEncodedLength);
    return hash.memoryKiB != memoryKiB ||
        hash.iterations != iterations ||
        hash.parallelism != parallelism ||
        hash.tag.length != hashLength;
  }

  static Uint8List _generateSalt() {
    final source = Random.secure();
    return Uint8List.fromList(List.generate(16, (_) => source.nextInt(256)));
  }
}
