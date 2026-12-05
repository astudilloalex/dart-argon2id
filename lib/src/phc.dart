// PHC format from PHC Argon2 src/encoding.c (Thomas Pornin, CC0). See LICENSE.
import 'dart:convert';
import 'dart:typed_data';

import 'package:argon2id/src/argon2id_core.dart';

class PhcHash {
  const PhcHash(
    this.memoryKiB,
    this.iterations,
    this.parallelism,
    this.salt,
    this.tag,
  );

  final int memoryKiB;
  final int iterations;
  final int parallelism;
  final Uint8List salt;
  final Uint8List tag;

  String encode() => [
    '',
    'argon2id',
    'v=19',
    'm=$memoryKiB,t=$iterations,p=$parallelism',
    _base64(salt),
    _base64(tag),
  ].join(r'$');

  static final _costs = RegExp(
    r'^m=([1-9][0-9]{0,9}),t=([1-9][0-9]{0,9}),p=([1-9][0-9]{0,7})$',
  );
  static final _invalidBase64 = RegExp(r'[^A-Za-z0-9+/]');

  static String _base64(Uint8List bytes) =>
      base64.encode(bytes).replaceAll('=', '');

  static Uint8List _decode(String value) {
    if (_invalidBase64.hasMatch(value) || value.length % 4 == 1) {
      throw const FormatException('Invalid PHC base64');
    }
    final bytes = base64.decode(base64.normalize(value));
    if (_base64(bytes) != value) {
      throw const FormatException('Noncanonical PHC base64');
    }
    return bytes;
  }

  static PhcHash parse(String encoded, int maxEncodedLength) {
    if (encoded.length > maxEncodedLength) {
      throw const FormatException('PHC string exceeds length limit');
    }
    final fields = encoded.split(r'$');
    if (fields.length != 6 ||
        fields[0].isNotEmpty ||
        fields[1] != 'argon2id' ||
        fields[2] != 'v=19') {
      throw const FormatException('Expected an Argon2id v=19 PHC string');
    }
    final match = _costs.firstMatch(fields[3]);
    if (match == null || match.end != fields[3].length) {
      throw const FormatException('Invalid PHC costs');
    }
    final memory = int.parse(match[1]!);
    final passes = int.parse(match[2]!);
    final lanes = int.parse(match[3]!);
    final salt = _decode(fields[4]);
    final tag = _decode(fields[5]);
    try {
      RangeError.checkValueInInterval(
        salt.length,
        8,
        0xffffffff,
        'salt.length',
      );
      validateParameters(memory, passes, lanes, tag.length);
    } on RangeError {
      throw const FormatException('Invalid Argon2id parameters');
    }
    return PhcHash(memory, passes, lanes, salt, tag);
  }
}
