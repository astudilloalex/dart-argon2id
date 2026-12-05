// Port of src/blake2/blake2b.c from PHC Argon2 (20190702). See LICENSE.
import 'dart:math' as math;
import 'dart:typed_data';

final _iv = [
  '6a09e667f3bcc908',
  'bb67ae8584caa73b',
  '3c6ef372fe94f82b',
  'a54ff53a5f1d36f1',
  '510e527fade682d1',
  '9b05688c2b3e6c1f',
  '1f83d9abfb41bd6b',
  '5be0cd19137e2179',
].map((word) => BigInt.parse(word, radix: 16)).toList(growable: false);

// The final two BLAKE2b rounds repeat the first two schedules.
const _sigma = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

BigInt _rotateRight(BigInt word, int bits) =>
    (word >> bits) | (word << (64 - bits)).toUnsigned(64);

Uint8List blake2b(Uint8List input, int length) {
  final hash = [..._iv];
  hash[0] ^= BigInt.from(0x01010000 ^ length);
  var offset = 0;
  do {
    final used = math.min(128, input.length - offset);
    final block = Uint8List(128)..setRange(0, used, input, offset);
    final data = ByteData.sublistView(block);
    final words = List.generate(16, (i) {
      final low = data.getUint32(i * 8, Endian.little);
      final high = data.getUint32(i * 8 + 4, Endian.little);
      return (BigInt.from(high) << 32) | BigInt.from(low);
    });
    offset += used;
    final v = [...hash, ..._iv];
    v[12] ^= BigInt.from(offset);
    if (offset == input.length) v[14] = (~v[14]).toUnsigned(64);

    void mix(int a, int b, int c, int d, int x, int y) {
      v[a] = (v[a] + v[b] + words[x]).toUnsigned(64);
      v[d] = _rotateRight(v[d] ^ v[a], 32);
      v[c] = (v[c] + v[d]).toUnsigned(64);
      v[b] = _rotateRight(v[b] ^ v[c], 24);
      v[a] = (v[a] + v[b] + words[y]).toUnsigned(64);
      v[d] = _rotateRight(v[d] ^ v[a], 16);
      v[c] = (v[c] + v[d]).toUnsigned(64);
      v[b] = _rotateRight(v[b] ^ v[c], 63);
    }

    for (var round = 0; round < 12; round++) {
      final s = _sigma[round % 10];
      for (var i = 0; i < 4; i++) {
        mix(i, 4 + i, 8 + i, 12 + i, s[2 * i], s[2 * i + 1]);
      }
      for (var i = 0; i < 4; i++) {
        mix(
          i,
          4 + (i + 1) % 4,
          8 + (i + 2) % 4,
          12 + (i + 3) % 4,
          s[8 + 2 * i],
          s[9 + 2 * i],
        );
      }
    }
    for (var i = 0; i < 8; i++) {
      hash[i] ^= v[i] ^ v[i + 8];
    }
  } while (offset < input.length);

  final result = Uint8List(length);
  for (var i = 0; i < length; i++) {
    result[i] = (hash[i ~/ 8] >> (8 * (i % 8))).toUnsigned(8).toInt();
  }
  return result;
}

/// Argon2's variable-length hash H′ (RFC 9106 section 3.3).
Uint8List blake2bLong(Uint8List input, int length) {
  final prefixed = Uint8List(4 + input.length)
    ..setRange(4, 4 + input.length, input);
  ByteData.sublistView(prefixed).setUint32(0, length, Endian.little);
  if (length <= 64) return blake2b(prefixed, length);

  final output = Uint8List(length);
  var digest = blake2b(prefixed, 64);
  var offset = 0;
  while (length - offset > 64) {
    output.setRange(offset, offset + 32, digest);
    offset += 32;
    if (length - offset > 64) digest = blake2b(digest, 64);
  }
  output.setRange(offset, length, blake2b(digest, length - offset));
  return output;
}
