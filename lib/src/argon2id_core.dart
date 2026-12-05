// Port of PHC Argon2 (20190702), src/core.c, src/ref.c and blamka-round-ref.h.
import 'dart:typed_data';

import 'package:argon2id/src/blake2b.dart';

const _uint32Max = 0xffffffff;
const _uint32Base = 0x100000000;
const _blockWords = 256; // A 1 KiB block, stored as low/high uint32 pairs.

RangeError? parameterError(
  int memoryKiB,
  int iterations,
  int parallelism,
  int hashLength, {
  int? saltLength,
}) {
  if (parallelism < 1 || parallelism > 0xffffff) {
    return RangeError.range(parallelism, 1, 0xffffff, 'parallelism');
  }
  final minMemory = 8 * parallelism;
  if (memoryKiB < minMemory || memoryKiB > _uint32Max) {
    return RangeError.range(memoryKiB, minMemory, _uint32Max, 'memoryKiB');
  }
  if (iterations < 1 || iterations > _uint32Max) {
    return RangeError.range(iterations, 1, _uint32Max, 'iterations');
  }
  if (hashLength < 4 || hashLength > _uint32Max) {
    return RangeError.range(hashLength, 4, _uint32Max, 'hashLength');
  }
  if (saltLength != null && (saltLength < 8 || saltLength > _uint32Max)) {
    return RangeError.range(saltLength, 8, _uint32Max, 'salt.length');
  }
  return null;
}

Uint8List deriveArgon2id(
  Uint8List password,
  Uint8List salt,
  Uint8List? secret,
  Uint8List? associatedData,
  int memoryKiB,
  int iterations,
  int parallelism,
  int hashLength,
) {
  final error = parameterError(
    memoryKiB,
    iterations,
    parallelism,
    hashLength,
    saltLength: salt.length,
  );
  if (error != null) throw error;
  final inputs = [password, salt, secret, associatedData];
  var preimageLength = 40; // Six parameter words and four length prefixes.
  for (final input in inputs) {
    final length = input?.length ?? 0;
    RangeError.checkValueInInterval(length, 0, _uint32Max, 'input.length');
    preimageLength += length;
  }

  final preimage = Uint8List(preimageLength);
  final header = ByteData.sublistView(preimage);
  var offset = 0;
  void writeWord(int value) {
    header.setUint32(offset, value, Endian.little);
    offset += 4;
  }

  for (final value in [
    parallelism,
    hashLength,
    memoryKiB,
    iterations,
    0x13,
    2,
  ]) {
    writeWord(value);
  }
  for (final input in inputs) {
    writeWord(input?.length ?? 0);
    if (input != null) {
      preimage.setRange(offset, offset + input.length, input);
      offset += input.length;
    }
  }
  final seed = Uint8List(72)..setRange(0, 64, blake2b(preimage, 64));
  preimage.fillRange(0, preimage.length, 0);

  // Round only the allocation. H0 above includes the requested cost.
  final segmentLength = memoryKiB ~/ (4 * parallelism);
  final laneLength = 4 * segmentLength;
  final blocks = laneLength * parallelism;
  final memory = Uint32List(blocks * _blockWords);
  final mixer = _BlockMixer();
  try {
    final seedData = ByteData.sublistView(seed);
    for (var lane = 0; lane < parallelism; lane++) {
      seedData.setUint32(68, lane, Endian.little);
      for (var block = 0; block < 2; block++) {
        seedData.setUint32(64, block, Endian.little);
        final bytes = ByteData.sublistView(blake2bLong(seed, 1024));
        final start = (lane * laneLength + block) * _blockWords;
        for (var i = 0; i < _blockWords; i++) {
          memory[start + i] = bytes.getUint32(4 * i, Endian.little);
        }
      }
    }
    for (var pass = 0; pass < iterations; pass++) {
      for (var slice = 0; slice < 4; slice++) {
        for (var lane = 0; lane < parallelism; lane++) {
          mixer.fillSegment(
            memory,
            pass,
            slice,
            lane,
            parallelism,
            iterations,
            segmentLength,
          );
        }
      }
    }
    final finalBlock = Uint8List(1024);
    final bytes = ByteData.sublistView(finalBlock);
    for (var i = 0; i < _blockWords; i++) {
      var word = 0;
      for (var lane = 0; lane < parallelism; lane++) {
        word ^= memory[((lane + 1) * laneLength - 1) * _blockWords + i];
      }
      bytes.setUint32(4 * i, word, Endian.little);
    }
    return blake2bLong(finalBlock, hashLength);
  } finally {
    memory.fillRange(0, memory.length, 0);
    seed.fillRange(0, seed.length, 0);
    mixer.clear();
  }
}

// Each round acts on sixteen uint64s: eight contiguous rows, then eight
// columns made of adjacent pairs. Store the offsets of their low uint32s.
final _roundOffsets = [
  for (var row = 0; row < 8; row++)
    [for (var i = 0; i < 16; i++) 2 * (16 * row + i)],
  for (var col = 0; col < 8; col++)
    [for (var i = 0; i < 16; i++) 2 * (16 * (i ~/ 2) + 2 * col + i % 2)],
];

// Splitting one operand into 16-bit limbs keeps every intermediate below 2^53
// on JavaScript. This returns the upper half of the full unsigned product.
int _multiplyHigh(int x, int y) {
  final low = x * (y & 0xffff);
  return (x * (y >>> 16) + low ~/ 0x10000) ~/ 0x10000;
}

class _BlockMixer {
  final _permuted = Uint32List(_blockWords);
  final _original = Uint32List(_blockWords);
  final _zero = Uint32List(_blockWords);
  final _addressInput = Uint32List(_blockWords);
  final _addresses = Uint32List(_blockWords);

  void clear() {
    for (final words in [_permuted, _original, _addressInput, _addresses]) {
      words.fillRange(0, words.length, 0);
    }
  }

  // BlaMka(a,b) = a + b + 2 * low32(a) * low32(b), modulo 2^64.
  void _addMultiply(int a, int b) {
    final x = _permuted[a];
    final y = _permuted[b];
    final low = x * (y & 0xffff);
    final middle = x * (y >>> 16) + low ~/ 0x10000;
    final productLow = (low & 0xffff) + (middle & 0xffff) * 0x10000;
    final sum = x + y + 2 * productLow;
    _permuted[a] = sum;
    _permuted[a + 1] +=
        _permuted[b + 1] + 2 * (middle ~/ 0x10000) + sum ~/ _uint32Base;
  }

  void _xorRotate(int dest, int source, int bits) {
    final low = _permuted[dest] ^ _permuted[source];
    final high = _permuted[dest + 1] ^ _permuted[source + 1];
    if (bits == 32) {
      _permuted[dest] = high;
      _permuted[dest + 1] = low;
    } else if (bits == 63) {
      _permuted[dest] = (low << 1) | (high >>> 31);
      _permuted[dest + 1] = (high << 1) | (low >>> 31);
    } else {
      _permuted[dest] = (low >>> bits) | (high << (32 - bits));
      _permuted[dest + 1] = (high >>> bits) | (low << (32 - bits));
    }
  }

  void _mix(int a, int b, int c, int d) {
    _addMultiply(a, b);
    _xorRotate(d, a, 32);
    _addMultiply(c, d);
    _xorRotate(b, c, 24);
    _addMultiply(a, b);
    _xorRotate(d, a, 16);
    _addMultiply(c, d);
    _xorRotate(b, c, 63);
  }

  void _fillBlock(
    Uint32List previous,
    int prev,
    Uint32List reference,
    int ref,
    Uint32List output,
    int dest,
    bool withXor,
  ) {
    for (var i = 0; i < _blockWords; i++) {
      final word = previous[prev + i] ^ reference[ref + i];
      _permuted[i] = word;
      _original[i] = withXor ? word ^ output[dest + i] : word;
    }
    for (final o in _roundOffsets) {
      _mix(o[0], o[4], o[8], o[12]);
      _mix(o[1], o[5], o[9], o[13]);
      _mix(o[2], o[6], o[10], o[14]);
      _mix(o[3], o[7], o[11], o[15]);
      _mix(o[0], o[5], o[10], o[15]);
      _mix(o[1], o[6], o[11], o[12]);
      _mix(o[2], o[7], o[8], o[13]);
      _mix(o[3], o[4], o[9], o[14]);
    }
    for (var i = 0; i < _blockWords; i++) {
      output[dest + i] = _original[i] ^ _permuted[i];
    }
  }

  void _nextAddresses() {
    _addressInput[12]++;
    _fillBlock(_zero, 0, _addressInput, 0, _addresses, 0, false);
    _fillBlock(_zero, 0, _addresses, 0, _addresses, 0, false);
  }

  void fillSegment(
    Uint32List memory,
    int pass,
    int slice,
    int lane,
    int lanes,
    int iterations,
    int segmentLength,
  ) {
    final laneLength = segmentLength * 4;
    final independent = pass == 0 && slice < 2;
    final firstSlice = pass == 0 && slice == 0;
    if (independent) {
      // Upper halves and unused words stay zero throughout.
      _addressInput[0] = pass;
      _addressInput[2] = lane;
      _addressInput[4] = slice;
      _addressInput[6] = laneLength * lanes;
      _addressInput[8] = iterations;
      _addressInput[10] = 2; // Argon2id
      _addressInput[12] = 0;
      if (firstSlice) _nextAddresses();
    }
    for (var index = firstSlice ? 2 : 0; index < segmentLength; index++) {
      final column = slice * segmentLength + index;
      final current = lane * laneLength + column;
      final previous = column == 0 ? current + laneLength - 1 : current - 1;
      if (independent && index % 128 == 0) _nextAddresses();
      final words = independent ? _addresses : memory;
      final pos = independent ? 2 * (index % 128) : previous * _blockWords;
      final j1 = words[pos];
      final refLane = firstSlice ? lane : words[pos + 1] % lanes;

      // index_alpha in core.c excludes the preceding block from this lane,
      // and the unfinished segment from any other lane.
      final finished = (pass == 0 ? slice : 3) * segmentLength;
      final area =
          refLane == lane
              ? finished + index - 1
              : finished - (index == 0 ? 1 : 0);
      final relative = area - 1 - _multiplyHigh(area, _multiplyHigh(j1, j1));
      final start = pass == 0 ? 0 : (slice + 1) * segmentLength;
      final ref = refLane * laneLength + (start + relative) % laneLength;
      _fillBlock(
        memory,
        previous * _blockWords,
        memory,
        ref * _blockWords,
        memory,
        current * _blockWords,
        pass > 0,
      );
    }
  }
}
