import 'dart:convert';
import 'dart:typed_data';

import 'package:argon2id/argon2id.dart';
import 'package:test/test.dart';

String hex(Uint8List bytes) =>
    bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
Uint8List repeated(int length, int byte) =>
    Uint8List(length)..fillRange(0, length, byte);

void main() {
  test('RFC 9106 §5.3 / PHC kats/argon2id, including K and X', () {
    final tag = Argon2id.deriveKey(
      repeated(32, 1),
      salt: repeated(16, 2),
      secret: repeated(8, 3),
      associatedData: repeated(12, 4),
      memoryKiB: 32,
      iterations: 3,
      parallelism: 4,
      hashLength: 32,
    );
    expect(
      hex(tag),
      '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
    );
  });

  // Published by P-H-C/phc-winner-argon2, release 20190702, src/test.c.
  for (final (lanes, tag) in [
    (1, 'nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4'),
    (2, 'bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc'),
  ]) {
    test('official PHC string with $lanes lane(s)', () {
      final expected =
          r'$argon2id$v=19$m=256,t=2,p=' +
          lanes.toString() +
          r'$c29tZXNhbHQ$' +
          tag;
      final actual = Argon2id.hashPassword(
        'password',
        salt: utf8.encode('somesalt'),
        memoryKiB: 256,
        iterations: 2,
        parallelism: lanes,
      );
      expect(actual, expected);
      expect(Argon2id.verifyPassword('password', expected), isTrue);
      expect(Argon2id.verifyPassword('passwore', expected), isFalse);
    });
  }

  // Additional results generated with argon2id_hash_raw in the same C release.
  for (final (memory, passes, lanes, length, expected) in [
    (17, 1, 2, 4, 'c50cafa4'),
    (
      521,
      2,
      1,
      65,
      '36f13b02b1807082d56818c98aacfce1826084484952f7c79d61ed344dc599b96177fded411dc569ae4528113b2f9a6261150f79b4bb59b79f74a19cfd8799121a',
    ),
    (
      37,
      3,
      3,
      97,
      'd50be6815ab1ca529cace7d3da8a25e9592d76f2dcdae9209ae6c2aca3b765de2153e482cfdef984978b0fc58e4b718d246759fd7225bb596352449765058b341b3e2a2c5f9ab9053cfeaa074b2ff251a5ec645c6dfb902bf066ee8cf7ee6de96b',
    ),
    (
      520,
      1,
      1,
      64,
      '957cc2999f66f3320c1e96fdc0ef4034f4acebf0f6b0df336d70521528885eee60bf50fa2994ba31dbdd213255881644485b2253a4af7a730a9306229cd54dec',
    ),
  ]) {
    test('reference C, m=$memory t=$passes p=$lanes length=$length', () {
      final bytes = Uint8List.fromList(List.generate(150, (i) => i));
      final salt = Uint8List.fromList(List.generate(16, (i) => i + 8));
      expect(
        hex(
          Argon2id.deriveKey(
            bytes,
            salt: salt,
            memoryKiB: memory,
            iterations: passes,
            parallelism: lanes,
            hashLength: length,
          ),
        ),
        expected,
      );
    });
  }

  test('UTF-8, embedded zero and both external inputs', () {
    const password = 'contraseña🐈\u0000fin';
    final secret = Uint8List.fromList([0, 7]);
    final ad = Uint8List.fromList([8, 0]);
    final encoded = Argon2id.hashPassword(
      password,
      memoryKiB: 8,
      secret: secret,
      associatedData: ad,
    );
    expect(
      Argon2id.verifyPassword(
        password,
        encoded,
        secret: secret,
        associatedData: ad,
      ),
      isTrue,
    );
    expect(
      Argon2id.verifyPassword(password, encoded, associatedData: ad),
      isFalse,
    );
    expect(Argon2id.verifyPassword(password, encoded, secret: secret), isFalse);
    expect(
      Argon2id.verifyPassword(
        'contraseña🐈',
        encoded,
        secret: secret,
        associatedData: ad,
      ),
      isFalse,
    );
  });

  test(
    'automatic salt is 16 fresh bytes per call, including for an empty password',
    () {
      final first = Argon2id.hashPassword('', memoryKiB: 8);
      final second = Argon2id.hashPassword('', memoryKiB: 8);
      final salt = first.split(r'$')[4];
      expect(base64.decode(base64.normalize(salt)), hasLength(16));
      expect(salt, isNot(second.split(r'$')[4]));
      expect(Argon2id.verifyPassword('', first), isTrue);
      expect(Argon2id.needsRehash(first, memoryKiB: 8), isFalse);
      expect(Argon2id.needsRehash(first), isTrue);
    },
  );

  test('rejects invalid derivation parameters before allocation', () {
    final empty = Uint8List(0), salt = Uint8List(8);
    for (final (m, t, p, length) in [
      (7, 1, 1, 4),
      (8, 1, 2, 4),
      (8, 0, 1, 4),
      (8, 1, 0, 4),
      (8, 1, 1, 3),
      (0x100000000, 1, 1, 4),
      (8, 0x100000000, 1, 4),
      (8, 1, 0x1000000, 4),
      (8, 1, 1, 0x100000000),
    ]) {
      expect(
        () => Argon2id.deriveKey(
          empty,
          salt: salt,
          memoryKiB: m,
          iterations: t,
          parallelism: p,
          hashLength: length,
        ),
        throwsRangeError,
      );
    }
    expect(
      () => Argon2id.deriveKey(empty, salt: Uint8List(7)),
      throwsRangeError,
    );
  });

  test('PHC rejects malformed, noncanonical and unsupported hashes', () {
    const phc =
        r'$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4';
    for (final malformed in [
      '',
      '$phc\n',
      phc.replaceFirst('argon2id', 'argon2i'),
      phc.replaceFirst('v=19', 'v=16'),
      phc.replaceFirst('m=256', 'm=0256'),
      phc.replaceFirst('m=256', 'm=7'),
      phc.replaceFirst('c29tZXNhbHQ', 'c29tZXNhbHR'),
      phc.replaceFirst('c29tZXNhbHQ', 'c29tZXNhbHQ='),
      phc.replaceFirst('c29tZXNhbHQ', 'AA'),
      phc.replaceFirst('c29tZXNhbHQ', 'Z'),
      phc.replaceFirst('/uI', '_uI'),
      phc.substring(0, phc.lastIndexOf(r'$') + 1),
    ]) {
      expect(
        () => Argon2id.verifyPassword('password', malformed),
        throwsFormatException,
      );
    }
  });

  test('verification ceilings are independent and adjustable', () {
    final phc = Argon2id.hashPassword(
      'pw',
      memoryKiB: 16,
      iterations: 2,
      parallelism: 2,
    );
    expect(
      () => Argon2id.verifyPassword('pw', phc, maxMemoryKiB: 15),
      throwsFormatException,
    );
    expect(
      () => Argon2id.verifyPassword('pw', phc, maxIterations: 1),
      throwsFormatException,
    );
    expect(
      () => Argon2id.verifyPassword('pw', phc, maxParallelism: 1),
      throwsFormatException,
    );
    expect(
      () =>
          Argon2id.verifyPassword('pw', phc, maxEncodedLength: phc.length - 1),
      throwsFormatException,
    );
    expect(
      Argon2id.verifyPassword(
        'pw',
        phc,
        maxMemoryKiB: 16,
        maxIterations: 2,
        maxParallelism: 2,
        maxEncodedLength: phc.length,
      ),
      isTrue,
    );
  });
}
