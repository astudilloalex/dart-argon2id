import 'dart:io';

import 'package:argon2id/argon2id.dart';

void main() {
  final stored = Argon2id.hashPassword('correct horse battery staple');
  stdout.writeln(
    Argon2id.verifyPassword('correct horse battery staple', stored),
  ); // true
}
