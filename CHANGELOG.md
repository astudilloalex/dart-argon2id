## 1.0.0

- Declare `hashPassword`, `verifyPassword`, `deriveKey` and `needsRehash` stable for Argon2id v1.3. Version 1.0.0 verifies PHC hashes created by 0.1.0.
- Clarify the Apache 2.0 license for the Dart port and retain the upstream Argon2, BLAKE2 and encoding notices.

## 0.1.0

- Port Argon2id v1.3 to Dart with configurable memory, passes, lanes, salt, tag length, secret and associated data.
- Add PHC password hashing, bounded verification, policy checks and raw key derivation.
