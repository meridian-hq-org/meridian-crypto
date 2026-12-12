import 'dart:typed_data';

/// Fixed inputs for the cross-platform parity proof (ADR-01). Every value
/// here is fixed on purpose, real encryption always uses random nonces,
/// never these.
class TestVectors {
  // 32 fixed bytes, stands in for a module key.
  static final Uint8List moduleKey = Uint8List.fromList(
    List.generate(32, (i) => i),
  );

  // 24 fixed bytes, the XChaCha20-Poly1305 nonce size.
  static final Uint8List contentNonce = Uint8List.fromList(
    List.generate(24, (i) => 100 + i),
  );

  static final Uint8List plainText = Uint8List.fromList(
    'MOD-02 placeholder answer, UK accent test phrase.'.codeUnits,
  );

  // A second fixed key, stands in for the master key wrapping a module key.
  static final Uint8List wrappingKey = Uint8List.fromList(
    List.generate(32, (i) => 200 - i),
  );

  static final Uint8List wrapNonce = Uint8List.fromList(
    List.generate(24, (i) => 50 + i),
  );

  // Fixed salt for the Argon2id test vector, must be pwhash.saltBytes long.
  static final Uint8List kdfSalt = Uint8List.fromList(
    List.generate(16, (i) => i * 2),
  );

  static const String kdfPassphrase = 'correct horse battery staple';

  /// Recorded once by running tool/generate_test_vectors.dart, then pinned
  /// here. If mobile and web ever disagree, this is what breaks.
  static const String expectedContentCipherTextHex =
      '313cbd9dcf1ca9f2eb51fe5ace00d1ad3ec972108a5fbdd5fe7944f2607e1973c8632d0a0cc292b49e26157426377b34409901cda764ebc7e34128a4ed30d98bbb';

  static const String expectedWrappedKeyHex =
      '9cffb383076108d5119f47d39f91c834aed804e1c710a0fb6db48f98b72e4ce12826c1b315dff20e9814a809e8f38751';

  static const String expectedKdfKeyHex =
      'f89197f58cde533cd59acf5c110baa3cbda586b23274be88713fe20382390dfb';
}
