import 'dart:typed_data';

import 'package:meta/meta.dart';
import 'package:sodium/sodium_sumo.dart';

/// A wrapped (encrypted) key or piece of content, as it is stored or synced.
class SealedBytes {
  const SealedBytes({required this.nonce, required this.cipherText});

  final Uint8List nonce;
  final Uint8List cipherText;

  /// Single-blob form for a database column: one length byte, the nonce, then the ciphertext.
  Uint8List toBytes() {
    final result = Uint8List(1 + nonce.length + cipherText.length);
    result[0] = nonce.length;
    result.setRange(1, 1 + nonce.length, nonce);
    result.setRange(1 + nonce.length, result.length, cipherText);
    return result;
  }

  /// Reverses [toBytes].
  factory SealedBytes.fromBytes(Uint8List bytes) {
    final nonceLength = bytes[0];
    return SealedBytes(
      nonce: bytes.sublist(1, 1 + nonceLength),
      cipherText: bytes.sublist(1 + nonceLength),
    );
  }
}

/// A facilitator or client key pair, as created once per browser or device.
class MeridianKeyPair {
  const MeridianKeyPair({required this.publicKey, required this.secretKey});

  final Uint8List publicKey;
  final SecureKey secretKey;
}

/// Shared encryption for the Meridian mobile app and facilitator web app.
///
/// Built on libsodium (ADR-01), one instance per app process, created once
/// with [MeridianCrypto.create]. The same calls produce the same output on
/// mobile and on web, proven by the shared test vectors.
class MeridianCrypto {
  MeridianCrypto._(this._sodium);

  final SodiumSumo _sodium;

  /// Loads libsodium for this platform (native on mobile, WASM on web).
  static Future<MeridianCrypto> create() async {
    final sodium = await SodiumSumoInit.init();
    return MeridianCrypto._(sodium);
  }

  // ---------------------------------------------------------------------
  // Key generation
  // ---------------------------------------------------------------------

  /// A new random symmetric key, used for the client master key, a module
  /// key, or the progress key.
  SecureKey generateSymmetricKey() =>
      _sodium.secureRandom(_sodium.crypto.secretBox.keyBytes);

  /// A new recovery key, generated once on the client's device and never
  /// sent to the company (BR-AUTH-03).
  SecureKey generateRecoveryKey() => generateSymmetricKey();

  /// Rebuilds a key from raw bytes, e.g. after unwrapping it, or loading a
  /// fixed key for a test vector.
  SecureKey keyFromBytes(Uint8List bytes) => SecureKey.fromList(_sodium, bytes);

  /// A new X25519 key pair, for a facilitator's first sign-in (S12) or a
  /// client's web companion.
  MeridianKeyPair generateKeyPair() {
    final pair = _sodium.crypto.box.keyPair();
    return MeridianKeyPair(
      publicKey: pair.publicKey,
      secretKey: pair.secretKey,
    );
  }

  // ---------------------------------------------------------------------
  // Wrapping one key with another (symmetric), e.g. module key by master key
  // ---------------------------------------------------------------------

  SealedBytes wrapKey({
    required SecureKey keyToWrap,
    required SecureKey wrappingKey,
  }) {
    final nonce = _sodium.randombytes.buf(_sodium.crypto.secretBox.nonceBytes);
    return wrapKeyWithNonce(
      keyToWrap: keyToWrap,
      wrappingKey: wrappingKey,
      nonce: nonce,
    );
  }

  /// Same as [wrapKey], but with a caller-supplied nonce. Test vectors only,
  /// see [encryptContentWithNonce].
  @visibleForTesting
  SealedBytes wrapKeyWithNonce({
    required SecureKey keyToWrap,
    required SecureKey wrappingKey,
    required Uint8List nonce,
  }) {
    final plain = keyToWrap.extractBytes();
    final cipherText = _sodium.crypto.secretBox.easy(
      message: plain,
      nonce: nonce,
      key: wrappingKey,
    );
    return SealedBytes(nonce: nonce, cipherText: cipherText);
  }

  SecureKey unwrapKey({
    required SealedBytes wrapped,
    required SecureKey wrappingKey,
  }) {
    final plain = _sodium.crypto.secretBox.openEasy(
      cipherText: wrapped.cipherText,
      nonce: wrapped.nonce,
      key: wrappingKey,
    );
    return SecureKey.fromList(_sodium, plain);
  }

  // ---------------------------------------------------------------------
  // Wrapping a key to a facilitator's public key (sealed box, MER-06 S5.2)
  // ---------------------------------------------------------------------

  Uint8List sealKeyForFacilitator({
    required SecureKey keyToShare,
    required Uint8List facilitatorPublicKey,
  }) => _sodium.crypto.box.seal(
    message: keyToShare.extractBytes(),
    publicKey: facilitatorPublicKey,
  );

  SecureKey unsealKeyAsFacilitator({
    required Uint8List sealedKey,
    required Uint8List facilitatorPublicKey,
    required SecureKey facilitatorSecretKey,
  }) {
    final plain = _sodium.crypto.box.sealOpen(
      cipherText: sealedKey,
      publicKey: facilitatorPublicKey,
      secretKey: facilitatorSecretKey,
    );
    return SecureKey.fromList(_sodium, plain);
  }

  // ---------------------------------------------------------------------
  // Content encryption (answers, audio, evidence), XChaCha20-Poly1305
  // ---------------------------------------------------------------------

  SealedBytes encryptContent({
    required Uint8List plainText,
    required SecureKey moduleKey,
    Uint8List? additionalData,
  }) {
    final nonce = _sodium.randombytes.buf(
      _sodium.crypto.aeadXChaCha20Poly1305IETF.nonceBytes,
    );
    return encryptContentWithNonce(
      plainText: plainText,
      moduleKey: moduleKey,
      nonce: nonce,
      additionalData: additionalData,
    );
  }

  /// Same as [encryptContent], but with a caller-supplied nonce instead of a
  /// random one. Never use this for real content, a reused nonce breaks the
  /// cipher. It exists only so the shared test vectors (fixed inputs, fixed
  /// expected output) can prove mobile and web produce identical ciphertext.
  @visibleForTesting
  SealedBytes encryptContentWithNonce({
    required Uint8List plainText,
    required SecureKey moduleKey,
    required Uint8List nonce,
    Uint8List? additionalData,
  }) {
    final cipherText = _sodium.crypto.aeadXChaCha20Poly1305IETF.encrypt(
      message: plainText,
      nonce: nonce,
      key: moduleKey,
      additionalData: additionalData,
    );
    return SealedBytes(nonce: nonce, cipherText: cipherText);
  }

  Uint8List decryptContent({
    required SealedBytes sealed,
    required SecureKey moduleKey,
    Uint8List? additionalData,
  }) => _sodium.crypto.aeadXChaCha20Poly1305IETF.decrypt(
    cipherText: sealed.cipherText,
    nonce: sealed.nonce,
    key: moduleKey,
    additionalData: additionalData,
  );

  // ---------------------------------------------------------------------
  // Deriving a key from a passphrase (facilitator browser fallback, ADR-03)
  // ---------------------------------------------------------------------

  Uint8List generateKdfSalt() =>
      _sodium.randombytes.buf(_sodium.crypto.pwhash.saltBytes);

  SecureKey deriveKeyFromPassphrase({
    required String passphrase,
    required Uint8List salt,
    required int outLen,
  }) => _sodium.crypto.pwhash(
    outLen: outLen,
    password: Int8List.fromList(passphrase.codeUnits),
    salt: salt,
    opsLimit: _sodium.crypto.pwhash.opsLimitInteractive,
    memLimit: _sodium.crypto.pwhash.memLimitInteractive,
    alg: CryptoPwhashAlgorithm.argon2id13,
  );
}
