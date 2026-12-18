import 'package:test/test.dart';
import 'package:meridian_crypto/meridian_crypto.dart';

import 'test_vectors.dart';

String toHex(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

void main() {
  late MeridianCrypto crypto;

  setUpAll(() async {
    crypto = await MeridianCrypto.create();
  });

  group(
    'test vectors, same fixed inputs must give the same output on every platform',
    () {
      test('content encryption matches the pinned vector', () {
        final sealed = crypto.encryptContentWithNonce(
          plainText: TestVectors.plainText,
          moduleKey: crypto.keyFromBytes(TestVectors.moduleKey),
          nonce: TestVectors.contentNonce,
        );
        expect(
          toHex(sealed.cipherText),
          TestVectors.expectedContentCipherTextHex,
        );
      });

      test('key wrapping matches the pinned vector', () {
        final wrapped = crypto.wrapKeyWithNonce(
          keyToWrap: crypto.keyFromBytes(TestVectors.moduleKey),
          wrappingKey: crypto.keyFromBytes(TestVectors.wrappingKey),
          nonce: TestVectors.wrapNonce,
        );
        expect(toHex(wrapped.cipherText), TestVectors.expectedWrappedKeyHex);
      });

      test('Argon2id key derivation matches the pinned vector', () {
        final derived = crypto.deriveKeyFromPassphrase(
          passphrase: TestVectors.kdfPassphrase,
          salt: TestVectors.kdfSalt,
          outLen: 32,
        );
        expect(toHex(derived.extractBytes()), TestVectors.expectedKdfKeyHex);
      });
    },
  );

  group('round trips, real usage with random nonces', () {
    test('content can be encrypted then decrypted back to the original', () {
      final moduleKey = crypto.generateSymmetricKey();
      final sealed = crypto.encryptContent(
        plainText: TestVectors.plainText,
        moduleKey: moduleKey,
      );
      final plain = crypto.decryptContent(sealed: sealed, moduleKey: moduleKey);
      expect(plain, TestVectors.plainText);
    });

    test(
      'a module key can be wrapped by a master key, then unwrapped back',
      () {
        final masterKey = crypto.generateSymmetricKey();
        final moduleKey = crypto.generateSymmetricKey();
        final wrapped = crypto.wrapKey(
          keyToWrap: moduleKey,
          wrappingKey: masterKey,
        );
        final unwrapped = crypto.unwrapKey(
          wrapped: wrapped,
          wrappingKey: masterKey,
        );
        expect(unwrapped.extractBytes(), moduleKey.extractBytes());
      },
    );

    test(
      'wrapping with the wrong key fails instead of silently returning garbage',
      () {
        final masterKey = crypto.generateSymmetricKey();
        final wrongKey = crypto.generateSymmetricKey();
        final moduleKey = crypto.generateSymmetricKey();
        final wrapped = crypto.wrapKey(
          keyToWrap: moduleKey,
          wrappingKey: masterKey,
        );
        expect(
          () => crypto.unwrapKey(wrapped: wrapped, wrappingKey: wrongKey),
          throwsA(anything),
        );
      },
    );

    test(
      'a module key can be sealed for a facilitator, then unsealed by them',
      () {
        final facilitator = crypto.generateKeyPair();
        final moduleKey = crypto.generateSymmetricKey();
        final sealed = crypto.sealKeyForFacilitator(
          keyToShare: moduleKey,
          facilitatorPublicKey: facilitator.publicKey,
        );
        final unsealed = crypto.unsealKeyAsFacilitator(
          sealedKey: sealed,
          facilitatorPublicKey: facilitator.publicKey,
          facilitatorSecretKey: facilitator.secretKey,
        );
        expect(unsealed.extractBytes(), moduleKey.extractBytes());
      },
    );

    test('SealedBytes survives a round trip through toBytes/fromBytes', () {
      final masterKey = crypto.generateSymmetricKey();
      final moduleKey = crypto.generateSymmetricKey();
      final wrapped = crypto.wrapKey(keyToWrap: moduleKey, wrappingKey: masterKey);
      final restored = SealedBytes.fromBytes(wrapped.toBytes());
      final unwrapped = crypto.unwrapKey(wrapped: restored, wrappingKey: masterKey);
      expect(unwrapped.extractBytes(), moduleKey.extractBytes());
    });

    test(
      'a passphrase-derived key is the same every time for the same salt',
      () {
        final salt = crypto.generateKdfSalt();
        final first = crypto.deriveKeyFromPassphrase(
          passphrase: 'a facilitator passphrase',
          salt: salt,
          outLen: 32,
        );
        final second = crypto.deriveKeyFromPassphrase(
          passphrase: 'a facilitator passphrase',
          salt: salt,
          outLen: 32,
        );
        expect(first.extractBytes(), second.extractBytes());
      },
    );
  });
}
