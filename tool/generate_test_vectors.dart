// Run once with `dart run tool/generate_test_vectors.dart` to (re)compute
// the pinned hex values in test/test_vectors.dart. Only needed again if the
// fixed inputs in that file change.

import 'dart:convert';

import 'package:meridian_crypto/meridian_crypto.dart';

import '../test/test_vectors.dart';

String toHex(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

void main() async {
  final crypto = await MeridianCrypto.create();

  final sealed = crypto.encryptContentWithNonce(
    plainText: TestVectors.plainText,
    moduleKey: crypto.keyFromBytes(TestVectors.moduleKey),
    nonce: TestVectors.contentNonce,
  );
  print('expectedContentCipherTextHex: ${toHex(sealed.cipherText)}');

  final wrapped = crypto.wrapKeyWithNonce(
    keyToWrap: crypto.keyFromBytes(TestVectors.moduleKey),
    wrappingKey: crypto.keyFromBytes(TestVectors.wrappingKey),
    nonce: TestVectors.wrapNonce,
  );
  print('expectedWrappedKeyHex: ${toHex(wrapped.cipherText)}');

  final derived = crypto.deriveKeyFromPassphrase(
    passphrase: TestVectors.kdfPassphrase,
    salt: TestVectors.kdfSalt,
    outLen: 32,
  );
  print('expectedKdfKeyHex: ${toHex(derived.extractBytes())}');

  // ignore: avoid_print
  print(utf8.decode(TestVectors.plainText)); // sanity check, nothing hidden
}
