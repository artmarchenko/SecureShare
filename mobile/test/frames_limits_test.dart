// decompressChunk must not let a peer inflate a few kilobytes into gigabytes
// (decompression bomb, found in a pentest: Android ran out of memory).

import 'dart:io' show ZLibEncoder;
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:secureshare/protocol/constants.dart';
import 'package:secureshare/protocol/frames.dart';

void main() {
  test('round trip at exactly the limit', () {
    final rnd = Random(7);
    for (final data in [
      Uint8List(0),
      Uint8List(512 * 1024),                                        // compressible
      Uint8List.fromList(List.generate(4096, (_) => rnd.nextInt(256))), // sent raw
    ]) {
      expect(decompressChunk(compressChunk(data), data.length), data);
    }
  });

  test('a decompression bomb is refused', () {
    final bomb = [compressedFlag, ...ZLibEncoder(level: 9).convert(Uint8List(64 * 1024 * 1024))];
    expect(bomb.length, lessThan(100 * 1024));
    expect(() => decompressChunk(bomb, 512 * 1024), throwsFormatException);
  });

  test('one byte too long is refused, compressed or raw', () {
    expect(() => decompressChunk(compressChunk(Uint8List(1001)), 1000), throwsFormatException);
    expect(() => decompressChunk([rawFlag, ...List.filled(1001, 7)], 1000), throwsFormatException);
  });
}
