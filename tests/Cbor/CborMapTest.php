<?php declare(strict_types = 1);

namespace ShipMonk\PasskeysTests\Cbor;

use PHPUnit\Framework\Attributes\CoversClass;
use ShipMonk\Passkeys\Binary\BytesReader;
use ShipMonk\Passkeys\Cbor\CborMap;
use ShipMonk\Passkeys\Cbor\CborMapException;
use ShipMonk\PasskeysTests\PasskeysTestCase;

#[CoversClass(CborMap::class)]
final class CborMapTest extends PasskeysTestCase
{

    /**
     * A CBOR map with mixed key and value types:
     *   1 => 2 (int)
     *   3 => "abc" (text string)
     *   4 => h'01020304' (byte string)
     *   5 => {1: 2} (nested map)
     *   6 => true
     *   7 => false
     *   8 => [1, "x"] (list)
     *   "neg" => -1 (int, text key)
     */
    private const string SAMPLE_MAP_HEX = 'a8 01 02 03 63 61 62 63 04 44 01 02 03 04 05 a1 01 02 06 f5 07 f4 08 82 01 61 78 63 6e 65 67 20';

    private static function sampleMap(): CborMap
    {
        return self::mapFromHex(self::SAMPLE_MAP_HEX);
    }

    private static function mapFromHex(string $hex): CborMap
    {
        return BytesReader::read(
            self::bytesFromHex($hex),
            static fn (BytesReader $reader): CborMap => CborMap::fromBytesReader($reader),
        );
    }

    public function testTypedGetters(): void
    {
        $map = self::sampleMap();

        self::assertSame(2, $map->getInt(1));
        self::assertSame(-1, $map->getInt('neg'));
        self::assertSame('abc', $map->getString(3));
        self::assertSame("\x01\x02\x03\x04", $map->getString(4)); // byte strings decode to plain strings too
        self::assertSame(2, $map->getMap(5)->getInt(1));
        self::assertTrue($map->getBool(6));
        self::assertFalse($map->getBool(7));
        self::assertSame(1, $map->getList(8)->getInt(0));
        self::assertSame('x', $map->getList(8)->getString(1));
    }

    public function testHasReportsKeyPresence(): void
    {
        $map = self::sampleMap();

        self::assertTrue($map->has(1));
        self::assertTrue($map->has('neg'));
        self::assertFalse($map->has(99));
        self::assertFalse($map->has('absent'));
    }

    /**
     * CBOR keeps the integer key 1 and the text key "1" apart, and so does the map, although PHP
     * would turn the string offset "1" into the integer offset 1.
     */
    public function testIntegerAndNumericTextKeysAreSeparate(): void
    {
        $map = self::mapFromHex('a2 01 02 61 31 63 6f 6e 65'); // {1: 2, "1": "one"}

        self::assertSame(2, $map->getInt(1));
        self::assertSame('one', $map->getString('1'));
    }

    public function testNumericTextKeyIsNotFoundAsIntegerKey(): void
    {
        $map = self::mapFromHex('a1 61 31 02'); // {"1": 2}

        self::assertTrue($map->has('1'));
        self::assertFalse($map->has(1));
        self::assertSame(2, $map->getInt('1'));
        self::assertException(CborMapException::class, 'Key 1 not found', static fn () => $map->getInt(1));
    }

    public function testIntegerKeyIsNotFoundAsNumericTextKey(): void
    {
        $map = self::mapFromHex('a1 01 02'); // {1: 2}

        self::assertTrue($map->has(1));
        self::assertFalse($map->has('1'));
        self::assertSame(2, $map->getInt(1));
        self::assertException(CborMapException::class, "Key '1' not found", static fn () => $map->getInt('1'));
    }

    /**
     * Byte strings and text strings both decode to a PHP string, so a text lookup also finds a
     * byte-string key with the same bytes.
     */
    public function testByteStringKeyIsFoundByTextLookup(): void
    {
        $map = self::mapFromHex('a1 41 61 02'); // {h'61': 2}

        self::assertTrue($map->has('a'));
        self::assertSame(2, $map->getInt('a'));
    }

    public function testIsEmpty(): void
    {
        self::assertFalse(self::sampleMap()->isEmpty());
        self::assertFalse(self::mapFromHex('a1 01 02')->isEmpty()); // integer keys only
        self::assertFalse(self::mapFromHex('a1 61 61 02')->isEmpty()); // text keys only
        self::assertTrue(self::mapFromHex('a0')->isEmpty());
    }

    /**
     * A CBOR array is not a map, also when it is empty: `[]` must not pass as an empty map.
     */
    public function testArrayIsNotAMap(): void
    {
        self::assertException(CborMapException::class, 'CBOR value is not a map', static fn () => self::mapFromHex('82 0a 0b')); // [10, 11]
        self::assertException(CborMapException::class, 'CBOR value is not a map', static fn () => self::mapFromHex('80')); // []

        $map = self::mapFromHex('a2 01 81 05 02 80'); // {1: [5], 2: []}

        self::assertException(CborMapException::class, 'Key 1 is not a map', static fn () => $map->getMap(1));
        self::assertException(CborMapException::class, 'Key 2 is not a map', static fn () => $map->getMap(2));
    }

    public function testMissingKeyThrows(): void
    {
        self::assertException(
            CborMapException::class,
            'Key 99 not found',
            static fn () => self::sampleMap()->getInt(99),
        );
    }

    public function testWrongTypeThrows(): void
    {
        $map = self::sampleMap();

        self::assertException(CborMapException::class, 'Key 1 is not a string', static fn () => $map->getString(1));
        self::assertException(CborMapException::class, 'Key 3 is not an integer', static fn () => $map->getInt(3));
        self::assertException(CborMapException::class, 'Key 1 is not a map', static fn () => $map->getMap(1));
        self::assertException(CborMapException::class, "Key 'neg' is not a string", static fn () => $map->getString('neg'));
        self::assertException(CborMapException::class, 'Key 1 is not a boolean', static fn () => $map->getBool(1));
        self::assertException(CborMapException::class, "Key 'neg' is not a boolean", static fn () => $map->getBool('neg'));
        self::assertException(CborMapException::class, 'Key 1 is not a list', static fn () => $map->getList(1));
        self::assertException(CborMapException::class, 'Key 5 is not a list', static fn () => $map->getList(5)); // a map is not a list
        self::assertException(CborMapException::class, 'Key 8 is not a map', static fn () => $map->getMap(8)); // a list is not a map
    }

    public function testNonMapValueThrows(): void
    {
        self::assertException(
            CborMapException::class,
            'CBOR value is not a map',
            static fn () => BytesReader::read(
                self::bytesFromHex('01'),
                static fn (BytesReader $reader): CborMap => CborMap::fromBytesReader($reader),
            ),
        );
    }

}
