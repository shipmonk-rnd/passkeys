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
     *   "neg" => -1 (int, text key)
     */
    private const string SAMPLE_MAP_HEX = 'a5 01 02 03 63 61 62 63 04 44 01 02 03 04 05 a1 01 02 63 6e 65 67 20';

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
        self::assertException(CborMapException::class, "Key '1' not found", static fn () => $map->getInt(1));
    }

    public function testIntegerKeyIsNotFoundAsNumericTextKey(): void
    {
        $map = self::mapFromHex('a1 01 02'); // {1: 2}

        self::assertTrue($map->has(1));
        self::assertFalse($map->has('1'));
        self::assertSame(2, $map->getInt(1));
        self::assertException(CborMapException::class, "Key '1' not found", static fn () => $map->getInt('1'));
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

        self::assertException(CborMapException::class, "Key '1' is not a map", static fn () => $map->getMap(1));
        self::assertException(CborMapException::class, "Key '2' is not a map", static fn () => $map->getMap(2));
    }

    public function testGetMapOrArray(): void
    {
        $map = self::mapFromHex('a3 01 82 05 a0 02 a1 03 04 06 07'); // {1: [5, {}], 2: {3: 4}, 6: 7}

        $array = $map->getMapOrArray(1);
        self::assertIsList($array);
        self::assertCount(2, $array);
        self::assertSame(5, $array[0]);
        self::assertInstanceOf(CborMap::class, $array[1]);
        self::assertTrue($array[1]->isEmpty());

        $nestedMap = $map->getMapOrArray(2);
        self::assertInstanceOf(CborMap::class, $nestedMap);
        self::assertSame(4, $nestedMap->getInt(3));

        self::assertException(CborMapException::class, "Key '6' is not a map or an array", static fn () => $map->getMapOrArray(6));
        self::assertException(CborMapException::class, "Key '9' not found", static fn () => $map->getMapOrArray(9));
    }

    public function testMissingKeyThrows(): void
    {
        self::assertException(
            CborMapException::class,
            "Key '99' not found",
            static fn () => self::sampleMap()->getInt(99),
        );
    }

    public function testWrongTypeThrows(): void
    {
        $map = self::sampleMap();

        self::assertException(CborMapException::class, "Key '1' is not a string", static fn () => $map->getString(1));
        self::assertException(CborMapException::class, "Key '3' is not an integer", static fn () => $map->getInt(3));
        self::assertException(CborMapException::class, "Key '1' is not a map", static fn () => $map->getMap(1));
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
