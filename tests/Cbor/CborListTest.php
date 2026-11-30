<?php declare(strict_types = 1);

namespace ShipMonk\PasskeysTests\Cbor;

use PHPUnit\Framework\Attributes\CoversClass;
use ShipMonk\Passkeys\Binary\BytesReader;
use ShipMonk\Passkeys\Cbor\CborList;
use ShipMonk\Passkeys\Cbor\CborMap;
use ShipMonk\Passkeys\Cbor\CborMapException;
use ShipMonk\PasskeysTests\PasskeysTestCase;

#[CoversClass(CborList::class)]
final class CborListTest extends PasskeysTestCase
{

    /**
     * A CBOR map {1: [...]} with a list of mixed item types:
     *   0 => 2 (int)
     *   1 => "abc" (text string)
     *   2 => h'0102' (byte string)
     *   3 => true
     *   4 => false
     *   5 => {1: 2} (map)
     *   6 => [3] (nested list)
     *   7 => null
     *   8 => -1 (int)
     */
    private const string SAMPLE_LIST_HEX = 'a1 01 89 02 63 61 62 63 42 01 02 f5 f4 a1 01 02 81 03 f6 20';

    private static function sampleList(): CborList
    {
        return self::listFromHex(self::SAMPLE_LIST_HEX);
    }

    /**
     * A list is read through a map, as in real input.
     */
    private static function listFromHex(string $hex): CborList
    {
        return BytesReader::read(
            self::bytesFromHex($hex),
            static fn (BytesReader $reader): CborMap => CborMap::fromBytesReader($reader),
        )->getList(1);
    }

    public function testCount(): void
    {
        self::assertCount(9, self::sampleList());
        self::assertCount(0, self::listFromHex('a1 01 80')); // {1: []}
    }

    public function testTypedGetters(): void
    {
        $list = self::sampleList();

        self::assertSame(2, $list->getInt(0));
        self::assertSame('abc', $list->getString(1));
        self::assertSame("\x01\x02", $list->getString(2)); // byte strings decode to plain strings too
        self::assertTrue($list->getBool(3));
        self::assertFalse($list->getBool(4));
        self::assertSame(2, $list->getMap(5)->getInt(1));
        self::assertSame(3, $list->getList(6)->getInt(0));
        self::assertSame(-1, $list->getInt(8));
    }

    public function testMissingIndexThrows(): void
    {
        $list = self::sampleList();

        self::assertException(CborMapException::class, 'Index 9 not found', static fn () => $list->getInt(9));
        self::assertException(CborMapException::class, 'Index -1 not found', static fn () => $list->getInt(-1));
        self::assertException(CborMapException::class, 'Index 0 not found', static fn () => self::listFromHex('a1 01 80')->getInt(0));
    }

    public function testWrongTypeThrows(): void
    {
        $list = self::sampleList();

        self::assertException(CborMapException::class, 'Index 1 is not an integer', static fn () => $list->getInt(1));
        self::assertException(CborMapException::class, 'Index 0 is not a string', static fn () => $list->getString(0));
        self::assertException(CborMapException::class, 'Index 0 is not a boolean', static fn () => $list->getBool(0));
        self::assertException(CborMapException::class, 'Index 7 is not a boolean', static fn () => $list->getBool(7)); // null is not a boolean
        self::assertException(CborMapException::class, 'Index 6 is not a map', static fn () => $list->getMap(6)); // a list is not a map
        self::assertException(CborMapException::class, 'Index 5 is not a list', static fn () => $list->getList(5)); // a map is not a list
    }

}
