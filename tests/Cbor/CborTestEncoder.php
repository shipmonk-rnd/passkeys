<?php declare(strict_types = 1);

namespace ShipMonk\PasskeysTests\Cbor;

use LogicException;
use ShipMonk\Passkeys\Cbor\CborEncoder;
use function chr;
use function count;
use function implode;
use function is_int;

/**
 * Builds CBOR test fixtures (COSE keys, attestation objects) on top of {@see CborEncoder},
 * adding the encodings only tests need: arrays and integer-keyed maps.
 */
final class CborTestEncoder
{

    /**
     * Major type 0/1: a (signed) integer.
     */
    public static function int(int $value): string
    {
        return CborEncoder::encodeInt($value);
    }

    /**
     * Major type 2: a byte string.
     */
    public static function byteString(string $bytes): string
    {
        return CborEncoder::encodeByteString($bytes);
    }

    /**
     * Major type 3: a UTF-8 text string.
     */
    public static function textString(string $text): string
    {
        return CborEncoder::encodeTextString($text);
    }

    /**
     * Major type 4: an array of already-encoded items. Fewer than 24 items, so the count fits in the
     * initial byte.
     *
     * @param list<string> $items
     */
    public static function array(array $items): string
    {
        if (count($items) >= 24) {
            throw new LogicException('CborTestEncoder::array() supports fewer than 24 items');
        }

        return chr(0x80 | count($items)) . implode('', $items);
    }

    /**
     * Major type 5: a map of already-encoded (key, value) byte pairs, kept in the given order.
     *
     * @param list<array{string, string}> $pairs
     */
    public static function map(array $pairs): string
    {
        return CborEncoder::encodeMap($pairs);
    }

    /**
     * An integer-keyed map, as used by COSE keys: integer values encode as CBOR
     * integers, string values as CBOR byte strings.
     *
     * @param array<int, int|string> $entries
     */
    public static function intMap(array $entries): string
    {
        $pairs = [];

        foreach ($entries as $key => $value) {
            $pairs[] = [self::int($key), is_int($value) ? self::int($value) : self::byteString($value)];
        }

        return self::map($pairs);
    }

}
