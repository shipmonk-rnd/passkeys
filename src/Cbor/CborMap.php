<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Cbor;

use ShipMonk\Passkeys\Binary\BytesReader;
use function array_key_exists;
use function is_bool;
use function is_int;
use function is_string;

/**
 * A decoded CBOR map, read by key with typed getters. A CBOR array is not a map.
 *
 * Integer keys and string keys are separate: the integer key 1 and the text key "1" are two
 * different entries. A plain PHP array cannot keep them apart, because PHP turns the numeric string
 * offset "1" into the integer offset 1. So each kind of key has its own array. Error messages show
 * an integer key without quotes (1) and a string key in quotes ('1').
 *
 * Byte-string and text-string keys share one key space, because both decode to a PHP string (see
 * {@see CborDecoder}): a lookup of the text key "a" also finds the byte-string key h'61'.
 *
 * @api
 */
final readonly class CborMap
{

    /**
     * @param array<int, int|string|bool|CborList|CborMap|null>       $intKeyed    values under integer keys
     * @param array<array-key, int|string|bool|CborList|CborMap|null> $stringKeyed values under byte-string or text-string keys (PHP
     *                                                                             stores a numeric string key such as "1" as an int)
     *
     * @internal read maps with {@see self::fromBytesReader()}
     */
    public function __construct(
        private array $intKeyed,
        private array $stringKeyed,
    )
    {
    }

    /**
     * @throws CborMapException
     * @throws InvalidCborException
     */
    public static function fromBytesReader(BytesReader $bytesReader): self
    {
        $value = CborDecoder::decode($bytesReader);

        if (!$value instanceof self) {
            throw new CborMapException('CBOR value is not a map');
        }

        return $value;
    }

    public function has(int|string $key): bool
    {
        return array_key_exists($key, $this->entriesFor($key));
    }

    public function isEmpty(): bool
    {
        return $this->intKeyed === [] && $this->stringKeyed === [];
    }

    /**
     * @throws CborMapException
     */
    public function getInt(int|string $key): int
    {
        $value = $this->getValue($key);

        if (!is_int($value)) {
            throw new CborMapException('Key ' . self::describeKey($key) . ' is not an integer');
        }

        return $value;
    }

    /**
     * CBOR byte strings and text strings both decode to a PHP string (see {@see CborDecoder}),
     * so this serves fields of either kind; for a byte-string field it returns the raw bytes.
     *
     * @throws CborMapException
     */
    public function getString(int|string $key): string
    {
        $value = $this->getValue($key);

        if (!is_string($value)) {
            throw new CborMapException('Key ' . self::describeKey($key) . ' is not a string');
        }

        return $value;
    }

    /**
     * @throws CborMapException
     */
    public function getBool(int|string $key): bool
    {
        $value = $this->getValue($key);

        if (!is_bool($value)) {
            throw new CborMapException('Key ' . self::describeKey($key) . ' is not a boolean');
        }

        return $value;
    }

    /**
     * @throws CborMapException
     */
    public function getMap(int|string $key): self
    {
        $value = $this->getValue($key);

        if (!$value instanceof self) {
            throw new CborMapException('Key ' . self::describeKey($key) . ' is not a map');
        }

        return $value;
    }

    /**
     * @throws CborMapException
     */
    public function getList(int|string $key): CborList
    {
        $value = $this->getValue($key);

        if (!$value instanceof CborList) {
            throw new CborMapException('Key ' . self::describeKey($key) . ' is not a list');
        }

        return $value;
    }

    /**
     * @throws CborMapException
     */
    private function getValue(int|string $key): int|string|bool|CborList|CborMap|null
    {
        $entries = $this->entriesFor($key);

        if (!array_key_exists($key, $entries)) {
            throw new CborMapException('Key ' . self::describeKey($key) . ' not found');
        }

        return $entries[$key];
    }

    /**
     * @return array<array-key, int|string|bool|CborList|CborMap|null>
     */
    private function entriesFor(int|string $key): array
    {
        return is_int($key) ? $this->intKeyed : $this->stringKeyed;
    }

    private static function describeKey(int|string $key): string
    {
        return is_int($key) ? "{$key}" : "'{$key}'";
    }

}
