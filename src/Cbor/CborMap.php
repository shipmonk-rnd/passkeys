<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Cbor;

use ShipMonk\Passkeys\Binary\BytesReader;
use function array_is_list;
use function array_key_exists;
use function is_array;
use function is_int;
use function is_string;

/**
 * A decoded CBOR map, read by key with typed getters.
 *
 * Integer keys and string keys are separate: the integer key 1 and the text key "1" are two
 * different entries, as in CBOR itself. A plain PHP array cannot keep them apart, because PHP turns
 * the numeric string offset "1" into the integer offset 1. So each kind of key has its own array.
 */
final readonly class CborMap
{

    /**
     * @param array<int, mixed>       $intKeyed    values under integer keys
     * @param array<array-key, mixed> $stringKeyed values under byte-string or text-string keys (PHP
     *                                             stores a numeric string key such as "1" as an int)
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
        return self::fromDecodedValue(CborDecoder::decode($bytesReader))
            ?? throw new CborMapException('CBOR value is not a map');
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
        $value = $this->getMixed($key);

        if (!is_int($value)) {
            throw new CborMapException("Key '$key' is not an integer");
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
        $value = $this->getMixed($key);

        if (!is_string($value)) {
            throw new CborMapException("Key '$key' is not a string");
        }

        return $value;
    }

    /**
     * @throws CborMapException
     */
    public function getMap(int|string $key): self
    {
        return self::fromDecodedValue($this->getMixed($key))
            ?? throw new CborMapException("Key '$key' is not a map");
    }

    /**
     * A CBOR array (decoded as a PHP list) is also accepted as a map, keyed by index. WebAuthn lets
     * an attestation statement be an array (the `compound` format, §8.9), and reading it as a map
     * lets the caller report its format as unsupported instead of failing to parse the attestation
     * object.
     */
    private static function fromDecodedValue(mixed $value): ?self
    {
        return match (true) {
            $value instanceof self => $value,
            is_array($value) && array_is_list($value) => new self($value, []),
            default => null,
        };
    }

    /**
     * @throws CborMapException
     */
    private function getMixed(int|string $key): mixed
    {
        $entries = $this->entriesFor($key);

        if (!array_key_exists($key, $entries)) {
            throw new CborMapException("Key '$key' not found");
        }

        return $entries[$key];
    }

    /**
     * @return array<array-key, mixed>
     */
    private function entriesFor(int|string $key): array
    {
        return is_int($key) ? $this->intKeyed : $this->stringKeyed;
    }

}
