<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Cbor;

use ShipMonk\Passkeys\Binary\BytesReader;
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
 *
 * A CBOR array is not a map: {@see self::getMap()} rejects it. For a field that the specification
 * allows to be either, use {@see self::getMapOrArray()}.
 *
 * Public API like {@see \ShipMonk\Passkeys\Json\JsonObject}: callers read authenticator extension
 * outputs ({@see \ShipMonk\Passkeys\Credential\AuthenticatorData::$extensions}) and attestation
 * statements ({@see \ShipMonk\Passkeys\Credential\AttestationObject::$attStmt}) through it.
 *
 * @phpstan-import-type CborValue from CborDecoder
 * @api
 */
final readonly class CborMap
{

    /**
     * @param array<int, CborValue>       $intKeyed    values under integer keys
     * @param array<array-key, CborValue> $stringKeyed values under byte-string or text-string keys (PHP
     *                                                 stores a numeric string key such as "1" as an int)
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
        $value = $this->getMixed($key);

        if (!$value instanceof self) {
            throw new CborMapException("Key '$key' is not a map");
        }

        return $value;
    }

    /**
     * For a field that may be either a map or an array, such as an attestation statement
     * (WebAuthn §6.5.4). A CBOR array decodes to a PHP list.
     *
     * @return self|list<mixed>
     *
     * @throws CborMapException
     */
    public function getMapOrArray(int|string $key): self|array
    {
        $value = $this->getMixed($key);

        if (!$value instanceof self && !is_array($value)) {
            throw new CborMapException("Key '$key' is not a map or an array");
        }

        return $value;
    }

    /**
     * @return CborValue
     *
     * @throws CborMapException
     */
    private function getMixed(int|string $key): int|string|bool|array|self|null
    {
        $entries = $this->entriesFor($key);

        if (!array_key_exists($key, $entries)) {
            throw new CborMapException("Key '$key' not found");
        }

        return $entries[$key];
    }

    /**
     * @return array<array-key, CborValue>
     */
    private function entriesFor(int|string $key): array
    {
        return is_int($key) ? $this->intKeyed : $this->stringKeyed;
    }

}
