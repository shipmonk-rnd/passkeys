<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Cbor;

use Countable;
use function array_key_exists;
use function count;
use function is_bool;
use function is_int;
use function is_string;

/**
 * A decoded CBOR array, read by index with typed getters. A CBOR map is not a list.
 *
 * A list is read through {@see CborMap::getList()}, so its getters throw the same
 * {@see CborMapException} as the getters of the map.
 *
 * @phpstan-import-type CborValue from CborDecoder
 * @api
 */
final readonly class CborList implements Countable
{

    /**
     * @param list<CborValue> $items
     *
     * @internal read lists with {@see CborMap::getList()}
     */
    public function __construct(
        private array $items,
    )
    {
    }

    /**
     * @return non-negative-int
     */
    public function count(): int
    {
        return count($this->items);
    }

    /**
     * @throws CborMapException
     */
    public function getInt(int $index): int
    {
        $value = $this->getValue($index);

        if (!is_int($value)) {
            throw new CborMapException("Index {$index} is not an integer");
        }

        return $value;
    }

    /**
     * CBOR byte strings and text strings both decode to a PHP string (see {@see CborDecoder}),
     * so this serves items of either kind; for a byte-string item it returns the raw bytes.
     *
     * @throws CborMapException
     */
    public function getString(int $index): string
    {
        $value = $this->getValue($index);

        if (!is_string($value)) {
            throw new CborMapException("Index {$index} is not a string");
        }

        return $value;
    }

    /**
     * @throws CborMapException
     */
    public function getBool(int $index): bool
    {
        $value = $this->getValue($index);

        if (!is_bool($value)) {
            throw new CborMapException("Index {$index} is not a boolean");
        }

        return $value;
    }

    /**
     * @throws CborMapException
     */
    public function getMap(int $index): CborMap
    {
        $value = $this->getValue($index);

        if (!$value instanceof CborMap) {
            throw new CborMapException("Index {$index} is not a map");
        }

        return $value;
    }

    /**
     * @throws CborMapException
     */
    public function getList(int $index): self
    {
        $value = $this->getValue($index);

        if (!$value instanceof self) {
            throw new CborMapException("Index {$index} is not a list");
        }

        return $value;
    }

    /**
     * @return CborValue
     *
     * @throws CborMapException
     */
    private function getValue(int $index): int|string|bool|CborList|CborMap|null
    {
        if (!array_key_exists($index, $this->items)) {
            throw new CborMapException("Index {$index} not found");
        }

        return $this->items[$index];
    }

}
