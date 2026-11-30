<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Cbor;

use RuntimeException;

/**
 * Thrown when well-formed CBOR does not have the expected shape: the value is not a map, or a
 * {@see CborMap} or {@see CborList} has no entry at the given key or index, or the entry has
 * another type.
 */
final class CborMapException extends RuntimeException
{

}
