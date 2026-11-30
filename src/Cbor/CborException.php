<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Cbor;

use RuntimeException;

/**
 * Thrown when CBOR input is not valid, is forbidden in the CTAP2 canonical CBOR encoding form, is
 * not supported by {@see CborDecoder}, or does not have the expected shape: the value is not a map,
 * or a {@see CborMap} or {@see CborList} has no entry at the given key or index, or the entry has
 * another type.
 */
final class CborException extends RuntimeException
{

}
