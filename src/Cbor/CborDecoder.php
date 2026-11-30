<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Cbor;

use ShipMonk\Passkeys\Binary\BytesReader;
use ShipMonk\Passkeys\Binary\BytesReaderException;
use function array_key_exists;
use function bin2hex;
use function dechex;
use function is_int;
use function is_string;
use function preg_match;
use function strlen;
use function substr;

/**
 * Implements decoder for subset of {@link https://www.rfc-editor.org/rfc/rfc8949.html CBOR} that is required by
 * WebAuthn specification.
 *
 * It targets the {@link https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html#ctap2-canonical-cbor-encoding-form CTAP2 canonical CBOR encoding form}:
 * it does not support indefinite-length values, tagged values or floating-point values, and
 * rejects duplicate map keys.
 * It does not, however, fully enforce canonicalness — it accepts non-minimal integer/length
 * encodings and out-of-order map keys. That is deliberate: WebAuthn signature verification does
 * not depend on the exact CBOR byte encoding (COSE keys are re-encoded to DER before use), so
 * decoding leniently is safe here.
 *
 * Byte strings and text strings both decode to a PHP string and are indistinguishable afterwards
 * (text strings are additionally validated as UTF-8). This too is deliberate leniency: no consumer
 * needs to tell the two apart at the same map key, only the decoded value matters.
 *
 * Arrays decode to {@see CborList}. Maps decode to {@see CborMap}, which keeps integer keys apart
 * from string keys: the integer key 1 and the text key "1" are different entries, and neither can
 * replace the other. A plain PHP array would merge them, because PHP turns the string offset "1"
 * into the integer offset 1. Byte-string and text-string keys still share one key space, so
 * {h'61': 1, "a": 2} is a duplicate key.
 *
 * @phpstan-type CborValue int|string|bool|CborList|CborMap|null
 */
final class CborDecoder
{

    /**
     * The maximum nesting depth accepted while decoding. WebAuthn CBOR structures are shallow (an
     * attestation object nests only a couple of levels), so this generous ceiling never rejects
     * legitimate input; it exists solely to stop a maliciously deep value from exhausting the
     * stack — unbounded recursion would crash the process with a fatal error rather than throw.
     */
    private const int MAX_DEPTH = 16;

    /**
     * The maximum number of key bytes that an error message shows. WebAuthn extension identifiers
     * have at most 32 bytes, so a real key always shows in full.
     */
    private const int MAX_KEY_LENGTH_IN_MESSAGE = 32;

    /**
     * @throws InvalidCborException
     */
    public static function decode(
        BytesReader $bytes,
        int $depth = 0,
    ): int|string|bool|CborList|CborMap|null
    {
        if ($depth > self::MAX_DEPTH) {
            throw new InvalidCborException('Maximum CBOR nesting depth of ' . self::MAX_DEPTH . ' exceeded');
        }

        try {
            $byte = $bytes->u8();

            return match ($byte) {
                // positive integer or zero
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17 => $byte,
                0x18 => $bytes->u8(),
                0x19 => $bytes->u16(),
                0x1a => $bytes->u32(),
                0x1b => $bytes->u64(),

                // negative integer
                0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
                0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
                0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37 => ~($byte & 0x1f),
                0x38 => ~$bytes->u8(),
                0x39 => ~$bytes->u16(),
                0x3a => ~$bytes->u32(),
                0x3b => ~$bytes->u64(),

                // byte string
                0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
                0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
                0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57 => $bytes->bytes($byte & 0x1f),
                0x58 => $bytes->bytes($bytes->u8()),
                0x59 => $bytes->bytes($bytes->u16()),
                0x5a => $bytes->bytes($bytes->u32()),
                0x5b => $bytes->bytes($bytes->u64()),

                // utf-8 string
                0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
                0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
                0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77 => $bytes->utf8($byte & 0x1f),
                0x78 => $bytes->utf8($bytes->u8()),
                0x79 => $bytes->utf8($bytes->u16()),
                0x7a => $bytes->utf8($bytes->u32()),
                0x7b => $bytes->utf8($bytes->u64()),

                // array
                0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
                0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
                0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97 => self::decodeArray($bytes, $byte & 0x1f, $depth),
                0x98 => self::decodeArray($bytes, $bytes->u8(), $depth),
                0x99 => self::decodeArray($bytes, $bytes->u16(), $depth),
                0x9a => self::decodeArray($bytes, $bytes->u32(), $depth),
                0x9b => self::decodeArray($bytes, $bytes->u64(), $depth),

                // map
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
                0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
                0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7 => self::decodeMap($bytes, $byte & 0x1f, $depth),
                0xb8 => self::decodeMap($bytes, $bytes->u8(), $depth),
                0xb9 => self::decodeMap($bytes, $bytes->u16(), $depth),
                0xba => self::decodeMap($bytes, $bytes->u32(), $depth),
                0xbb => self::decodeMap($bytes, $bytes->u64(), $depth),

                // literal
                0xf4 => false,
                0xf5 => true,
                0xf6 => null,

                // unsupported
                0xf9, 0xfa, 0xfb => throw new InvalidCborException('Floating-point values are not supported'),
                default => throw new InvalidCborException(self::describeRejectedInitialByte($byte)),
            };

        } catch (BytesReaderException $e) {
            throw new InvalidCborException($e->getMessage(), 0, $e);
        }
    }

    /**
     * Gives the reason why {@see self::decode()} rejects an initial byte that none of its arms
     * accepts. Additional information 28–30 is reserved, and additional information 31 is
     * malformed for major types 0, 1, 6 and 7 (for major type 7 it is the "break" stop code, which
     * can only end an indefinite-length item). The decoder does not accept such items.
     *
     * @see https://www.rfc-editor.org/rfc/rfc8949.html#section-3
     */
    private static function describeRejectedInitialByte(int $byte): string
    {
        $majorType = $byte >> 5;
        $additionalInformation = $byte & 0x1f;

        return match (true) {
            $additionalInformation === 31 && $majorType >= 2 && $majorType <= 5 => 'Indefinite-length values are not supported',
            $additionalInformation >= 28 => 'Malformed CBOR initial byte 0x' . dechex($byte),
            $majorType === 6 => 'Tagged values are not supported',
            default => 'Unrecognized simple value byte 0x' . dechex($byte),
        };
    }

    /**
     * @throws InvalidCborException
     */
    private static function decodeArray(
        BytesReader $bytes,
        int $length,
        int $depth,
    ): CborList
    {
        $items = [];

        while ($length-- > 0) {
            $items[] = self::decode($bytes, $depth + 1);
        }

        return new CborList($items);
    }

    /**
     * @throws InvalidCborException
     */
    private static function decodeMap(
        BytesReader $bytes,
        int $length,
        int $depth,
    ): CborMap
    {
        $intKeyed = [];
        $stringKeyed = [];

        while ($length-- > 0) {
            $key = self::decode($bytes, $depth + 1);
            $value = self::decode($bytes, $depth + 1);

            if (is_int($key)) {
                if (array_key_exists($key, $intKeyed)) {
                    throw new InvalidCborException("Duplicate CBOR map key {$key}");
                }

                $intKeyed[$key] = $value;

            } elseif (is_string($key)) {
                if (array_key_exists($key, $stringKeyed)) {
                    throw new InvalidCborException('Duplicate CBOR map key ' . self::describeStringKey($key));
                }

                $stringKeyed[$key] = $value;

            } else {
                throw new InvalidCborException('Invalid CBOR map key type');
            }
        }

        return new CborMap($intKeyed, $stringKeyed);
    }

    /**
     * Formats a decoded string key for an error message. The key comes from untrusted input, and a
     * byte-string key can contain any bytes: invalid UTF-8, line breaks, or megabytes of data. So
     * the message shows printable ASCII as 'key', and other bytes as hex in CBOR diagnostic
     * notation (h'00ff'). A key longer than {@see self::MAX_KEY_LENGTH_IN_MESSAGE} bytes is cut and
     * ends with "...". The message thus stays one short line of valid UTF-8.
     */
    private static function describeStringKey(string $key): string
    {
        $shownKey = substr($key, 0, self::MAX_KEY_LENGTH_IN_MESSAGE);
        $cutMarker = strlen($key) > self::MAX_KEY_LENGTH_IN_MESSAGE ? '...' : '';

        return preg_match('/\A[\x20-\x7e]*\z/', $shownKey) === 1
            ? "'{$shownKey}{$cutMarker}'"
            : "h'" . bin2hex($shownKey) . "{$cutMarker}'";
    }

}
