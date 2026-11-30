<?php declare(strict_types = 1);

namespace ShipMonk\PasskeysTests\Cose;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use ShipMonk\Passkeys\Cose\CoseAkpKey;
use ShipMonk\Passkeys\Cose\CoseAlgorithmIdentifier;
use ShipMonk\Passkeys\Cose\CoseEc2Key;
use ShipMonk\Passkeys\Cose\CoseKey;
use ShipMonk\Passkeys\Cose\CoseKeyException;
use ShipMonk\Passkeys\Cose\CoseOkpKey;
use ShipMonk\Passkeys\Cose\CoseRsaKey;
use ShipMonk\PasskeysTests\CryptoTestCase;
use function bin2hex;
use function str_pad;
use function str_repeat;

#[CoversClass(CoseKey::class)]
#[CoversClass(CoseEc2Key::class)]
#[CoversClass(CoseOkpKey::class)]
#[CoversClass(CoseRsaKey::class)]
#[CoversClass(CoseAkpKey::class)]
final class CoseKeyTest extends CryptoTestCase
{

    /**
     * @return iterable<string, array{CoseAlgorithmIdentifier::*, class-string<CoseKey>}>
     */
    public static function provideAlgorithms(): iterable
    {
        yield 'P-256 / ES256' => [CoseAlgorithmIdentifier::ES256, CoseEc2Key::class];
        yield 'P-384 / ES384' => [CoseAlgorithmIdentifier::ES384, CoseEc2Key::class];
        yield 'P-521 / ES512' => [CoseAlgorithmIdentifier::ES512, CoseEc2Key::class];
        yield 'RSA / RS256' => [CoseAlgorithmIdentifier::RS256, CoseRsaKey::class];
        yield 'Ed25519 / EdDSA' => [CoseAlgorithmIdentifier::EdDSA, CoseOkpKey::class];
        yield 'Ed448' => [CoseAlgorithmIdentifier::Ed448, CoseOkpKey::class];
        yield 'ML-DSA-44' => [CoseAlgorithmIdentifier::ML_DSA_44, CoseAkpKey::class];
        yield 'ML-DSA-65' => [CoseAlgorithmIdentifier::ML_DSA_65, CoseAkpKey::class];
        yield 'ML-DSA-87' => [CoseAlgorithmIdentifier::ML_DSA_87, CoseAkpKey::class];
    }

    /**
     * The test environment has OpenSSL 3.5 or later; with an older OpenSSL this is false and the
     * ML-DSA tests fail.
     */
    public function testMlDsaIsSupported(): void
    {
        self::assertTrue(CoseAkpKey::isSupported());
    }

    /**
     * {@see CoseKey::toBytes()} then {@see CoseKey::fromBytes()} must reconstruct an equivalent key
     * (same type, same key material) and re-encode to the same bytes — this is the round-trip a
     * relying party relies on to persist and later load a credential's public key.
     *
     * @param CoseAlgorithmIdentifier::* $alg
     * @param class-string<CoseKey>      $expectedClass
     */
    #[DataProvider('provideAlgorithms')]
    public function testToBytesRoundTrips(
        int $alg,
        string $expectedClass,
    ): void
    {
        [$coseKey] = self::generateCoseKeyPair($alg);

        $restored = CoseKey::fromBytes($coseKey->toBytes());

        self::assertInstanceOf($expectedClass, $restored);
        self::assertSame(
            bin2hex($coseKey->toBytes()),
            bin2hex($restored->toBytes()),
        );
    }

    public function testFromBytesRejectsMalformedCbor(): void
    {
        self::assertException(
            CoseKeyException::class,
            'Malformed COSE key',
            static fn () => CoseKey::fromBytes(self::bytesFromHex('ff')),
        );
    }

    /**
     * CBOR that decodes cleanly but is not a map is a distinct failure from undecodable CBOR, and
     * has to be repacked the same way rather than escaping as a CborException.
     */
    public function testFromBytesRejectsCborThatIsNotAMap(): void
    {
        self::assertException(
            CoseKeyException::class,
            'Malformed COSE key',
            static fn () => CoseKey::fromBytes(self::bytesFromHex('01')),
        );
    }

    public function testFromBytesRejectsTrailingBytes(): void
    {
        [$coseKey] = self::generateCoseKeyPair(CoseAlgorithmIdentifier::ES256);
        $withTrailingByte = $coseKey->toBytes() . "\x00";

        self::assertException(
            CoseKeyException::class,
            'Malformed COSE key',
            static fn () => CoseKey::fromBytes($withTrailingByte),
        );
    }

    /**
     * WebAuthn §6.5.1 allows only the required COSE key parameters and "alg", and all of them have
     * integer labels. Text labels that look like them ("1", "3", "-1", "-2") are different keys, so
     * such a key has no "kty" and must not load as a valid key.
     */
    public function testFromBytesRejectsNumericTextLabels(): void
    {
        [$coseKey] = self::generateCoseKeyPair(CoseAlgorithmIdentifier::EdDSA);
        self::assertInstanceOf(CoseOkpKey::class, $coseKey);

        $integerLabels = "\xa4"
            . "\x01\x01" // 1 (kty): OKP
            . "\x03\x27" // 3 (alg): EdDSA (-8)
            . "\x20\x06" // -1 (crv): Ed25519
            . "\x21\x58\x20" . $coseKey->x; // -2 (x)

        $textLabels = "\xa4"
            . "\x61" . '1' . "\x01"
            . "\x61" . '3' . "\x27"
            . "\x62" . '-1' . "\x06"
            . "\x62" . '-2' . "\x58\x20" . $coseKey->x;

        self::assertInstanceOf(CoseOkpKey::class, CoseKey::fromBytes($integerLabels));
        self::assertException(
            CoseKeyException::class,
            'Malformed COSE key',
            static fn () => CoseKey::fromBytes($textLabels),
        );
    }

    /**
     * @param array<int, int|string> $entries
     */
    #[DataProvider('provideInvalidKeys')]
    public function testFromCborMapRejectsInvalidKeys(
        string $expectedMessage,
        array $entries,
    ): void
    {
        self::assertException(
            CoseKeyException::class,
            $expectedMessage,
            static fn () => CoseKey::fromCborMap(self::cborMap($entries)),
        );
    }

    /**
     * The size ceilings are checked on the numeric values, so the stored parameters must be the
     * trimmed bytes too — otherwise leading zero bytes could smuggle an arbitrarily large
     * bytestring into storage past the checks.
     */
    public function testRsaKeyNormalizesLeadingZeros(): void
    {
        $modulus = str_pad('', 256, "\x01");
        $exponent = "\x01\x00\x01";

        $padded = CoseKey::fromCborMap(self::cborMap([
            1 => CoseRsaKey::KTY,
            3 => CoseAlgorithmIdentifier::RS256,
            -1 => str_pad('', 16, "\x00") . $modulus,
            -2 => "\x00\x00" . $exponent,
        ]));
        $trimmed = CoseKey::fromCborMap(self::cborMap([
            1 => CoseRsaKey::KTY,
            3 => CoseAlgorithmIdentifier::RS256,
            -1 => $modulus,
            -2 => $exponent,
        ]));

        self::assertSame(
            bin2hex($trimmed->toBytes()),
            bin2hex($padded->toBytes()),
        );
    }

    /**
     * The RSA public exponent is a big-endian integer, so its parity is decided by its *last* byte.
     * 0x0201 (513) is odd and perfectly valid despite starting with an even byte — reading the
     * wrong end would reject it.
     */
    public function testRsaExponentParityIsReadFromItsLastByte(): void
    {
        $key = CoseKey::fromCborMap(self::cborMap([
            1 => CoseRsaKey::KTY,
            3 => CoseAlgorithmIdentifier::RS256,
            -1 => str_pad('', 256, "\x01"),
            -2 => "\x02\x01",
        ]));

        self::assertInstanceOf(CoseRsaKey::class, $key);

        // The mirror image: an odd leading byte does not make an even exponent acceptable.
        self::assertException(
            CoseKeyException::class,
            'RSA public exponent must be an odd integer greater than 1',
            static fn () => CoseKey::fromCborMap(self::cborMap([
                1 => CoseRsaKey::KTY,
                3 => CoseAlgorithmIdentifier::RS256,
                -1 => str_pad('', 256, "\x01"),
                -2 => "\x01\x02",
            ])),
        );
    }

    /**
     * The RSA size ceilings are inclusive, so a modulus of exactly 8192 bits and an exponent of
     * exactly 64 bits are still accepted — one byte more is what gets rejected above.
     *
     * @param array<int, int|string> $entries
     */
    #[DataProvider('provideKeysAtTheSizeLimits')]
    public function testFromCborMapAcceptsKeysExactlyAtTheSizeLimits(array $entries): void
    {
        self::assertInstanceOf(CoseRsaKey::class, CoseKey::fromCborMap(self::cborMap($entries)));
    }

    /**
     * @return iterable<string, array{array<int, int|string>}>
     */
    public static function provideKeysAtTheSizeLimits(): iterable
    {
        yield 'RSA modulus of exactly 8192 bits' => [
            [1 => CoseRsaKey::KTY, 3 => CoseAlgorithmIdentifier::RS256, -1 => str_pad('', 1_024, "\x01"), -2 => "\x01\x00\x01"],
        ];

        yield 'RSA exponent of exactly 64 bits' => [
            [1 => CoseRsaKey::KTY, 3 => CoseAlgorithmIdentifier::RS256, -1 => str_pad('', 256, "\x01"), -2 => str_pad('', 8, "\x01")],
        ];

        yield 'RSA modulus of exactly 2048 bits' => [
            [1 => CoseRsaKey::KTY, 3 => CoseAlgorithmIdentifier::RS256, -1 => str_pad('', 256, "\x01"), -2 => "\x01\x00\x01"],
        ];
    }

    /**
     * @return iterable<string, array{string, array<int, int|string>}>
     */
    public static function provideInvalidKeys(): iterable
    {
        $x = str_pad('', 32, "\x01");
        $y = str_pad('', 32, "\x02");

        yield 'unsupported key type' => [
            'Unsupported COSE key type 99',
            [1 => 99, 3 => CoseAlgorithmIdentifier::ES256],
        ];

        yield 'unsupported EC2 algorithm' => [
            'Unsupported EC2 algorithm -999',
            [1 => CoseEc2Key::KTY, 3 => -999, -1 => CoseEc2Key::CRV_P256, -2 => $x, -3 => $y],
        ];

        yield 'EC2 curve mismatch' => [
            'EC2 algorithm -7 requires curve 1, got 2',
            [1 => CoseEc2Key::KTY, 3 => CoseAlgorithmIdentifier::ES256, -1 => CoseEc2Key::CRV_P384, -2 => $x, -3 => $y],
        ];

        yield 'EC2 wrong x length' => [
            'EC2 curve 1 requires 32-byte coordinates',
            [1 => CoseEc2Key::KTY, 3 => CoseAlgorithmIdentifier::ES256, -1 => CoseEc2Key::CRV_P256, -2 => 'short', -3 => $y],
        ];

        yield 'EC2 wrong y length' => [
            'EC2 curve 1 requires 32-byte coordinates',
            [1 => CoseEc2Key::KTY, 3 => CoseAlgorithmIdentifier::ES256, -1 => CoseEc2Key::CRV_P256, -2 => $x, -3 => 'short'],
        ];

        $rsaModulus = str_pad('', 256, "\x01");

        yield 'unsupported RSA algorithm' => [
            'Unsupported RSA algorithm -7',
            [1 => CoseRsaKey::KTY, 3 => CoseAlgorithmIdentifier::ES256, -1 => $rsaModulus, -2 => "\x01\x00\x01"],
        ];

        yield 'RSA modulus too small' => [
            'RSA modulus must be at least 2048 bits',
            [1 => CoseRsaKey::KTY, 3 => CoseAlgorithmIdentifier::RS256, -1 => str_pad('', 128, "\x01"), -2 => "\x01\x00\x01"],
        ];

        yield 'RSA modulus too large' => [
            'RSA modulus must be at most 8192 bits',
            [1 => CoseRsaKey::KTY, 3 => CoseAlgorithmIdentifier::RS256, -1 => str_pad('', 1_025, "\x01"), -2 => "\x01\x00\x01"],
        ];

        yield 'RSA exponent of one (forgeable)' => [
            'RSA public exponent must be an odd integer greater than 1',
            [1 => CoseRsaKey::KTY, 3 => CoseAlgorithmIdentifier::RS256, -1 => $rsaModulus, -2 => "\x01"],
        ];

        yield 'RSA even exponent' => [
            'RSA public exponent must be an odd integer greater than 1',
            [1 => CoseRsaKey::KTY, 3 => CoseAlgorithmIdentifier::RS256, -1 => $rsaModulus, -2 => "\x02"],
        ];

        yield 'RSA empty exponent' => [
            'RSA public exponent must be an odd integer greater than 1',
            [1 => CoseRsaKey::KTY, 3 => CoseAlgorithmIdentifier::RS256, -1 => $rsaModulus, -2 => ''],
        ];

        yield 'RSA exponent too large' => [
            'RSA public exponent must be at most 64 bits',
            [1 => CoseRsaKey::KTY, 3 => CoseAlgorithmIdentifier::RS256, -1 => $rsaModulus, -2 => str_pad('', 9, "\x01")],
        ];

        yield 'unsupported OKP algorithm' => [
            'Unsupported OKP algorithm -7',
            [1 => CoseOkpKey::KTY, 3 => CoseAlgorithmIdentifier::ES256, -1 => CoseOkpKey::CRV_ED25519, -2 => $x],
        ];

        yield 'unsupported OKP curve' => [
            'OKP algorithm -8 requires curve 6, got 99',
            [1 => CoseOkpKey::KTY, 3 => CoseAlgorithmIdentifier::EdDSA, -1 => 99, -2 => $x],
        ];

        yield 'OKP fully-specified algorithm / curve mismatch' => [
            'OKP algorithm -53 requires curve 7, got 6',
            [1 => CoseOkpKey::KTY, 3 => CoseAlgorithmIdentifier::Ed448, -1 => CoseOkpKey::CRV_ED25519, -2 => $x],
        ];

        yield 'OKP generic EdDSA with Ed448 curve (WebAuthn §5.8.5 requires Ed25519)' => [
            'OKP algorithm -8 requires curve 6, got 7',
            [1 => CoseOkpKey::KTY, 3 => CoseAlgorithmIdentifier::EdDSA, -1 => CoseOkpKey::CRV_ED448, -2 => $x],
        ];

        yield 'OKP wrong Ed25519 key length' => [
            'OKP curve 6 requires 32-byte public key',
            [1 => CoseOkpKey::KTY, 3 => CoseAlgorithmIdentifier::EdDSA, -1 => CoseOkpKey::CRV_ED25519, -2 => 'short'],
        ];

        yield 'OKP wrong Ed448 key length' => [
            'OKP curve 7 requires 57-byte public key',
            [1 => CoseOkpKey::KTY, 3 => CoseAlgorithmIdentifier::Ed448, -1 => CoseOkpKey::CRV_ED448, -2 => $x],
        ];

        yield 'unsupported AKP algorithm' => [
            'Unsupported AKP algorithm -7',
            [1 => CoseAkpKey::KTY, 3 => CoseAlgorithmIdentifier::ES256, -1 => str_repeat("\x01", 1_312)],
        ];

        yield 'AKP ML-DSA-44 key one byte short' => [
            'AKP algorithm -48 requires 1312-byte public key',
            [1 => CoseAkpKey::KTY, 3 => CoseAlgorithmIdentifier::ML_DSA_44, -1 => str_repeat("\x01", 1_311)],
        ];

        yield 'AKP ML-DSA-44 key one byte long' => [
            'AKP algorithm -48 requires 1312-byte public key',
            [1 => CoseAkpKey::KTY, 3 => CoseAlgorithmIdentifier::ML_DSA_44, -1 => str_repeat("\x01", 1_313)],
        ];

        yield 'AKP ML-DSA-65 with an ML-DSA-44 key' => [
            'AKP algorithm -49 requires 1952-byte public key',
            [1 => CoseAkpKey::KTY, 3 => CoseAlgorithmIdentifier::ML_DSA_65, -1 => str_repeat("\x01", 1_312)],
        ];

        yield 'AKP ML-DSA-87 with an ML-DSA-65 key' => [
            'AKP algorithm -50 requires 2592-byte public key',
            [1 => CoseAkpKey::KTY, 3 => CoseAlgorithmIdentifier::ML_DSA_87, -1 => str_repeat("\x01", 1_952)],
        ];
    }

}
