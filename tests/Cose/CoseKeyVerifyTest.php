<?php declare(strict_types = 1);

namespace ShipMonk\PasskeysTests\Cose;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use ShipMonk\Passkeys\Cose\CoseAkpKey;
use ShipMonk\Passkeys\Cose\CoseAlgorithmIdentifier;
use ShipMonk\Passkeys\Cose\CoseEc2Key;
use ShipMonk\Passkeys\Cose\CoseKey;
use ShipMonk\Passkeys\Cose\CoseKeyException;
use ShipMonk\Passkeys\Cose\CoseOkpKey;
use ShipMonk\Passkeys\Cose\CoseRsaKey;
use ShipMonk\Passkeys\Json\JsonObject;
use ShipMonk\PasskeysTests\CryptoTestCase;
use function bin2hex;
use function chr;
use function file_get_contents;
use function openssl_pkey_get_public;
use function ord;
use function substr;
use const OPENSSL_ALGO_SHA256;

#[CoversClass(CoseKey::class)]
#[CoversClass(CoseEc2Key::class)]
#[CoversClass(CoseOkpKey::class)]
#[CoversClass(CoseRsaKey::class)]
#[CoversClass(CoseAkpKey::class)]
#[CoversClass(CoseKeyException::class)]
final class CoseKeyVerifyTest extends CryptoTestCase
{

    private const string MESSAGE = 'authenticatorData||clientDataHash 0123456789abcdef';

    /**
     * @param CoseAlgorithmIdentifier::* $alg
     */
    #[DataProvider('provideAlgorithms')]
    public function testVerifiesValidSignature(int $alg): void
    {
        [$coseKey, $privateKey] = self::generateCoseKeyPair($alg);
        $signature = self::sign($privateKey, self::MESSAGE, $alg);

        self::assertTrue($coseKey->verify(self::MESSAGE, $signature));
    }

    /**
     * @param CoseAlgorithmIdentifier::* $alg
     */
    #[DataProvider('provideAlgorithms')]
    public function testRejectsSignatureOverDifferentData(int $alg): void
    {
        [$coseKey, $privateKey] = self::generateCoseKeyPair($alg);
        $signature = self::sign($privateKey, self::MESSAGE, $alg);

        self::assertFalse($coseKey->verify(self::MESSAGE . '!', $signature));
    }

    /**
     * @param CoseAlgorithmIdentifier::* $alg
     */
    #[DataProvider('provideAlgorithms')]
    public function testRejectsSignatureFromDifferentKey(int $alg): void
    {
        [, $privateKey] = self::generateCoseKeyPair($alg);
        [$otherCoseKey] = self::generateCoseKeyPair($alg);
        $signature = self::sign($privateKey, self::MESSAGE, $alg);

        self::assertFalse($otherCoseKey->verify(self::MESSAGE, $signature));
    }

    /**
     * @return iterable<string, array{CoseAlgorithmIdentifier::*}>
     */
    public static function provideAlgorithms(): iterable
    {
        yield 'ES256' => [CoseAlgorithmIdentifier::ES256];
        yield 'ES384' => [CoseAlgorithmIdentifier::ES384];
        yield 'ES512' => [CoseAlgorithmIdentifier::ES512];
        yield 'RS256' => [CoseAlgorithmIdentifier::RS256];
        yield 'EdDSA' => [CoseAlgorithmIdentifier::EdDSA];
        yield 'Ed448' => [CoseAlgorithmIdentifier::Ed448];
        yield 'ML-DSA-44' => [CoseAlgorithmIdentifier::ML_DSA_44];
        yield 'ML-DSA-65' => [CoseAlgorithmIdentifier::ML_DSA_65];
        yield 'ML-DSA-87' => [CoseAlgorithmIdentifier::ML_DSA_87];
    }

    public function testConstructionThrowsWhenPublicKeyCannotBeLoaded(): void
    {
        self::assertException(
            CoseKeyException::class,
            'Failed to load public key for COSE algorithm -7',
            self::unloadableKey(...),
        );
    }

    /**
     * Whatever OpenSSL logged while rejecting the key material is what the exception has to report,
     * so the cause of the load failure is not lost.
     */
    public function testReportsTheOpenSslErrorsBehindALoadFailure(): void
    {
        self::assertException(
            CoseKeyException::class,
            'Failed to load public key for COSE algorithm -7: error:%a',
            static fn () => self::unloadableKey(logOpenSslError: true),
        );
    }

    /**
     * OpenSSL's error queue is process-wide and survives across calls, so an error left there by
     * unrelated code must not be attributed to this key import: the queue is drained first.
     */
    public function testDoesNotReportOpenSslErrorsLeftBehindByEarlierCalls(): void
    {
        // Leave a stale entry in the queue, the way any earlier failed OpenSSL call would.
        self::assertFalse(openssl_pkey_get_public('not a key at all'));

        self::assertException(
            CoseKeyException::class,
            'Failed to load public key for COSE algorithm -7',
            self::unloadableKey(...),
        );
    }

    /**
     * A key whose material OpenSSL refuses to load, optionally logging a real error to the queue
     * on the way — the two shapes a load failure takes in practice.
     */
    private static function unloadableKey(bool $logOpenSslError = false): CoseKey
    {
        return new readonly class ($logOpenSslError) extends CoseKey {

            public function __construct(bool $logOpenSslError)
            {
                parent::__construct(CoseAlgorithmIdentifier::ES256, static function () use ($logOpenSslError): false {
                    if ($logOpenSslError) {
                        openssl_pkey_get_public('not a key at all');
                    }

                    return false;
                });
            }

            public function toBytes(): string
            {
                return "\x00\x01\x02";
            }

            protected function getOpenSslAlgorithm(): int
            {
                return OPENSSL_ALGO_SHA256;
            }

        };
    }

    /**
     * A malformed signature is a verification failure (false), never an exception —
     * regardless of whether OpenSSL reports it as 0 (RSA/EdDSA) or -1 (ECDSA DER parse).
     */
    /**
     * @param CoseAlgorithmIdentifier::* $alg
     */
    #[DataProvider('provideAlgorithms')]
    public function testRejectsMalformedSignature(int $alg): void
    {
        [$coseKey, $privateKey] = self::generateCoseKeyPair($alg);
        $signature = self::sign($privateKey, self::MESSAGE, $alg);
        $malformed = substr($signature, 0, 5);

        self::assertFalse($coseKey->verify(self::MESSAGE, $malformed));
    }

    /**
     * Known-answer vector from RFC 8032 §7.1 (Ed25519, Test 1): a fixed public key,
     * empty message, and fixed 64-byte signature not produced by our own code path.
     */
    public function testVerifiesEd25519KnownAnswerVector(): void
    {
        $publicKey = self::bytesFromHex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
        $signature = self::bytesFromHex(
            'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
            . '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
        );

        $coseKey = CoseKey::fromCborMap(self::cborMap([
            1 => CoseOkpKey::KTY,
            3 => CoseAlgorithmIdentifier::EdDSA,
            -1 => CoseOkpKey::CRV_ED25519,
            -2 => $publicKey,
        ]));

        self::assertTrue($coseKey->verify('', $signature));

        $tampered = $signature;
        $tampered[0] = chr(ord($tampered[0]) ^ 0x01);
        self::assertFalse($coseKey->verify('', $tampered));
    }

    /**
     * RFC 8032 §7.4, Blank: the sign bit is set in this public key. The encoding check must
     * ignore that bit when comparing y, but preserve it for signature verification.
     */
    public function testVerifiesEd448KnownAnswerVector(): void
    {
        $publicKey = self::bytesFromHex(
            '5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778'
            . 'edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180',
        );
        $signature = self::bytesFromHex(
            '533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f'
            . '2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a'
            . '9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db'
            . 'b61149f05a7363268c71d95808ff2e652600',
        );
        $coseKey = CoseKey::fromCborMap(self::cborMap([
            1 => CoseOkpKey::KTY,
            3 => CoseAlgorithmIdentifier::Ed448,
            -1 => CoseOkpKey::CRV_ED448,
            -2 => $publicKey,
        ]));

        self::assertTrue($coseKey->verify('', $signature));
        self::assertFalse($coseKey->verify('different message', $signature));
    }

    /**
     * Known-answer vectors from RFC 9964 Appendix A.2: a fixed public key, the Sig_structure of a
     * COSE_Sign1, and its signature, all produced outside our own code path. The vectors also give
     * the all-zero seed of the key, which pins the seed-only key format the tests and
     * {@see \ShipMonk\Passkeys\Testing\FakeAuthenticator} load ML-DSA keys from.
     *
     * @param CoseAlgorithmIdentifier::ML_DSA_44|CoseAlgorithmIdentifier::ML_DSA_65|CoseAlgorithmIdentifier::ML_DSA_87 $alg
     */
    #[DataProvider('provideMlDsaVectors')]
    public function testVerifiesMlDsaKnownAnswerVector(
        int $alg,
        string $vectorName,
    ): void
    {
        $vector = self::loadVector($vectorName);
        $publicKey = self::bytesFromHex($vector->getString('publicKey'));
        $toBeSigned = self::bytesFromHex($vector->getString('toBeSigned'));
        $signature = self::bytesFromHex($vector->getString('signature'));

        $coseKey = CoseKey::fromCborMap(self::cborMap([
            1 => CoseAkpKey::KTY,
            3 => $alg,
            -1 => $publicKey,
        ]));

        self::assertTrue($coseKey->verify($toBeSigned, $signature));
        self::assertFalse($coseKey->verify($toBeSigned . '!', $signature));

        $tampered = $signature;
        $tampered[0] = chr(ord($tampered[0]) ^ 0x01);
        self::assertFalse($coseKey->verify($toBeSigned, $tampered));

        $seed = self::bytesFromHex($vector->getString('seed'));
        self::assertSame(bin2hex($publicKey), bin2hex(self::mlDsaPublicKey(self::mlDsaPrivateKey($alg, $seed))));
    }

    /**
     * @return iterable<string, array{CoseAlgorithmIdentifier::ML_DSA_44|CoseAlgorithmIdentifier::ML_DSA_65|CoseAlgorithmIdentifier::ML_DSA_87, string}>
     */
    public static function provideMlDsaVectors(): iterable
    {
        yield 'ML-DSA-44' => [CoseAlgorithmIdentifier::ML_DSA_44, 'rfc9964-ml-dsa-44'];
        yield 'ML-DSA-65' => [CoseAlgorithmIdentifier::ML_DSA_65, 'rfc9964-ml-dsa-65'];
        yield 'ML-DSA-87' => [CoseAlgorithmIdentifier::ML_DSA_87, 'rfc9964-ml-dsa-87'];
    }

    private static function loadVector(string $name): JsonObject
    {
        $content = file_get_contents(__DIR__ . '/../SpecVectors/' . $name . '.json');

        if ($content === false) {
            throw new RuntimeException("Missing spec vector fixture {$name}");
        }

        return JsonObject::fromString($content);
    }

}
