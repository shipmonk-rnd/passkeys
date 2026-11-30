<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Cose;

use ShipMonk\Passkeys\Cbor\CborEncoder;
use ShipMonk\Passkeys\Cbor\CborMap;
use ShipMonk\Passkeys\Cbor\CborMapException;
use function base64_encode;
use function openssl_pkey_get_public;
use function str_repeat;
use function strlen;

/**
 * COSE key of type AKP (Algorithm Key Pair), i.e. a post-quantum ML-DSA (FIPS 204) key.
 *
 * Verification goes through ext-openssl, which has ML-DSA as of OpenSSL 3.5. With an older
 * OpenSSL, loading an ML-DSA key fails with a {@see CoseKeyException}; check
 * {@see self::isSupported()} before you offer ML-DSA in `pubKeyCredParams`.
 *
 * @extends CoseKey<key-of<self::ALGORITHMS>>
 *
 * @see https://www.rfc-editor.org/rfc/rfc9964.html ML-DSA for JOSE and COSE
 * @see https://csrc.nist.gov/pubs/fips/204/final FIPS 204
 * @api
 */
final readonly class CoseAkpKey extends CoseKey
{

    /**
     * Key type value for AKP keys.
     */
    public const int KTY = 7;

    /**
     * AKP key label: public key (pub), the raw ML-DSA public key (FIPS 204 pkEncode).
     */
    public const int LABEL_PUB = -1;

    /**
     * Maps each supported algorithm to its public-key length in bytes (FIPS 204 table 2) and the
     * DER bytes that put the raw key into a SubjectPublicKeyInfo (RFC 9881): the SEQUENCE header,
     * the AlgorithmIdentifier with the id-ml-dsa-* OID and no parameters, and the BIT STRING
     * header. The key length of each parameter set is fixed, so this prefix is fixed too.
     *
     * @see https://www.rfc-editor.org/rfc/rfc9881.html#section-4 ML-DSA in SubjectPublicKeyInfo
     */
    private const array ALGORITHMS = [
        CoseAlgorithmIdentifier::ML_DSA_44 => [1_312, "\x30\x82\x05\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\x03\x82\x05\x21\x00"],
        CoseAlgorithmIdentifier::ML_DSA_65 => [1_952, "\x30\x82\x07\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x03\x82\x07\xa1\x00"],
        CoseAlgorithmIdentifier::ML_DSA_87 => [2_592, "\x30\x82\x0a\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x03\x82\x0a\x21\x00"],
    ];

    /**
     * @param key-of<self::ALGORITHMS> $alg
     * @param string                   $pub raw public key bytes (fixed length for the algorithm)
     *
     * @throws CoseKeyException if OpenSSL cannot load the key (e.g. OpenSSL older than 3.5)
     */
    private function __construct(
        int $alg,
        public string $pub,
    )
    {
        // Unlike for EC2 and OKP, openssl_pkey_new() cannot import a raw ML-DSA key, so the key
        // goes through its SubjectPublicKeyInfo PEM.
        parent::__construct($alg, static fn () => openssl_pkey_get_public(self::toPem($alg, $pub)));
    }

    /**
     * Whether the OpenSSL that PHP uses can verify ML-DSA signatures (OpenSSL 3.5 or later).
     *
     * OPENSSL_VERSION_NUMBER tells the OpenSSL version that PHP was compiled against, which is
     * not always the library loaded at runtime, so this loads an ML-DSA key instead.
     */
    public static function isSupported(): bool
    {
        // FIPS 204 pkDecode accepts any byte string of the correct length, so all-zero bytes are a
        // well-formed ML-DSA-44 public key: only an OpenSSL without ML-DSA cannot load it.
        $alg = CoseAlgorithmIdentifier::ML_DSA_44;

        return openssl_pkey_get_public(self::toPem($alg, str_repeat("\x00", self::ALGORITHMS[$alg][0]))) !== false;
    }

    /**
     * @throws CborMapException
     * @throws CoseKeyException
     */
    public static function fromCborMap(CborMap $map): self
    {
        $alg = $map->getInt(self::LABEL_ALG);
        $pub = $map->getString(self::LABEL_PUB);

        if (!isset(self::ALGORITHMS[$alg])) {
            throw new CoseKeyException("Unsupported AKP algorithm {$alg}");
        }

        $keyLength = self::ALGORITHMS[$alg][0];

        if (strlen($pub) !== $keyLength) {
            throw new CoseKeyException("AKP algorithm {$alg} requires {$keyLength}-byte public key");
        }

        return new self($alg, $pub);
    }

    public function toBytes(): string
    {
        return CborEncoder::encodeMap([
            [CborEncoder::encodeInt(self::LABEL_KTY), CborEncoder::encodeInt(self::KTY)],
            [CborEncoder::encodeInt(self::LABEL_ALG), CborEncoder::encodeInt($this->alg)],
            [CborEncoder::encodeInt(self::LABEL_PUB), CborEncoder::encodeByteString($this->pub)],
        ]);
    }

    protected function getOpenSslAlgorithm(): int
    {
        // RFC 9964 uses pure ML-DSA with an empty context string, not the pre-hash HashML-DSA:
        // OpenSSL takes no separate message digest, and its default context string is empty.
        return 0;
    }

    /**
     * @param key-of<self::ALGORITHMS> $alg
     */
    private static function toPem(
        int $alg,
        string $pub,
    ): string
    {
        $der = self::ALGORITHMS[$alg][1] . $pub;

        // OpenSSL reads PEM base64 of any line length, so the key needs no line breaks.
        return "-----BEGIN PUBLIC KEY-----\n" . base64_encode($der) . "\n-----END PUBLIC KEY-----\n";
    }

}
