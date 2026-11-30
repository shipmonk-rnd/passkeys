<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Cose;

use OpenSSLAsymmetricKey;
use ShipMonk\Passkeys\Binary\BytesReader;
use ShipMonk\Passkeys\Binary\BytesReaderException;
use ShipMonk\Passkeys\Cbor\CborException;
use ShipMonk\Passkeys\Cbor\CborMap;
use function implode;
use function openssl_error_string;
use function openssl_verify;

/**
 * A COSE_Key as used by WebAuthn credential public keys.
 *
 * @template-covariant TAlg of CoseAlgorithmIdentifier::* = CoseAlgorithmIdentifier::* the COSE algorithm identifiers the key type supports
 *
 * @see https://www.rfc-editor.org/rfc/rfc9052.html#section-7 COSE key structure
 * @see https://www.rfc-editor.org/rfc/rfc9053.html key type / algorithm parameters
 * @api
 */
abstract readonly class CoseKey
{

    /**
     * Common COSE key label: key type (kty).
     */
    public const int LABEL_KTY = 1;

    /**
     * Common COSE key label: algorithm (alg).
     */
    public const int LABEL_ALG = 3;

    private OpenSSLAsymmetricKey $openSslPublicKey;

    /**
     * @param TAlg                                     $alg
     * @param callable(): (OpenSSLAsymmetricKey|false) $loadOpenSslPublicKey
     *
     * @param-immediately-invoked-callable $loadOpenSslPublicKey
     * @throws CoseKeyException if OpenSSL rejects the key material
     */
    protected function __construct(
        public int $alg,
        callable $loadOpenSslPublicKey,
    )
    {
        self::getOpenSslErrors(); // Discard stale errors before importing the key.
        $publicKey = $loadOpenSslPublicKey();

        if ($publicKey === false) {
            $errors = self::getOpenSslErrors();
            throw new CoseKeyException("Failed to load public key for COSE algorithm {$alg}" . ($errors === '' ? '' : ": {$errors}"));
        }

        // OpenSSL can leave errors queued even after a successful import.
        self::getOpenSslErrors();
        $this->openSslPublicKey = $publicKey;
    }

    /**
     * @internal read keys with {@see self::fromBytes()}
     * @throws CborException
     * @throws CoseKeyException
     */
    public static function fromCborMap(CborMap $map): CoseKey
    {
        $kty = $map->getInt(self::LABEL_KTY);

        return match ($kty) {
            CoseOkpKey::KTY => CoseOkpKey::fromCborMap($map),
            CoseEc2Key::KTY => CoseEc2Key::fromCborMap($map),
            CoseRsaKey::KTY => CoseRsaKey::fromCborMap($map),
            CoseAkpKey::KTY => CoseAkpKey::fromCborMap($map),
            default => throw new CoseKeyException("Unsupported COSE key type {$kty}"),
        };
    }

    /**
     * Reconstructs a key previously produced by {@see self::toBytes()} — for loading a stored
     * credential's public key. The inverse of {@see self::toBytes()}.
     *
     * @throws CoseKeyException on malformed input or rejected key material
     */
    public static function fromBytes(string $bytes): CoseKey
    {
        try {
            $map = BytesReader::read($bytes, CborMap::fromBytesReader(...));
            return self::fromCborMap($map);

        } catch (BytesReaderException | CborException $e) {
            throw new CoseKeyException('Malformed COSE key', previous: $e);
        }
    }

    /**
     * Serialises this key as a COSE_Key CBOR map — a stable, self-contained byte string suitable
     * for persisting a credential's public key (e.g. one blob column per credential). Reconstruct
     * it with {@see self::fromBytes()}.
     */
    abstract public function toBytes(): string;

    /**
     * Verifies a signature over $message against this public key using ext-openssl.
     *
     * For ECDSA algorithms the signature is expected in the ASN.1 DER form
     * (Ecdsa-Sig-Value) produced by authenticators; for RSASSA-PKCS1-v1_5 it is the
     * raw signature; for EdDSA it is the raw Ed25519 (64-byte) or Ed448 (114-byte)
     * signature; for ML-DSA it is the raw FIPS 204 signature. All are what
     * {@see \openssl_verify()} consumes directly (EdDSA requires OpenSSL 3.0 / PHP 8.4,
     * ML-DSA requires OpenSSL 3.5).
     *
     * @see https://www.rfc-editor.org/rfc/rfc9053.html signature algorithms
     */
    final public function verify(
        string $message,
        string $signature,
    ): bool
    {
        $result = openssl_verify($message, $signature, $this->openSslPublicKey, $this->getOpenSslAlgorithm());

        // 1 = verified; 0 = signature does not match; -1 = malformed signature or an
        // OpenSSL error. A caller cannot tell attacker-supplied garbage apart from a
        // genuine mismatch, so anything but 1 is a verification failure, not an exception.
        return $result === 1;
    }

    /**
     * The OpenSSL message-digest algorithm to verify with — an OPENSSL_ALGO_* constant,
     * or 0 for pure signature schemes (EdDSA, ML-DSA), which take no separate digest.
     */
    abstract protected function getOpenSslAlgorithm(): int;

    private static function getOpenSslErrors(): string
    {
        $errors = [];

        while (($error = openssl_error_string()) !== false) {
            $errors[] = $error;
        }

        return implode('; ', $errors);
    }

}
