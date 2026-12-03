<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Cose;

/**
 * @api
 */
final class CoseAlgorithmIdentifier
{

    /**
     * ECDSA w/ SHA-256
     */
    public const int ES256 = -7;

    /**
     * ECDSA w/ SHA-384
     */
    public const int ES384 = -35;

    /**
     * ECDSA w/ SHA-512
     */
    public const int ES512 = -36;

    /**
     * RSASSA-PKCS1-v1_5 w/ SHA-256
     */
    public const int RS256 = -257;

    /**
     * EdDSA; polymorphic in plain COSE, but WebAuthn §5.8.5 restricts it to Ed25519
     */
    public const int EdDSA = -8;

    /**
     * EdDSA w/ Ed448, fully specified (RFC 9864); the only identifier usable for Ed448 within WebAuthn
     */
    public const int Ed448 = -53;

    /**
     * ML-DSA-44 (FIPS 204), post-quantum (RFC 9964); needs OpenSSL 3.5+, see {@see CoseAkpKey::isSupported()}
     */
    public const int ML_DSA_44 = -48;

    /**
     * ML-DSA-65 (FIPS 204), post-quantum (RFC 9964); needs OpenSSL 3.5+, see {@see CoseAkpKey::isSupported()}
     */
    public const int ML_DSA_65 = -49;

    /**
     * ML-DSA-87 (FIPS 204), post-quantum (RFC 9964); needs OpenSSL 3.5+, see {@see CoseAkpKey::isSupported()}
     */
    public const int ML_DSA_87 = -50;

}
