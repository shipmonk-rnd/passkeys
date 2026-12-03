<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Credential;

use ShipMonk\Passkeys\Binary\BytesReader;
use ShipMonk\Passkeys\Binary\BytesReaderException;
use ShipMonk\Passkeys\Cbor\CborException;
use ShipMonk\Passkeys\Cbor\CborMap;

/**
 * @api
 */
final readonly class AttestationObject
{

    /**
     * @param string $authData raw authenticator data bytes; parse with {@see self::parseAuthenticatorData()}
     */
    private function __construct(
        public string $authData,
        public string $fmt,
        public CborMap $attStmt,
    )
    {
    }

    /**
     * Parses the raw CBOR bytes of an attestation object, for example a stored copy of
     * {@see AuthenticatorAttestationResponse::$attestationObject}.
     *
     * @throws MalformedDataException
     */
    public static function fromBytes(string $bytes): AttestationObject
    {
        try {
            return BytesReader::read($bytes, static function (BytesReader $reader): self {
                $map = CborMap::fromBytesReader($reader);

                return new self(
                    $map->getString('authData'),
                    $map->getString('fmt'),
                    $map->getMap('attStmt'), // keys are utf-8 strings
                );
            });

        } catch (BytesReaderException | CborException $e) {
            throw new MalformedDataException('Malformed attestation object', $e);
        }
    }

    /**
     * @throws MalformedDataException
     */
    public function parseAuthenticatorData(): AuthenticatorData
    {
        return AuthenticatorData::fromBytes($this->authData);
    }

}
