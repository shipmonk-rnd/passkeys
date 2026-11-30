<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Credential;

use ShipMonk\Passkeys\Cbor\CborMap;
use ShipMonk\Passkeys\Cbor\CborMapException;

/**
 * @api
 */
final readonly class AttestationObject
{

    /**
     * @param string              $authData raw authenticator data bytes; parse with {@see self::parseAuthenticatorData()}
     * @param CborMap|list<mixed> $attStmt  attestation statement: a map, or an array (WebAuthn §6.5.4), e.g. for the
     *                                      `compound` format (§8.9)
     */
    private function __construct(
        public string $authData,
        public string $fmt,
        public CborMap|array $attStmt,
    )
    {
    }

    /**
     * @throws CborMapException
     */
    public static function fromCborMap(CborMap $map): AttestationObject
    {
        return new self(
            $map->getString('authData'),
            $map->getString('fmt'),
            $map->getMapOrArray('attStmt'),
        );
    }

    /**
     * @throws MalformedDataException
     */
    public function parseAuthenticatorData(): AuthenticatorData
    {
        return AuthenticatorData::fromBytes($this->authData);
    }

}
