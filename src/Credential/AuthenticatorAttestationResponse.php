<?php declare(strict_types = 1);

namespace ShipMonk\Passkeys\Credential;

use ShipMonk\Passkeys\Base64\InvalidBase64Exception;
use ShipMonk\Passkeys\Json\JsonObject;
use ShipMonk\Passkeys\Json\JsonObjectException;

/**
 * @see https://www.w3.org/TR/webauthn-3/#authenticatorattestationresponse
 * @api
 */
final readonly class AuthenticatorAttestationResponse extends AuthenticatorResponse
{

    /**
     * @param string            $attestationObject raw CBOR bytes of the attestation object; parse with {@see self::parseAttestationObject()}
     * @param list<string>|null $transports        the authenticator's transports as reported by the
     *            client; unlike the rest of the response it cannot be recovered from the attestation
     *            object, and a relying party stores it to seed `allowCredentials` on later assertions.
     */
    private function __construct(
        string $clientDataJSON,
        public string $attestationObject,
        public ?array $transports,
    )
    {
        parent::__construct($clientDataJSON);
    }

    /**
     * @throws InvalidBase64Exception
     * @throws JsonObjectException
     */
    public static function fromJsonObject(JsonObject $jsonObject): self
    {
        return new self(
            $jsonObject->getBytes('clientDataJSON'),
            $jsonObject->getBytes('attestationObject'),
            $jsonObject->getOptionalStringList('transports'),
        );
    }

    /**
     * @throws MalformedDataException
     */
    public function parseAttestationObject(): AttestationObject
    {
        return AttestationObject::fromBytes($this->attestationObject);
    }

}
