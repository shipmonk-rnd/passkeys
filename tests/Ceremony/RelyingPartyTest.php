<?php declare(strict_types = 1);

namespace ShipMonk\PasskeysTests\Ceremony;

use InvalidArgumentException;
use OpenSSLAsymmetricKey;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use ShipMonk\Passkeys\Base64\Base64;
use ShipMonk\Passkeys\Ceremony\AuthenticationExpectations;
use ShipMonk\Passkeys\Ceremony\AuthenticationResult;
use ShipMonk\Passkeys\Ceremony\CredentialRecord;
use ShipMonk\Passkeys\Ceremony\CredentialStore;
use ShipMonk\Passkeys\Ceremony\RegistrationExpectations;
use ShipMonk\Passkeys\Ceremony\RegistrationResult;
use ShipMonk\Passkeys\Ceremony\RelyingParty;
use ShipMonk\Passkeys\Ceremony\VerificationException;
use ShipMonk\Passkeys\Cose\CoseAlgorithmIdentifier;
use ShipMonk\Passkeys\Cose\CoseKey;
use ShipMonk\Passkeys\Credential\AuthenticatorAssertionResponse;
use ShipMonk\Passkeys\Credential\AuthenticatorAttestationResponse;
use ShipMonk\Passkeys\Credential\AuthenticatorData;
use ShipMonk\Passkeys\Credential\MalformedDataException;
use ShipMonk\Passkeys\Credential\PublicKeyCredential;
use ShipMonk\Passkeys\Json\JsonObject;
use ShipMonk\PasskeysTests\Cbor\CborTestEncoder;
use ShipMonk\PasskeysTests\CryptoTestCase;
use function chr;
use function hash;
use function json_encode;
use function ord;
use function pack;
use function str_repeat;
use function strlen;
use const JSON_THROW_ON_ERROR;

/**
 * Exercises the {@see RelyingParty} façade end-to-end: a full registration → authentication
 * round trip with real crypto for every supported algorithm, then one negative per WebAuthn
 * §7.1 / §7.2 check, asserting the exact {@see VerificationException} reason each raises.
 *
 * Fixtures are assembled the way an authenticator/browser would emit them (see the builders at
 * the bottom); signatures are produced live because ECDSA output is non-deterministic.
 */
#[CoversClass(RelyingParty::class)]
#[CoversClass(RegistrationResult::class)]
#[CoversClass(AuthenticationResult::class)]
#[CoversClass(RegistrationExpectations::class)]
#[CoversClass(AuthenticationExpectations::class)]
#[CoversClass(VerificationException::class)]
final class RelyingPartyTest extends CryptoTestCase
{

    private const string RP_ID = 'example.com';
    private const string ORIGIN = 'https://example.com';
    private const string CHALLENGE = 'a-fixed-32-byte-challenge-value!';
    private const string USER_HANDLE = 'user-handle-0001';
    private const string CREDENTIAL_ID = "\x2a\x2a\x2a\x2a\x2a\x2a\x2a\x2a\x2a\x2a\x2a\x2a\x2a\x2a\x2a\x2a";
    private const string AAGUID = "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10";

    private const int FLAGS_UP_UV = AuthenticatorData::FLAG_USER_PRESENT | AuthenticatorData::FLAG_USER_VERIFIED;

    /**
     * @var array<int, int|string>
     */
    private array $coseEntries;

    private OpenSSLAsymmetricKey $privateKey;

    protected function setUp(): void
    {
        // A single ES256 key pair backs the (non-algorithm-specific) negative cases.
        [$this->privateKey, $this->coseEntries] = self::generateKeyAndCoseEntries(CoseAlgorithmIdentifier::ES256);
    }

    // --- Happy path: full round trip for every supported algorithm ------------------------------

    /**
     * @param CoseAlgorithmIdentifier::* $alg
     */
    #[DataProvider('provideAlgorithms')]
    public function testRegistrationThenAuthenticationRoundTrip(int $alg): void
    {
        [$privateKey, $coseEntries] = self::generateKeyAndCoseEntries($alg);
        $relyingParty = new RelyingParty();
        $store = new InMemoryCredentialStore();

        $registration = $relyingParty->verifyRegistration(
            self::registrationCredential($coseEntries),
            self::registrationExpectations(allowedAlgorithms: [$alg]),
            $store,
        );

        self::assertSame(self::CREDENTIAL_ID, $registration->credentialId);
        self::assertSame($alg, $registration->publicKey->alg);
        self::assertSame(0, $registration->signCount);
        self::assertTrue($registration->userVerified);
        self::assertSame(self::AAGUID, $registration->aaguid);
        self::assertSame(['internal'], $registration->transports);
        self::assertSame(RegistrationResult::ATTESTATION_NONE, $registration->attestationType);

        $store->add($registration->toCredentialRecord(self::USER_HANDLE));

        $authentication = $relyingParty->verifyAuthentication(
            self::authenticationCredential($privateKey, $alg, signCount: 5),
            self::authenticationExpectations(),
            $store,
        );

        self::assertSame(self::CREDENTIAL_ID, $authentication->credentialId);
        self::assertSame(self::USER_HANDLE, $authentication->userHandle);
        self::assertSame(5, $authentication->newSignCount);
        self::assertTrue($authentication->userVerified);
        self::assertFalse($authentication->possibleClone);
    }

    /**
     * @param CoseAlgorithmIdentifier::* $alg
     */
    #[DataProvider('provideAlgorithms')]
    public function testRegistrationVerifiesPackedSelfAttestation(int $alg): void
    {
        [$privateKey, $coseEntries] = self::generateKeyAndCoseEntries($alg);

        $result = (new RelyingParty())->verifyRegistration(
            self::registrationCredential($coseEntries, fmt: 'packed', attestationKey: $privateKey, attestationAlg: $alg),
            self::registrationExpectations(allowedAlgorithms: [$alg]),
            new InMemoryCredentialStore(),
        );

        self::assertSame(RegistrationResult::ATTESTATION_SELF, $result->attestationType);
        self::assertSame($alg, $result->publicKey->alg);
    }

    public function testPackedSelfAttestationHashesClientDataIncludingBom(): void
    {
        $clientDataJson = "\xEF\xBB\xBF" . self::clientDataJson('webauthn.create', self::CHALLENGE, self::ORIGIN, null, null);
        $credential = self::registrationCredential(
            $this->coseEntries,
            fmt: 'packed',
            attestationKey: $this->privateKey,
            attestationAlg: CoseAlgorithmIdentifier::ES256,
            clientDataJsonOverride: $clientDataJson,
        );

        $result = (new RelyingParty())->verifyRegistration(
            $credential,
            self::registrationExpectations(),
            new InMemoryCredentialStore(),
        );

        self::assertSame(RegistrationResult::ATTESTATION_SELF, $result->attestationType);
        self::assertSame(self::CREDENTIAL_ID, $result->credentialId);
        self::assertSame($clientDataJson, $credential->response->clientDataJSON);
    }

    public function testAuthenticationHashesClientDataIncludingBom(): void
    {
        $clientDataJson = "\xEF\xBB\xBF" . self::clientDataJson('webauthn.get', self::CHALLENGE, self::ORIGIN, null, null);
        $credential = self::authenticationCredential(
            $this->privateKey,
            CoseAlgorithmIdentifier::ES256,
            clientDataJsonOverride: $clientDataJson,
        );

        $result = (new RelyingParty())->verifyAuthentication(
            $credential,
            self::authenticationExpectations(),
            self::storeWith($this->registeredRecord()),
        );

        self::assertSame(self::CREDENTIAL_ID, $result->credentialId);
        self::assertSame(self::USER_HANDLE, $result->userHandle);
        self::assertSame($clientDataJson, $credential->response->clientDataJSON);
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
    }

    // --- Registration: policy toggles & the pre-identified authentication branch ----------------

    public function testRegistrationHonoursConditionalMediationAndCrossOrigin(): void
    {
        // No User Present bit, but conditional mediation relaxes the requirement; cross-origin allowed.
        $credential = self::registrationCredential(
            $this->coseEntries,
            crossOrigin: true,
            flags: AuthenticatorData::FLAG_ATTESTED_CREDENTIAL_DATA,
        );

        $result = (new RelyingParty())->verifyRegistration(
            $credential,
            self::registrationExpectations(conditionalMediation: true, allowCrossOrigin: true),
            new InMemoryCredentialStore(),
        );

        self::assertFalse($result->userVerified);
    }

    public function testAuthenticationAcceptsPreIdentifiedUser(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $result = (new RelyingParty())->verifyAuthentication(
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, userHandle: null),
            self::authenticationExpectations(
                allowedCredentialIds: [self::CREDENTIAL_ID],
                expectedUserHandle: self::USER_HANDLE,
            ),
            $store,
        );

        self::assertSame(self::USER_HANDLE, $result->userHandle);
    }

    public function testAuthenticationFlagsPossibleCloneOnCounterRegression(): void
    {
        $store = self::storeWith($this->registeredRecord(signCount: 10));

        $result = (new RelyingParty())->verifyAuthentication(
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, signCount: 4),
            self::authenticationExpectations(),
            $store,
        );

        self::assertTrue($result->possibleClone);
        self::assertSame(4, $result->newSignCount);
    }

    public function testAuthenticationDoesNotFlagCloneWhenBothCountersZero(): void
    {
        $store = self::storeWith($this->registeredRecord(signCount: 0));

        $result = (new RelyingParty())->verifyAuthentication(
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, signCount: 0),
            self::authenticationExpectations(),
            $store,
        );

        self::assertFalse($result->possibleClone);
    }

    /**
     * Only the *both counters zero* case is exempt (an authenticator that does not keep a counter
     * at all). A stored counter that has already moved and then reports zero is a regression like
     * any other, so the clone signal must still be raised.
     */
    public function testAuthenticationFlagsPossibleCloneWhenCounterFallsBackToZero(): void
    {
        $store = self::storeWith($this->registeredRecord(signCount: 5));

        $result = (new RelyingParty())->verifyAuthentication(
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, signCount: 0),
            self::authenticationExpectations(),
            $store,
        );

        self::assertTrue($result->possibleClone);
        self::assertSame(0, $result->newSignCount);
    }

    /**
     * The mirror image of {@see self::testAuthenticationRejectsMissingUserVerifiedWhenRequired()}:
     * with the requirement on and the UV flag set, the assertion is accepted — the check must gate
     * on both, not throw whenever user verification is required.
     */
    public function testAuthenticationAcceptsVerifiedUserWhenVerificationIsRequired(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $result = (new RelyingParty())->verifyAuthentication(
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256),
            self::authenticationExpectations(requireUserVerification: true),
            $store,
        );

        self::assertTrue($result->userVerified);
    }

    /**
     * The same for registration, where the UV requirement is likewise only a gate.
     */
    public function testRegistrationAcceptsVerifiedUserWhenVerificationIsRequired(): void
    {
        $result = (new RelyingParty())->verifyRegistration(
            self::registrationCredential($this->coseEntries),
            self::registrationExpectations(requireUserVerification: true),
            new InMemoryCredentialStore(),
        );

        self::assertTrue($result->userVerified);
    }

    // --- Registration negatives -----------------------------------------------------------------

    public function testRegistrationRejectsWrongClientDataType(): void
    {
        $this->assertRegistrationFails(
            VerificationException::INVALID_CLIENT_DATA_TYPE,
            self::registrationCredential($this->coseEntries, type: 'webauthn.get'),
            "Expected client data type 'webauthn.create', got 'webauthn.get'",
        );
    }

    public function testRegistrationRejectsChallengeMismatch(): void
    {
        $this->assertRegistrationFails(
            VerificationException::CHALLENGE_MISMATCH,
            self::registrationCredential($this->coseEntries, challenge: 'a-completely-different-challenge!'),
        );
    }

    public function testRegistrationRejectsUntrustedOrigin(): void
    {
        $this->assertRegistrationFails(
            VerificationException::UNTRUSTED_ORIGIN,
            self::registrationCredential($this->coseEntries, origin: 'https://evil.example'),
        );
    }

    public function testRegistrationRejectsDisallowedCrossOrigin(): void
    {
        $this->assertRegistrationFails(
            VerificationException::CROSS_ORIGIN_NOT_ALLOWED,
            self::registrationCredential($this->coseEntries, crossOrigin: true),
        );
    }

    public function testRegistrationRejectsRpIdHashMismatch(): void
    {
        $this->assertRegistrationFails(
            VerificationException::RP_ID_MISMATCH,
            self::registrationCredential($this->coseEntries, rpId: 'evil.example'),
        );
    }

    public function testRegistrationRejectsMissingUserPresent(): void
    {
        $this->assertRegistrationFails(
            VerificationException::USER_NOT_PRESENT,
            self::registrationCredential($this->coseEntries, flags: AuthenticatorData::FLAG_ATTESTED_CREDENTIAL_DATA),
        );
    }

    public function testRegistrationRejectsMissingUserVerifiedWhenRequired(): void
    {
        $credential = self::registrationCredential(
            $this->coseEntries,
            flags: AuthenticatorData::FLAG_USER_PRESENT | AuthenticatorData::FLAG_ATTESTED_CREDENTIAL_DATA,
        );

        $this->assertVerificationFailure(VerificationException::USER_NOT_VERIFIED, static fn () =>
            (new RelyingParty())->verifyRegistration(
                $credential,
                self::registrationExpectations(requireUserVerification: true),
                new InMemoryCredentialStore(),
            ));
    }

    public function testRegistrationRejectsBackupStateWithoutEligibility(): void
    {
        $this->assertRegistrationFails(
            VerificationException::INVALID_BACKUP_STATE,
            self::registrationCredential($this->coseEntries, flags: self::FLAGS_UP_UV
                | AuthenticatorData::FLAG_ATTESTED_CREDENTIAL_DATA
                | AuthenticatorData::FLAG_BACKUP_STATE),
        );
    }

    public function testRegistrationRejectsMissingAttestedCredentialData(): void
    {
        $this->assertRegistrationFails(
            VerificationException::MISSING_ATTESTED_CREDENTIAL_DATA,
            self::registrationCredential($this->coseEntries, flags: self::FLAGS_UP_UV, includeAttestedCredentialData: false),
        );
    }

    public function testRegistrationRejectsUnsupportedAlgorithm(): void
    {
        $credential = self::registrationCredential($this->coseEntries);

        $this->assertVerificationFailure(VerificationException::UNSUPPORTED_ALGORITHM, static fn () =>
            (new RelyingParty())->verifyRegistration(
                $credential,
                self::registrationExpectations(allowedAlgorithms: [CoseAlgorithmIdentifier::RS256]),
                new InMemoryCredentialStore(),
            ));
    }

    public function testRegistrationRejectsUnsupportedAttestationFormat(): void
    {
        $this->assertRegistrationFails(
            VerificationException::UNSUPPORTED_ATTESTATION_FORMAT,
            self::registrationCredential($this->coseEntries, fmt: 'fido-u2f'),
            "Attestation format 'fido-u2f' is not supported",
        );
    }

    /**
     * §8.9: a `compound` attestation statement is an array of statements. It is well-formed (§6.5.4),
     * so it must fail as an unsupported format, not as a malformed response.
     */
    public function testRegistrationRejectsCompoundAttestationAsUnsupported(): void
    {
        $noneStatement = CborTestEncoder::map([
            [CborTestEncoder::textString('fmt'), CborTestEncoder::textString('none')],
            [CborTestEncoder::textString('attStmt'), CborTestEncoder::map([])],
        ]);

        $this->assertRegistrationFails(
            VerificationException::UNSUPPORTED_ATTESTATION_FORMAT,
            self::registrationCredential(
                $this->coseEntries,
                fmt: 'compound',
                attStmtOverride: CborTestEncoder::array([$noneStatement, $noneStatement]),
            ),
            "Attestation format 'compound' is not supported",
        );
    }

    /**
     * §8.7 and §8.2 define the `none` and `packed` statements as maps, so an array is invalid, also
     * an empty one.
     */
    public function testRegistrationRejectsArrayStatementForMapFormats(): void
    {
        $this->assertRegistrationFails(
            VerificationException::INVALID_ATTESTATION_STATEMENT,
            self::registrationCredential($this->coseEntries, fmt: 'none', attStmtOverride: CborTestEncoder::array([])),
            "Attestation statement for format 'none' must be an empty map",
        );

        $this->assertRegistrationFails(
            VerificationException::INVALID_ATTESTATION_STATEMENT,
            self::registrationCredential($this->coseEntries, fmt: 'packed', attStmtOverride: CborTestEncoder::array([])),
            "Attestation statement for format 'packed' must be a map",
        );
    }

    public function testRegistrationRejectsAttestationStatementThatIsNotAMapOrAnArray(): void
    {
        $this->assertRegistrationFails(
            VerificationException::MALFORMED_RESPONSE,
            self::registrationCredential($this->coseEntries, attStmtOverride: CborTestEncoder::int(0)),
            'Malformed registration response: Malformed attestation object',
        );
    }

    public function testRegistrationRejectsNoneAttestationWithNonEmptyStatement(): void
    {
        // §8.7: the `none` attestation statement is defined as an empty map.
        $attStmt = CborTestEncoder::map([
            [CborTestEncoder::textString('alg'), CborTestEncoder::int(CoseAlgorithmIdentifier::ES256)],
        ]);

        $this->assertRegistrationFails(
            VerificationException::INVALID_ATTESTATION_STATEMENT,
            self::registrationCredential($this->coseEntries, fmt: 'none', attStmtOverride: $attStmt),
        );
    }

    public function testRegistrationRejectsPackedAttestationWithCertificateChain(): void
    {
        // x5c present means Basic/AttCA attestation (§8.2), which needs the deferred X.509 layer.
        $attStmt = CborTestEncoder::map([
            [CborTestEncoder::textString('alg'), CborTestEncoder::int(CoseAlgorithmIdentifier::ES256)],
            [CborTestEncoder::textString('sig'), CborTestEncoder::byteString('irrelevant')],
            [CborTestEncoder::textString('x5c'), CborTestEncoder::byteString('certificate-chain-placeholder')],
        ]);

        // The message names the x5c chain, so an unsupported format and an unsupported *statement*
        // of a supported format stay distinguishable in logs.
        $this->assertRegistrationFails(
            VerificationException::UNSUPPORTED_ATTESTATION_FORMAT,
            self::registrationCredential($this->coseEntries, fmt: 'packed', attStmtOverride: $attStmt),
            "Attestation format 'packed' with an x5c certificate chain is not supported",
        );
    }

    public function testRegistrationRejectsPackedSelfAttestationWithMissingFields(): void
    {
        // fmt `packed` with an empty attStmt: no x5c makes it self attestation, but alg/sig are missing.
        $this->assertRegistrationFails(
            VerificationException::INVALID_ATTESTATION_STATEMENT,
            self::registrationCredential($this->coseEntries, fmt: 'packed'),
            'Malformed packed attestation statement: %s',
        );
    }

    public function testRegistrationRejectsPackedSelfAttestationAlgorithmMismatch(): void
    {
        $this->assertRegistrationFails(
            VerificationException::INVALID_ATTESTATION_STATEMENT,
            self::registrationCredential(
                $this->coseEntries,
                fmt: 'packed',
                attestationKey: $this->privateKey,
                attestationAlg: CoseAlgorithmIdentifier::ES256,
                attStmtAlgOverride: CoseAlgorithmIdentifier::RS256,
            ),
        );
    }

    public function testRegistrationRejectsUnusableAttestedKey(): void
    {
        // The off-curve point must fail while parsing authenticator data, before attestation dispatch.
        $coseEntries = [
            1 => 2,
            3 => CoseAlgorithmIdentifier::ES256,
            -1 => 1,
            -2 => str_repeat("\x00", 32),
            -3 => str_repeat("\x00", 32),
        ];

        $attStmt = CborTestEncoder::map([
            [CborTestEncoder::textString('alg'), CborTestEncoder::int(CoseAlgorithmIdentifier::ES256)],
            [CborTestEncoder::textString('sig'), CborTestEncoder::byteString('irrelevant')],
        ]);

        foreach (['none', 'packed', 'fido-u2f'] as $fmt) {
            $this->assertRegistrationFails(
                VerificationException::MALFORMED_RESPONSE,
                self::registrationCredential($coseEntries, fmt: $fmt, attStmtOverride: $fmt === 'packed' ? $attStmt : null),
                'Malformed registration response: Malformed authenticator data',
            );
        }
    }

    #[DataProvider('provideUnusableStoredKeys')]
    public function testRegistrationRejectsUnusableStoredKeyDuringDuplicateCheck(
        string $keyBytes,
        string $message,
    ): void
    {
        $credential = self::registrationCredential($this->coseEntries);
        $store = self::storeWithUnusableKey($keyBytes);

        $this->assertVerificationFailure(
            VerificationException::UNUSABLE_CREDENTIAL_KEY,
            static fn () => (new RelyingParty())->verifyRegistration($credential, self::registrationExpectations(), $store),
            'Stored credential key is unusable: ' . $message,
        );
    }

    public function testRegistrationRejectsPackedSelfAttestationWithBadSignature(): void
    {
        $this->assertRegistrationFails(
            VerificationException::INVALID_ATTESTATION_STATEMENT,
            self::registrationCredential(
                $this->coseEntries,
                fmt: 'packed',
                attestationKey: $this->privateKey,
                attestationAlg: CoseAlgorithmIdentifier::ES256,
                tamperAttestationSignature: true,
            ),
        );
    }

    public function testRegistrationRejectsPackedSelfAttestationWithWellFormedButWrongSignature(): void
    {
        // The sibling test above flips the leading DER byte, corrupting the ASN.1 structure so that
        // openssl_verify returns -1 (the malformed-signature path). This instead signs a *different*
        // message with the same key: the signature is a syntactically valid ECDSA DER value that
        // openssl_verify decodes and rejects with 0 — the genuine "valid shape, wrong signature" path.
        $this->assertRegistrationFails(
            VerificationException::INVALID_ATTESTATION_STATEMENT,
            self::registrationCredential(
                $this->coseEntries,
                fmt: 'packed',
                attestationKey: $this->privateKey,
                attestationAlg: CoseAlgorithmIdentifier::ES256,
                signWrongAttestationMessage: true,
            ),
        );
    }

    public function testRegistrationRejectsOversizedCredentialId(): void
    {
        $this->assertRegistrationFails(
            VerificationException::CREDENTIAL_ID_TOO_LONG,
            self::registrationCredential($this->coseEntries, credentialId: str_repeat("\x2a", 1024)),
            'Credential ID exceeds 1023 bytes',
        );
    }

    public function testRegistrationRejectsUndersizedCredentialId(): void
    {
        $this->assertRegistrationFails(
            VerificationException::CREDENTIAL_ID_TOO_SHORT,
            self::registrationCredential($this->coseEntries, credentialId: str_repeat("\x2a", 15)),
            'Credential ID is shorter than 16 bytes',
        );
    }

    /**
     * Both credential-id bounds are inclusive: 16 bytes (the {@see RelyingParty::MIN_CREDENTIAL_ID_LENGTH}
     * floor, which the default fixture already uses) and 1023 bytes (the §7.1 step 25 ceiling) are
     * the widest ids an authenticator may legitimately emit, and must be accepted.
     */
    #[DataProvider('provideCredentialIdLengthsAtTheBounds')]
    public function testRegistrationAcceptsCredentialIdExactlyAtTheBounds(int $length): void
    {
        $credentialId = str_repeat("\x2a", $length);

        $result = (new RelyingParty())->verifyRegistration(
            self::registrationCredential($this->coseEntries, credentialId: $credentialId),
            self::registrationExpectations(),
            new InMemoryCredentialStore(),
        );

        self::assertSame($credentialId, $result->credentialId);
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function provideCredentialIdLengthsAtTheBounds(): iterable
    {
        yield 'minimum (16 bytes)' => [RelyingParty::MIN_CREDENTIAL_ID_LENGTH];
        yield 'maximum (1023 bytes)' => [RelyingParty::MAX_CREDENTIAL_ID_LENGTH];
    }

    public function testRegistrationRejectsAlreadyRegisteredCredential(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertVerificationFailure(VerificationException::CREDENTIAL_ALREADY_REGISTERED, fn () =>
            (new RelyingParty())->verifyRegistration(
                self::registrationCredential($this->coseEntries),
                self::registrationExpectations(),
                $store,
            ));
    }

    // --- Authentication negatives ---------------------------------------------------------------

    public function testAuthenticationRejectsCredentialOutsideAllowList(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertVerificationFailure(VerificationException::CREDENTIAL_NOT_ALLOWED, fn () =>
            (new RelyingParty())->verifyAuthentication(
                self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256),
                self::authenticationExpectations(allowedCredentialIds: ["\x00\x01\x02"]),
                $store,
            ));
    }

    public function testAuthenticationRejectsUnknownCredential(): void
    {
        $this->assertAuthenticationFails(
            VerificationException::UNKNOWN_CREDENTIAL,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256),
            new InMemoryCredentialStore(),
        );
    }

    public function testAuthenticationRejectsMissingUserHandleWhenUsernameless(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertAuthenticationFails(
            VerificationException::MISSING_USER_HANDLE,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, userHandle: null),
            $store,
        );
    }

    public function testAuthenticationRejectsUserHandleMismatchWhenUsernameless(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertAuthenticationFails(
            VerificationException::USER_HANDLE_MISMATCH,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, userHandle: 'someone-else'),
            $store,
        );
    }

    public function testAuthenticationRejectsRecordNotBelongingToIdentifiedUser(): void
    {
        $store = self::storeWith($this->registeredRecord(userHandle: 'a-different-user'));

        $this->assertVerificationFailure(VerificationException::USER_HANDLE_MISMATCH, fn () =>
            (new RelyingParty())->verifyAuthentication(
                self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, userHandle: null),
                self::authenticationExpectations(expectedUserHandle: self::USER_HANDLE),
                $store,
            ));
    }

    public function testAuthenticationRejectsReturnedUserHandleMismatchingIdentifiedUser(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertVerificationFailure(VerificationException::USER_HANDLE_MISMATCH, fn () =>
            (new RelyingParty())->verifyAuthentication(
                self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, userHandle: 'someone-else'),
                self::authenticationExpectations(expectedUserHandle: self::USER_HANDLE),
                $store,
            ));
    }

    public function testAuthenticationRejectsWrongClientDataType(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertAuthenticationFails(
            VerificationException::INVALID_CLIENT_DATA_TYPE,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, type: 'webauthn.create'),
            $store,
            "Expected client data type 'webauthn.get', got 'webauthn.create'",
        );
    }

    public function testAuthenticationRejectsChallengeMismatch(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertAuthenticationFails(
            VerificationException::CHALLENGE_MISMATCH,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, challenge: 'a-completely-different-challenge!'),
            $store,
        );
    }

    public function testAuthenticationRejectsUntrustedOrigin(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertAuthenticationFails(
            VerificationException::UNTRUSTED_ORIGIN,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, origin: 'https://evil.example'),
            $store,
        );
    }

    public function testAuthenticationRejectsDisallowedCrossOrigin(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertAuthenticationFails(
            VerificationException::CROSS_ORIGIN_NOT_ALLOWED,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, crossOrigin: true),
            $store,
        );
    }

    public function testAuthenticationRejectsRpIdHashMismatch(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertAuthenticationFails(
            VerificationException::RP_ID_MISMATCH,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, rpId: 'evil.example'),
            $store,
        );
    }

    public function testAuthenticationRejectsMissingUserPresent(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertAuthenticationFails(
            VerificationException::USER_NOT_PRESENT,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, flags: AuthenticatorData::FLAG_USER_VERIFIED),
            $store,
        );
    }

    public function testAuthenticationRejectsMissingUserVerifiedWhenRequired(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertVerificationFailure(VerificationException::USER_NOT_VERIFIED, fn () =>
            (new RelyingParty())->verifyAuthentication(
                self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, flags: AuthenticatorData::FLAG_USER_PRESENT),
                self::authenticationExpectations(requireUserVerification: true),
                $store,
            ));
    }

    public function testAuthenticationRejectsBackupStateWithoutEligibility(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertAuthenticationFails(
            VerificationException::INVALID_BACKUP_STATE,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, flags: self::FLAGS_UP_UV | AuthenticatorData::FLAG_BACKUP_STATE),
            $store,
        );
    }

    public function testAuthenticationRejectsChangedBackupEligibility(): void
    {
        // The stored record was not backup eligible; the assertion now claims it is.
        $store = self::storeWith($this->registeredRecord(backupEligible: false));

        $this->assertAuthenticationFails(
            VerificationException::BACKUP_ELIGIBILITY_CHANGED,
            self::authenticationCredential(
                $this->privateKey,
                CoseAlgorithmIdentifier::ES256,
                flags: self::FLAGS_UP_UV | AuthenticatorData::FLAG_BACKUP_ELIGIBILITY,
            ),
            $store,
        );
    }

    public function testAuthenticationRejectsTamperedSignature(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertAuthenticationFails(
            VerificationException::INVALID_SIGNATURE,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, tamperSignature: true),
            $store,
        );
    }

    #[DataProvider('provideUnusableStoredKeys')]
    public function testAuthenticationRejectsUnusableStoredKey(
        string $keyBytes,
        string $message,
    ): void
    {
        $this->assertAuthenticationFails(
            VerificationException::UNUSABLE_CREDENTIAL_KEY,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256),
            self::storeWithUnusableKey($keyBytes),
            'Stored credential key is unusable: ' . $message,
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideUnusableStoredKeys(): iterable
    {
        yield 'off-curve EC2 point' => [
            CborTestEncoder::intMap([
                1 => 2,
                3 => CoseAlgorithmIdentifier::ES256,
                -1 => 1,
                -2 => str_repeat("\x00", 32),
                -3 => str_repeat("\x00", 32),
            ]),
            'Failed to load public key for COSE algorithm -7: error:%a',
        ];
        yield 'unsupported key type' => [CborTestEncoder::intMap([1 => 0]), 'Unsupported COSE key type 0'];
        yield 'malformed CBOR' => ["\xff", 'Malformed COSE key'];
    }

    public function testAuthenticationFlagsPossibleCloneOnEqualNonZeroCounter(): void
    {
        $store = self::storeWith($this->registeredRecord(signCount: 7));

        $result = (new RelyingParty())->verifyAuthentication(
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, signCount: 7),
            self::authenticationExpectations(),
            $store,
        );

        self::assertTrue($result->possibleClone);
    }

    public function testAuthenticationTreatsEmptyAllowListAsUsernameless(): void
    {
        // An empty allowCredentials list applies no membership check, exactly like a null list.
        $store = self::storeWith($this->registeredRecord());

        $result = (new RelyingParty())->verifyAuthentication(
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256),
            self::authenticationExpectations(allowedCredentialIds: []),
            $store,
        );

        self::assertSame(self::USER_HANDLE, $result->userHandle);
    }

    // --- topOrigin (§7.1 step 11 / §7.2 step 14) ------------------------------------------------

    public function testRegistrationRejectsTopOriginWhenCrossOriginDisallowed(): void
    {
        $this->assertRegistrationFails(
            VerificationException::CROSS_ORIGIN_NOT_ALLOWED,
            self::registrationCredential($this->coseEntries, topOrigin: 'https://embedder.example'),
        );
    }

    public function testRegistrationRejectsUntrustedTopOrigin(): void
    {
        $credential = self::registrationCredential($this->coseEntries, crossOrigin: true, topOrigin: 'https://embedder.example');

        $this->assertVerificationFailure(VerificationException::UNTRUSTED_TOP_ORIGIN, static fn () =>
            (new RelyingParty())->verifyRegistration(
                $credential,
                self::registrationExpectations(allowCrossOrigin: true, allowedTopOrigins: ['https://trusted.example']),
                new InMemoryCredentialStore(),
            ));
    }

    public function testAuthenticationAcceptsAllowedTopOrigin(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $result = (new RelyingParty())->verifyAuthentication(
            self::authenticationCredential(
                $this->privateKey,
                CoseAlgorithmIdentifier::ES256,
                crossOrigin: true,
                topOrigin: 'https://embedder.example',
            ),
            self::authenticationExpectations(allowCrossOrigin: true, allowedTopOrigins: ['https://embedder.example']),
            $store,
        );

        self::assertSame(self::USER_HANDLE, $result->userHandle);
    }

    public function testAuthenticationRejectsTopOriginWhenCrossOriginDisallowed(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertAuthenticationFails(
            VerificationException::CROSS_ORIGIN_NOT_ALLOWED,
            self::authenticationCredential(
                $this->privateKey,
                CoseAlgorithmIdentifier::ES256,
                topOrigin: 'https://embedder.example',
            ),
            $store,
        );
    }

    public function testAuthenticationRejectsUntrustedTopOrigin(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertVerificationFailure(VerificationException::UNTRUSTED_TOP_ORIGIN, fn () =>
            (new RelyingParty())->verifyAuthentication(
                self::authenticationCredential(
                    $this->privateKey,
                    CoseAlgorithmIdentifier::ES256,
                    crossOrigin: true,
                    topOrigin: 'https://embedder.example',
                ),
                self::authenticationExpectations(allowCrossOrigin: true, allowedTopOrigins: ['https://trusted.example']),
                $store,
            ));
    }

    // --- Malformed responses fail closed as VerificationException -------------------------------

    public function testRegistrationRejectsMalformedAttestationObject(): void
    {
        $this->assertRegistrationFails(
            VerificationException::MALFORMED_RESPONSE,
            self::registrationCredential($this->coseEntries, attestationObjectOverride: 'not-valid-cbor-at-all'),
        );
    }

    public function testAuthenticationRejectsMalformedAuthenticatorData(): void
    {
        $store = self::storeWith($this->registeredRecord());

        $this->assertAuthenticationFails(
            VerificationException::MALFORMED_RESPONSE,
            self::authenticationCredential($this->privateKey, CoseAlgorithmIdentifier::ES256, authDataOverride: "\x00\x01\x02"),
            $store,
            'Malformed authentication response: %s',
        );
    }

    // --- Expectations reject a weak challenge ---------------------------------------------------

    public function testRegistrationExpectationsRejectShortChallenge(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Challenge must be at least 16 bytes');

        new RegistrationExpectations(
            challenge: 'too-short',
            rpId: self::RP_ID,
            origins: [self::ORIGIN],
            allowedAlgorithms: [CoseAlgorithmIdentifier::ES256],
        );
    }

    public function testAuthenticationExpectationsRejectShortChallenge(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Challenge must be at least 16 bytes');

        new AuthenticationExpectations(
            challenge: 'too-short',
            rpId: self::RP_ID,
            origins: [self::ORIGIN],
        );
    }

    /**
     * The 16-byte floor (WebAuthn §13.4.3) is inclusive: exactly 16 bytes is the shortest challenge
     * still accepted.
     */
    public function testExpectationsAcceptChallengeExactlyAtTheMinimumLength(): void
    {
        $challenge = str_repeat('c', 16);

        $registration = new RegistrationExpectations(
            challenge: $challenge,
            rpId: self::RP_ID,
            origins: [self::ORIGIN],
            allowedAlgorithms: [CoseAlgorithmIdentifier::ES256],
        );
        $authentication = new AuthenticationExpectations(
            challenge: $challenge,
            rpId: self::RP_ID,
            origins: [self::ORIGIN],
        );

        self::assertSame($challenge, $registration->challenge);
        self::assertSame($challenge, $authentication->challenge);
    }

    /**
     * The policy defaults are part of the API: everything optional starts off, so a relying party
     * that passes only the required arguments gets the permissive-but-explicit baseline documented
     * on each property, and any stricter policy is opted into.
     */
    public function testExpectationsDefaults(): void
    {
        $registration = new RegistrationExpectations(
            challenge: self::CHALLENGE,
            rpId: self::RP_ID,
            origins: [self::ORIGIN],
            allowedAlgorithms: [CoseAlgorithmIdentifier::ES256],
        );

        self::assertFalse($registration->requireUserVerification);
        self::assertFalse($registration->allowCrossOrigin);
        self::assertSame([], $registration->allowedTopOrigins);
        self::assertFalse($registration->conditionalMediation);

        $authentication = new AuthenticationExpectations(
            challenge: self::CHALLENGE,
            rpId: self::RP_ID,
            origins: [self::ORIGIN],
        );

        self::assertNull($authentication->allowedCredentialIds);
        self::assertFalse($authentication->requireUserVerification);
        self::assertFalse($authentication->allowCrossOrigin);
        self::assertSame([], $authentication->allowedTopOrigins);
        self::assertNull($authentication->expectedUserHandle);
    }

    /**
     * A VerificationException carries the machine-readable reason *and* a human-readable message,
     * and keeps the underlying failure as its previous exception so the cause stays diagnosable.
     */
    public function testVerificationExceptionCarriesMessageAndCause(): void
    {
        try {
            (new RelyingParty())->verifyRegistration(
                self::registrationCredential($this->coseEntries, attestationObjectOverride: 'not-valid-cbor-at-all'),
                self::registrationExpectations(),
                new InMemoryCredentialStore(),
            );
            self::fail('Expected a VerificationException');

        } catch (VerificationException $e) {
            self::assertSame(VerificationException::MALFORMED_RESPONSE, $e->reason);
            self::assertSame('Malformed registration response: Malformed attestation object', $e->getMessage());
            self::assertInstanceOf(MalformedDataException::class, $e->getPrevious());
        }
    }

    // --- Assertion helpers ----------------------------------------------------------------------

    /**
     * @param VerificationException::*                              $reason
     * @param PublicKeyCredential<AuthenticatorAttestationResponse> $credential
     */
    private function assertRegistrationFails(
        string $reason,
        PublicKeyCredential $credential,
        ?string $message = null,
    ): void
    {
        $this->assertVerificationFailure($reason, static fn () =>
            (new RelyingParty())->verifyRegistration($credential, self::registrationExpectations(), new InMemoryCredentialStore()), $message);
    }

    /**
     * @param VerificationException::*                            $reason
     * @param PublicKeyCredential<AuthenticatorAssertionResponse> $credential
     */
    private function assertAuthenticationFails(
        string $reason,
        PublicKeyCredential $credential,
        CredentialStore $store,
        ?string $message = null,
    ): void
    {
        $this->assertVerificationFailure($reason, static fn () =>
            (new RelyingParty())->verifyAuthentication($credential, self::authenticationExpectations(), $store), $message);
    }

    /**
     * @param VerificationException::* $expectedReason
     * @param callable(): mixed        $cb
     *
     * @param-immediately-invoked-callable $cb
     */
    private function assertVerificationFailure(
        string $expectedReason,
        callable $cb,
        ?string $expectedMessage = null,
    ): void
    {
        try {
            $cb();
            self::fail("Expected a VerificationException with reason '{$expectedReason}'");

        } catch (VerificationException $e) {
            self::assertSame($expectedReason, $e->reason);

            if ($expectedMessage !== null) {
                self::assertStringMatchesFormat($expectedMessage, $e->getMessage());
            }
        }
    }

    // --- Fixture builders -----------------------------------------------------------------------

    /**
     * @param list<CoseAlgorithmIdentifier::*> $allowedAlgorithms
     * @param list<string>                     $allowedTopOrigins
     */
    private static function registrationExpectations(
        array $allowedAlgorithms = [CoseAlgorithmIdentifier::ES256],
        bool $requireUserVerification = false,
        bool $allowCrossOrigin = false,
        array $allowedTopOrigins = [],
        bool $conditionalMediation = false,
    ): RegistrationExpectations
    {
        return new RegistrationExpectations(
            challenge: self::CHALLENGE,
            rpId: self::RP_ID,
            origins: [self::ORIGIN],
            allowedAlgorithms: $allowedAlgorithms,
            requireUserVerification: $requireUserVerification,
            allowCrossOrigin: $allowCrossOrigin,
            allowedTopOrigins: $allowedTopOrigins,
            conditionalMediation: $conditionalMediation,
        );
    }

    /**
     * @param list<string>|null $allowedCredentialIds
     * @param list<string>      $allowedTopOrigins
     */
    private static function authenticationExpectations(
        ?array $allowedCredentialIds = null,
        bool $requireUserVerification = false,
        bool $allowCrossOrigin = false,
        array $allowedTopOrigins = [],
        ?string $expectedUserHandle = null,
    ): AuthenticationExpectations
    {
        return new AuthenticationExpectations(
            challenge: self::CHALLENGE,
            rpId: self::RP_ID,
            origins: [self::ORIGIN],
            allowedCredentialIds: $allowedCredentialIds,
            requireUserVerification: $requireUserVerification,
            allowCrossOrigin: $allowCrossOrigin,
            allowedTopOrigins: $allowedTopOrigins,
            expectedUserHandle: $expectedUserHandle,
        );
    }

    private function registeredRecord(
        int $signCount = 0,
        string $userHandle = self::USER_HANDLE,
        bool $backupEligible = false,
    ): CredentialRecord
    {
        return new CredentialRecord(
            credentialId: self::CREDENTIAL_ID,
            publicKey: CoseKey::fromCborMap(self::cborMap($this->coseEntries)),
            signCount: $signCount,
            userHandle: $userHandle,
            uvInitialized: true,
            backupEligible: $backupEligible,
            backupState: false,
        );
    }

    private static function storeWith(CredentialRecord $record): InMemoryCredentialStore
    {
        $store = new InMemoryCredentialStore();
        $store->add($record);

        return $store;
    }

    private static function storeWithUnusableKey(string $keyBytes): CredentialStore
    {
        return new class ($keyBytes, self::USER_HANDLE) implements CredentialStore {

            public function __construct(
                private readonly string $keyBytes,
                private readonly string $userHandle,
            )
            {
            }

            public function findCredentialByCredentialId(string $credentialId): CredentialRecord
            {
                return new CredentialRecord(
                    credentialId: $credentialId,
                    publicKey: CoseKey::fromBytes($this->keyBytes),
                    signCount: 0,
                    userHandle: $this->userHandle,
                    uvInitialized: true,
                    backupEligible: false,
                    backupState: false,
                );
            }

        };
    }

    /**
     * `$attestationKey`/`$attestationAlg` build a `packed` self-attestation statement signed live
     * over `authData ‖ SHA-256(clientDataJSON)`; `$attStmtAlgOverride` declares a different `alg`
     * in the statement than was used to sign, `$tamperAttestationSignature` flips the leading DER
     * byte (malformed signature), `$signWrongAttestationMessage` signs a different message so the
     * signature is well-formed but does not verify, and `$attStmtOverride` replaces the statement
     * CBOR wholesale (for the x5c / missing-field negatives).
     *
     * @param array<int, int|string>          $coseEntries
     * @param CoseAlgorithmIdentifier::*|null $attestationAlg
     * @return PublicKeyCredential<AuthenticatorAttestationResponse>
     */
    private static function registrationCredential(
        array $coseEntries,
        string $type = 'webauthn.create',
        string $challenge = self::CHALLENGE,
        string $origin = self::ORIGIN,
        ?bool $crossOrigin = null,
        string $rpId = self::RP_ID,
        ?int $flags = null,
        int $signCount = 0,
        string $fmt = 'none',
        string $credentialId = self::CREDENTIAL_ID,
        bool $includeAttestedCredentialData = true,
        ?string $topOrigin = null,
        ?string $attestationObjectOverride = null,
        ?OpenSSLAsymmetricKey $attestationKey = null,
        ?int $attestationAlg = null,
        ?int $attStmtAlgOverride = null,
        bool $tamperAttestationSignature = false,
        bool $signWrongAttestationMessage = false,
        ?string $attStmtOverride = null,
        ?string $clientDataJsonOverride = null,
    ): PublicKeyCredential
    {
        $flags ??= self::FLAGS_UP_UV | AuthenticatorData::FLAG_ATTESTED_CREDENTIAL_DATA;

        $attestedCredentialData = $includeAttestedCredentialData
            ? self::AAGUID . pack('n', strlen($credentialId)) . $credentialId . CborTestEncoder::intMap($coseEntries)
            : null;

        $authData = self::authenticatorData($rpId, $flags, $signCount, $attestedCredentialData);
        $clientDataJson = $clientDataJsonOverride ?? self::clientDataJson($type, $challenge, $origin, $crossOrigin, $topOrigin);

        $attStmt = $attStmtOverride ?? CborTestEncoder::map([]);

        if ($attestationKey !== null && $attestationAlg !== null) {
            $message = $authData . hash('sha256', $clientDataJson, binary: true);

            // Sign a *different* message with the same key: the produced signature stays syntactically
            // valid (a well-formed ECDSA DER structure, so openssl_verify returns 0 — a genuine
            // mismatch — rather than -1), but does not verify against authData ‖ SHA-256(clientDataJSON).
            $signature = self::sign($attestationKey, $signWrongAttestationMessage ? $message . "\x00" : $message, $attestationAlg);

            if ($tamperAttestationSignature) {
                $signature[0] = chr(ord($signature[0]) ^ 0x01);
            }

            $attStmt = CborTestEncoder::map([
                [CborTestEncoder::textString('alg'), CborTestEncoder::int($attStmtAlgOverride ?? $attestationAlg)],
                [CborTestEncoder::textString('sig'), CborTestEncoder::byteString($signature)],
            ]);
        }

        $attestationObject = $attestationObjectOverride ?? CborTestEncoder::map([
            [CborTestEncoder::textString('fmt'), CborTestEncoder::textString($fmt)],
            [CborTestEncoder::textString('attStmt'), $attStmt],
            [CborTestEncoder::textString('authData'), CborTestEncoder::byteString($authData)],
        ]);

        return PublicKeyCredential::fromRegistrationResponseJson(JsonObject::fromString(json_encode([
            'id' => Base64::urlEncode($credentialId),
            'rawId' => Base64::urlEncode($credentialId),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => Base64::urlEncode($clientDataJson),
                'attestationObject' => Base64::urlEncode($attestationObject),
                'transports' => ['internal'],
            ],
        ], JSON_THROW_ON_ERROR)));
    }

    /**
     * @param CoseAlgorithmIdentifier::* $alg
     * @return PublicKeyCredential<AuthenticatorAssertionResponse>
     */
    private static function authenticationCredential(
        OpenSSLAsymmetricKey $privateKey,
        int $alg,
        string $type = 'webauthn.get',
        string $challenge = self::CHALLENGE,
        string $origin = self::ORIGIN,
        ?bool $crossOrigin = null,
        string $rpId = self::RP_ID,
        ?int $flags = null,
        int $signCount = 1,
        string $credentialId = self::CREDENTIAL_ID,
        ?string $userHandle = self::USER_HANDLE,
        bool $tamperSignature = false,
        ?string $topOrigin = null,
        ?string $authDataOverride = null,
        ?string $clientDataJsonOverride = null,
    ): PublicKeyCredential
    {
        $flags ??= self::FLAGS_UP_UV;
        $authData = $authDataOverride ?? self::authenticatorData($rpId, $flags, $signCount, null);
        $clientDataJson = $clientDataJsonOverride ?? self::clientDataJson($type, $challenge, $origin, $crossOrigin, $topOrigin);

        $signature = self::sign($privateKey, $authData . hash('sha256', $clientDataJson, binary: true), $alg);

        if ($tamperSignature) {
            $signature[0] = chr(ord($signature[0]) ^ 0x01);
        }

        $response = [
            'clientDataJSON' => Base64::urlEncode($clientDataJson),
            'authenticatorData' => Base64::urlEncode($authData),
            'signature' => Base64::urlEncode($signature),
        ];

        if ($userHandle !== null) {
            $response['userHandle'] = Base64::urlEncode($userHandle);
        }

        return PublicKeyCredential::fromAuthenticationResponseJson(JsonObject::fromString(json_encode([
            'id' => Base64::urlEncode($credentialId),
            'rawId' => Base64::urlEncode($credentialId),
            'type' => 'public-key',
            'response' => $response,
        ], JSON_THROW_ON_ERROR)));
    }

    private static function authenticatorData(
        string $rpId,
        int $flags,
        int $signCount,
        ?string $attestedCredentialData,
    ): string
    {
        return hash('sha256', $rpId, binary: true)
            . chr($flags)
            . pack('N', $signCount)
            . ($attestedCredentialData ?? '');
    }

    private static function clientDataJson(
        string $type,
        string $challenge,
        string $origin,
        ?bool $crossOrigin,
        ?string $topOrigin,
    ): string
    {
        $data = [
            'type' => $type,
            'challenge' => Base64::urlEncode($challenge),
            'origin' => $origin,
        ];

        if ($crossOrigin !== null) {
            $data['crossOrigin'] = $crossOrigin;
        }

        if ($topOrigin !== null) {
            $data['topOrigin'] = $topOrigin;
        }

        return json_encode($data, JSON_THROW_ON_ERROR);
    }

}
