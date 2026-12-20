<?php declare(strict_types = 1);

namespace ShipMonk\PasskeysTests;

use InvalidArgumentException;
use LogicException;
use OpenSSLAsymmetricKey;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProviderExternal;
use ShipMonk\Passkeys\Base64\Base64;
use ShipMonk\Passkeys\Ceremony\CredentialRecord;
use ShipMonk\Passkeys\Ceremony\RegistrationResult;
use ShipMonk\Passkeys\Ceremony\VerificationException;
use ShipMonk\Passkeys\Cose\CoseAlgorithmIdentifier;
use ShipMonk\Passkeys\Cose\CoseKey;
use ShipMonk\Passkeys\Cose\CoseKeyException;
use ShipMonk\Passkeys\Credential\AuthenticatorData;
use ShipMonk\Passkeys\Credential\MalformedDataException;
use ShipMonk\Passkeys\Enum\AuthenticatorAttachment;
use ShipMonk\Passkeys\Enum\AuthenticatorTransport;
use ShipMonk\Passkeys\Enum\PublicKeyCredentialType;
use ShipMonk\Passkeys\Enum\ResidentKeyRequirement;
use ShipMonk\Passkeys\Enum\UserVerificationRequirement;
use ShipMonk\Passkeys\Options\PublicKeyCredentialDescriptor;
use ShipMonk\Passkeys\Options\PublicKeyCredentialParameters;
use ShipMonk\Passkeys\Options\PublicKeyCredentialRequestOptions;
use ShipMonk\Passkeys\PasskeyFlow;
use ShipMonk\Passkeys\PasskeyStore;
use ShipMonk\Passkeys\PendingAuthentication;
use ShipMonk\Passkeys\PendingCeremonyStore;
use ShipMonk\Passkeys\PendingRegistration;
use ShipMonk\Passkeys\RegisteredPasskey;
use ShipMonk\Passkeys\Testing\FakeAuthenticator;
use ShipMonk\PasskeysTests\Cbor\CborTestEncoder;
use ShipMonk\PasskeysTests\Cose\CoseKeyMaterialTest;
use stdClass;
use function array_map;
use function base64_encode;
use function chr;
use function hash;
use function hash_hmac;
use function json_decode;
use function json_encode;
use function ord;
use function pack;
use function str_repeat;
use function strlen;
use const JSON_THROW_ON_ERROR;

/**
 * Exercises {@see PasskeyFlow} against in-memory stores ({@see InMemoryPasskeyStore},
 * {@see InMemoryPendingCeremonyStore}), covering both entry flows — usernameless (dedicated
 * button / conditional mediation) and two-step (username first) — plus the challenge-keyed
 * pending-ceremony state that lets them run concurrently.
 *
 * The §7.2 checks themselves are covered by {@see RelyingPartyTest}; here only a representative
 * failure per layer asserts that the flow wires expectations and state correctly.
 */
#[CoversClass(PasskeyFlow::class)]
#[CoversClass(RegisteredPasskey::class)]
#[CoversClass(PendingAuthentication::class)]
#[CoversClass(PendingRegistration::class)]
#[CoversClass(CredentialRecord::class)]
final class PasskeyFlowTest extends CryptoTestCase
{

    private const string RP_ID = 'example.com';
    private const string ORIGIN = 'https://example.com';

    private const string ALICE = 'alice@example.com';
    private const string ALICE_HANDLE = 'alice-handle-0001';
    private const string ALICE_CREDENTIAL_ID = "\x0a\x0a\x0a\x0a\x0a\x0a\x0a\x0a\x0a\x0a\x0a\x0a\x0a\x0a\x0a\x0a";
    private const string BOB_HANDLE = 'bob-handle-000002';
    private const string BOB_CREDENTIAL_ID = "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b";
    private const string DAVE = 'dave@example.com';
    private const string DAVE_HANDLE = 'dave-handle-00004';
    private const string NEW_CREDENTIAL_ID = "\x0d\x0d\x0d\x0d\x0d\x0d\x0d\x0d\x0d\x0d\x0d\x0d\x0d\x0d\x0d\x0d";
    private const string AAGUID = "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10";

    private const string HARDENING_SECRET = 'enumeration-hardening-secret-32b!';

    private const string FIXED_CHALLENGE = 'a-fixed-32-byte-challenge-value!';
    private const string EMBEDDER_ORIGIN = 'https://embedder.example';
    private const string DECOY_CREDENTIAL_ID = "\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e";

    private const int FLAGS_UP_UV = AuthenticatorData::FLAG_USER_PRESENT | AuthenticatorData::FLAG_USER_VERIFIED;

    /**
     * @var array<int, int|string>
     */
    private array $coseEntries;

    private OpenSSLAsymmetricKey $privateKey;

    private InMemoryPasskeyStore $store;

    private InMemoryPendingCeremonyStore $pending;

    protected function setUp(): void
    {
        [$this->privateKey, $this->coseEntries] = self::generateKeyAndCoseEntries(CoseAlgorithmIdentifier::ES256);
        $this->store = new InMemoryPasskeyStore();
        $this->pending = new InMemoryPendingCeremonyStore();
    }

    // --- Flow 1: usernameless (dedicated button / conditional mediation) ------------------------

    public function testUsernamelessRoundTrip(): void
    {
        $flow = $this->flowWithAlice();

        $options = $flow->authenticationOptions();

        self::assertSame(32, strlen($options->challenge));
        self::assertSame(self::RP_ID, $options->rpId);
        self::assertNull($options->allowCredentials);
        self::assertSame(UserVerificationRequirement::REQUIRED, $options->userVerification);
        self::assertSame(PublicKeyCredentialRequestOptions::RECOMMENDED_TIMEOUT, $options->timeout);

        $pending = $this->pending->pendingAuthentications[base64_encode($options->challenge)] ?? null;
        self::assertNotNull($pending);
        self::assertNull($pending->userHandle);

        $result = $flow->authenticate($this->aliceAssertion($options->challenge, signCount: 7));

        self::assertSame(self::ALICE_HANDLE, $result->userHandle);
        self::assertSame(self::ALICE_CREDENTIAL_ID, $result->credentialId);
        self::assertSame(7, $result->newSignCount);
        self::assertSame([$result], $this->store->updatedCredentials);
        self::assertSame([], $this->pending->pendingAuthentications);
    }

    public function testReplayedResponseIsRejected(): void
    {
        $flow = $this->flowWithAlice();
        $body = $this->aliceAssertion($flow->authenticationOptions()->challenge);

        $flow->authenticate($body);

        $this->assertAuthenticationFails(VerificationException::CHALLENGE_MISMATCH, $flow, $body);
        self::assertCount(1, $this->store->updatedCredentials);
    }

    // --- Flow 2: two-step (username first) -------------------------------------------------------

    public function testTwoStepRoundTripPinsIdentifiedUser(): void
    {
        $flow = $this->flowWithAlice();

        $options = $flow->authenticationOptions(self::ALICE);

        self::assertNotNull($options->allowCredentials);
        self::assertCount(1, $options->allowCredentials);
        self::assertSame(self::ALICE_CREDENTIAL_ID, $options->allowCredentials[0]->id);
        self::assertSame(['hybrid', 'internal'], $options->allowCredentials[0]->transports);
        self::assertSame(self::ALICE_HANDLE, $this->pending->pendingAuthentications[base64_encode($options->challenge)]->userHandle ?? null);

        $result = $flow->authenticate($this->aliceAssertion($options->challenge));

        self::assertSame(self::ALICE_HANDLE, $result->userHandle);
    }

    public function testTwoStepRejectsAnotherUsersCredential(): void
    {
        $flow = $this->flowWithAlice();
        [$bobKey, $bobCoseEntries] = self::generateKeyAndCoseEntries(CoseAlgorithmIdentifier::ES256);
        $this->store->addUser('bob@example.com', self::BOB_HANDLE);
        $this->store->addCredential($this->record(self::BOB_CREDENTIAL_ID, self::BOB_HANDLE, $bobCoseEntries));

        $options = $flow->authenticationOptions(self::ALICE);

        $this->assertAuthenticationFails(
            VerificationException::CREDENTIAL_NOT_ALLOWED,
            $flow,
            self::assertionBody($bobKey, $options->challenge, self::BOB_CREDENTIAL_ID, self::BOB_HANDLE),
        );
    }

    public function testUnknownUsernamePinsCeremonyToNoAccount(): void
    {
        $flow = $this->flowWithAlice();

        $options = $flow->authenticationOptions('nobody@example.com');

        // The options look like those of an account without passkeys…
        self::assertNull($options->allowCredentials);

        // …and so does the ceremony: it is pinned to a fresh handle that belongs to no account, so
        // even a valid passkey of an existing account cannot complete it. Left unpinned, it would
        // sign alice in — and tell anyone with an account that nobody@example.com does not exist.
        $pending = $this->pending->pendingAuthentications[base64_encode($options->challenge)] ?? null;
        self::assertNotNull($pending);
        self::assertNotNull($pending->userHandle);
        self::assertNotSame(self::ALICE_HANDLE, $pending->userHandle);
        $this->assertAuthenticationFails(
            VerificationException::USER_HANDLE_MISMATCH,
            $flow,
            $this->aliceAssertion($options->challenge),
        );
    }

    public function testKnownUserWithoutPasskeysStaysPinned(): void
    {
        $flow = $this->flowWithAlice();
        $this->store->addUser('carol@example.com', 'carol-handle-0003');

        $options = $flow->authenticationOptions('carol@example.com');

        // Nothing to allow-list, but the ceremony still belongs to carol: alice's passkey must not pass.
        self::assertNull($options->allowCredentials);
        $this->assertAuthenticationFails(
            VerificationException::USER_HANDLE_MISMATCH,
            $flow,
            $this->aliceAssertion($options->challenge),
        );
    }

    // --- Flow 2 hardening: username-enumeration mitigation (§14.6.2) ----------------------------

    public function testHardeningFabricatesStableAllowCredentialsForUnknownUsername(): void
    {
        $flow = $this->hardenedFlowWithAlice();

        $options = $flow->authenticationOptions('nobody@example.com');

        // An unknown account now looks like one with passkeys, not an empty allow-list.
        self::assertNotNull($options->allowCredentials);
        self::assertCount(1, $options->allowCredentials);
        self::assertSame(PublicKeyCredentialType::PUBLIC_KEY, $options->allowCredentials[0]->type);
        // Lexicographic, as conforming clients report transports (WebAuthn §5.2.1) — any other
        // order would give the decoy away.
        self::assertSame(['hybrid', 'internal'], $options->allowCredentials[0]->transports);
        self::assertSame(
            hash_hmac('sha256', 'nobody@example.com', self::HARDENING_SECRET, true),
            $options->allowCredentials[0]->id,
        );

        // The ceremony is pinned to a handle of no account, never left open to any passkey.
        $pending = $this->pending->pendingAuthentications[base64_encode($options->challenge)] ?? null;
        self::assertNotNull($pending);
        self::assertNotNull($pending->userHandle);
        self::assertNotSame(self::ALICE_HANDLE, $pending->userHandle);
    }

    public function testHardeningFabricationIsStablePerUsernameAndUnlikeRealIds(): void
    {
        $flow = $this->hardenedFlowWithAlice();

        $first = $this->onlyAllowCredentialId($flow->authenticationOptions('nobody@example.com'));
        $again = $this->onlyAllowCredentialId($flow->authenticationOptions('nobody@example.com'));
        $other = $this->onlyAllowCredentialId($flow->authenticationOptions('someone-else@example.com'));

        self::assertSame($first, $again); // stable across repeated probes
        self::assertNotSame($first, $other); // varies per username
        self::assertNotSame(self::ALICE_CREDENTIAL_ID, $first); // never collides with a real id
    }

    public function testHardeningFabricatesForKnownUserWithoutPasskeysButStaysPinned(): void
    {
        $flow = $this->hardenedFlowWithAlice();
        $this->store->addUser('carol@example.com', 'carol-handle-0003');

        $options = $flow->authenticationOptions('carol@example.com');

        // Carol has no passkeys, so her options get a decoy…
        self::assertSame(
            hash_hmac('sha256', 'carol@example.com', self::HARDENING_SECRET, true),
            $this->onlyAllowCredentialId($options),
        );

        // …yet the decoy never weakens verification — the ceremony is still pinned to carol.
        $this->assertAuthenticationFails(
            VerificationException::USER_HANDLE_MISMATCH,
            $flow,
            $this->aliceAssertion($options->challenge),
        );
    }

    public function testHardeningFailsClosedForNonExistentAccount(): void
    {
        $flow = $this->hardenedFlowWithAlice();

        // A username with no account yields a ceremony pinned to a handle of no account plus a
        // fabricated decoy descriptor — the §14.6.2 mitigation shaping only the options response.
        $options = $flow->authenticationOptions('ghost@example.com');
        $pending = $this->pending->pendingAuthentications[base64_encode($options->challenge)] ?? null;
        self::assertNotNull($pending);
        self::assertNotNull($pending->userHandle);

        // Completing that ceremony proves the decoy only shapes the options and never lets a login
        // through: the pinned handle has no credentials, so the allow-list check is skipped and the
        // credential lookup runs first — so the fabricated descriptor id (never registered for
        // anyone) fails closed with UNKNOWN_CREDENTIAL before any signature/authenticator-data
        // content is inspected.
        $this->assertAuthenticationFails(
            VerificationException::UNKNOWN_CREDENTIAL,
            $flow,
            self::assertionBody(
                $this->privateKey,
                $options->challenge,
                $this->onlyAllowCredentialId($options),
                'ghost-handle-000001',
            ),
        );

        // Nothing was persisted for the ghost account — the flow failed closed.
        self::assertSame([], $this->store->updatedCredentials);
    }

    /**
     * A username with no account and an account without passkeys must not only get the same
     * options but also fail the same way — whether the attacker answers with a passkey of their own
     * account or replays the fabricated credential id (WebAuthn §14.6.2).
     */
    public function testHardeningFailsAlikeForUnknownAndPasskeylessAccounts(): void
    {
        $flow = $this->hardenedFlowWithAlice();
        $this->store->addUser('carol@example.com', 'carol-handle-0003');

        $failures = [];

        foreach (['nobody@example.com', 'carol@example.com'] as $username) {
            $ownPasskey = $flow->authenticationOptions($username);
            $decoy = $flow->authenticationOptions($username);

            $failures[$username] = [
                $this->authenticationFailure($flow, $this->aliceAssertion($ownPasskey->challenge)),
                $this->authenticationFailure(
                    $flow,
                    self::assertionBody($this->privateKey, $decoy->challenge, $this->onlyAllowCredentialId($decoy), self::ALICE_HANDLE),
                ),
            ];
        }

        self::assertSame(
            [
                [VerificationException::USER_HANDLE_MISMATCH, 'Credential does not belong to the identified user'],
                [VerificationException::UNKNOWN_CREDENTIAL, 'Credential is not registered'],
            ],
            $failures['nobody@example.com'],
        );
        self::assertSame($failures['nobody@example.com'], $failures['carol@example.com']);
    }

    public function testHardeningKeepsRealCredentialsForKnownUserWithPasskeys(): void
    {
        $flow = $this->hardenedFlowWithAlice();

        $options = $flow->authenticationOptions(self::ALICE);

        // A real account is served its real credentials, not a decoy.
        self::assertSame(self::ALICE_CREDENTIAL_ID, $this->onlyAllowCredentialId($options));
    }

    public function testHardeningLeavesUsernamelessFlowWithoutAllowCredentials(): void
    {
        $flow = $this->hardenedFlowWithAlice();

        // No username: still the discoverable-credential flow, no allow-list to fabricate.
        self::assertNull($flow->authenticationOptions()->allowCredentials);
    }

    public function testHardeningRejectsTooShortSecret(): void
    {
        $flow = $this->hardenedFlowWithAlice('short-secret');

        $this->expectException(InvalidArgumentException::class);
        $flow->authenticationOptions('nobody@example.com');
    }

    /**
     * The 16-byte floor on the hardening secret is inclusive — exactly 16 bytes is accepted.
     */
    public function testHardeningAcceptsSecretExactlyAtTheMinimumLength(): void
    {
        $secret = str_repeat('s', 16);
        $flow = $this->hardenedFlowWithAlice($secret);

        $options = $flow->authenticationOptions('nobody@example.com');

        self::assertSame(
            hash_hmac('sha256', 'nobody@example.com', $secret, binary: true),
            $this->onlyAllowCredentialId($options),
        );
    }

    // --- Combined flows: challenge-keyed pending ceremonies -------------------------------------

    public function testConcurrentCeremoniesAreKeyedByChallenge(): void
    {
        $flow = $this->flowWithAlice();

        // Page load starts a conditional-mediation ceremony, the login form a pinned one.
        $conditionalOptions = $flow->authenticationOptions();
        $twoStepOptions = $flow->authenticationOptions(self::ALICE);
        self::assertCount(2, $this->pending->pendingAuthentications);

        // Answering the earlier ceremony works and leaves the later one intact, and vice versa.
        $flow->authenticate($this->aliceAssertion($conditionalOptions->challenge));
        self::assertCount(1, $this->pending->pendingAuthentications);

        $flow->authenticate($this->aliceAssertion($twoStepOptions->challenge, signCount: 2));
        self::assertSame([], $this->pending->pendingAuthentications);
        self::assertCount(2, $this->store->updatedCredentials);
    }

    // --- Registration -----------------------------------------------------------------------------

    public function testRegistrationThenLoginRoundTrip(): void
    {
        $flow = $this->createFlow();

        $options = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE);

        self::assertSame('Example RP', $options->rp->name);
        self::assertSame(self::RP_ID, $options->rp->id);
        self::assertSame(self::DAVE_HANDLE, $options->user->id);
        self::assertSame(self::DAVE, $options->user->name);
        self::assertSame(self::DAVE, $options->user->displayName);
        // The test environment has OpenSSL 3.5+, so the default offers ML-DSA first.
        self::assertSame(
            [
                CoseAlgorithmIdentifier::ML_DSA_44,
                CoseAlgorithmIdentifier::ML_DSA_65,
                CoseAlgorithmIdentifier::ML_DSA_87,
                CoseAlgorithmIdentifier::ES384,
                CoseAlgorithmIdentifier::ES512,
                CoseAlgorithmIdentifier::RS256,
                CoseAlgorithmIdentifier::ES256,
                CoseAlgorithmIdentifier::EdDSA,
            ],
            array_map(static fn (PublicKeyCredentialParameters $parameters) => $parameters->alg, $options->pubKeyCredParams),
        );
        self::assertSame(ResidentKeyRequirement::REQUIRED, $options->authenticatorSelection?->residentKey);
        self::assertSame(UserVerificationRequirement::REQUIRED, $options->authenticatorSelection->userVerification);
        self::assertNull($options->excludeCredentials);
        self::assertSame(32, strlen($options->challenge));

        $pending = $this->pending->pendingRegistrations[base64_encode($options->challenge)] ?? null;
        self::assertNotNull($pending);
        self::assertSame(self::DAVE_HANDLE, $pending->userHandle);

        $registered = $flow->register($this->registrationBody($options->challenge));

        self::assertSame(self::DAVE_HANDLE, $registered->userHandle);
        self::assertSame(AuthenticatorAttachment::PLATFORM, $registered->authenticatorAttachment);
        self::assertFalse($registered->conditionalMediation);
        self::assertSame(self::NEW_CREDENTIAL_ID, $registered->result->credentialId);
        self::assertSame(['internal'], $registered->toCredentialRecord()->transports);
        self::assertSame([$registered], $this->store->savedPasskeys);
        self::assertSame([], $this->pending->pendingRegistrations);

        // The passkey saved by the flow immediately works for a usernameless login.
        $loginOptions = $flow->authenticationOptions();
        $result = $flow->authenticate(self::assertionBody(
            $this->privateKey,
            $loginOptions->challenge,
            self::NEW_CREDENTIAL_ID,
            self::DAVE_HANDLE,
        ));
        self::assertSame(self::DAVE_HANDLE, $result->userHandle);
    }

    public function testConditionalMediationRegistrationRoundTrip(): void
    {
        $flow = $this->createFlow();

        $options = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE, conditionalMediation: true);

        // A silent creation could never satisfy `required`, so the options ask for `preferred`.
        self::assertSame(UserVerificationRequirement::PREFERRED, $options->authenticatorSelection?->userVerification);
        self::assertSame(ResidentKeyRequirement::REQUIRED, $options->authenticatorSelection->residentKey);

        $pending = $this->pending->pendingRegistrations[base64_encode($options->challenge)] ?? null;
        self::assertNotNull($pending);
        self::assertTrue($pending->conditionalMediation);

        // The passkey is created without user interaction: neither UP nor UV is set, and both
        // checks are relaxed for this ceremony only.
        $registered = $flow->register($this->registrationBody($options->challenge, flags: 0));

        self::assertTrue($registered->conditionalMediation);
        self::assertFalse($registered->result->userVerified);
        self::assertFalse($registered->toCredentialRecord()->uvInitialized);
        self::assertSame([$registered], $this->store->savedPasskeys);
    }

    public function testModalRegistrationStillRequiresUserPresence(): void
    {
        $flow = $this->createFlow();

        $options = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE);

        $this->assertRegistrationFails(
            VerificationException::USER_NOT_PRESENT,
            $flow,
            $this->registrationBody($options->challenge, flags: 0),
        );
        self::assertSame([], $this->store->savedPasskeys);
    }

    public function testModalRegistrationStillRequiresUserVerification(): void
    {
        $flow = $this->createFlow();

        $options = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE);

        $this->assertRegistrationFails(
            VerificationException::USER_NOT_VERIFIED,
            $flow,
            $this->registrationBody($options->challenge, flags: AuthenticatorData::FLAG_USER_PRESENT),
        );
        self::assertSame([], $this->store->savedPasskeys);
    }

    /**
     * The display name is what authenticator UIs label the passkey with, so an explicitly supplied
     * one must be passed through unchanged; only its absence falls back to the username.
     */
    public function testRegistrationOptionsUseTheSuppliedDisplayName(): void
    {
        $flow = $this->createFlow();

        $options = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE, displayName: 'Dave Doe');

        self::assertSame(self::DAVE, $options->user->name);
        self::assertSame('Dave Doe', $options->user->displayName);
    }

    public function testRegistrationOptionsExcludeExistingCredentials(): void
    {
        $flow = $this->flowWithAlice();

        $options = $flow->registrationOptions(self::ALICE_HANDLE, self::ALICE);

        self::assertNotNull($options->excludeCredentials);
        self::assertCount(1, $options->excludeCredentials);
        self::assertSame(self::ALICE_CREDENTIAL_ID, $options->excludeCredentials[0]->id);
        self::assertSame(['hybrid', 'internal'], $options->excludeCredentials[0]->transports);
        self::assertObjectHasProperty('excludeCredentials', self::decodeJsonObject($options->toJson()));
        self::assertSame([self::ALICE_HANDLE], $this->store->credentialLookups);
    }

    /**
     * For account recovery, the options can leave out the account's passkeys. The flow then does
     * not read them from the store, and the JSON has no `excludeCredentials` member.
     */
    public function testRegistrationOptionsCanLeaveOutExistingCredentials(): void
    {
        $flow = $this->flowWithAlice();

        $options = $flow->registrationOptions(self::ALICE_HANDLE, self::ALICE, excludeExistingCredentials: false);

        self::assertNull($options->excludeCredentials);
        self::assertObjectNotHasProperty('excludeCredentials', self::decodeJsonObject($options->toJson()));
        self::assertSame([], $this->store->credentialLookups);

        $pending = $this->pending->pendingRegistrations[base64_encode($options->challenge)] ?? null;
        self::assertNotNull($pending);
        self::assertSame(self::ALICE_HANDLE, $pending->userHandle);
        self::assertFalse($pending->conditionalMediation);
    }

    /**
     * Recovery often runs on a device that already holds a passkey of the account. With the default
     * options that authenticator refuses to create a new passkey; without `excludeCredentials` it
     * creates one, and the flow registers it as a new credential of the same account. (A real
     * authenticator also replaces its old discoverable passkey; the fake one keeps both.)
     */
    public function testRecoveryRegistrationSucceedsOnAuthenticatorThatHoldsAPasskeyOfTheAccount(): void
    {
        $flow = $this->createFlow();
        $authenticator = new FakeAuthenticator(origin: self::ORIGIN);
        $this->store->addUser(self::DAVE, self::DAVE_HANDLE);

        $old = $flow->register($authenticator->createPasskey($flow->registrationOptions(self::DAVE_HANDLE, self::DAVE)->toJson()));

        self::assertException(
            LogicException::class,
            '%aInvalidStateError%a',
            static fn () => $authenticator->createPasskey($flow->registrationOptions(self::DAVE_HANDLE, self::DAVE)->toJson()),
        );
        self::assertCount(1, $authenticator->getPasskeys());

        $recovered = $flow->register(
            $authenticator->createPasskey(
                $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE, excludeExistingCredentials: false)->toJson(),
            ),
            expectedUserHandle: self::DAVE_HANDLE,
        );

        self::assertSame(self::DAVE_HANDLE, $recovered->userHandle);
        self::assertNotSame($old->result->credentialId, $recovered->result->credentialId);
        self::assertSame([$old, $recovered], $this->store->savedPasskeys);

        // The new passkey signs in.
        $result = $flow->authenticate($authenticator->authenticate($flow->authenticationOptions()->toJson()));
        self::assertSame(self::DAVE_HANDLE, $result->userHandle);
        self::assertSame($recovered->result->credentialId, $result->credentialId);
    }

    /**
     * A silent (conditional-mediation) creation must never replace a passkey that the user already
     * has, so the flow refuses the combination before it reads the store or stores a ceremony.
     */
    public function testConditionalMediationRegistrationCannotLeaveOutExistingCredentials(): void
    {
        $flow = $this->flowWithAlice();

        self::assertException(
            InvalidArgumentException::class,
            'A conditional-mediation registration must exclude the existing credentials%a',
            static fn () => $flow->registrationOptions(
                self::ALICE_HANDLE,
                self::ALICE,
                conditionalMediation: true,
                excludeExistingCredentials: false,
            ),
        );
        self::assertSame([], $this->pending->pendingRegistrations);
        self::assertSame([], $this->store->credentialLookups);
    }

    /**
     * Conforming clients report transports sorted and free of duplicates (WebAuthn §5.2.1). A stored
     * list that is not — e.g. from an older client — is served in that canonical form, so the order
     * never tells a real descriptor from a fabricated one.
     */
    public function testDescriptorsServeStoredTransportsInCanonicalOrder(): void
    {
        $flow = $this->createFlow();
        $this->store->addUser(self::ALICE, self::ALICE_HANDLE);
        $this->store->addCredential($this->record(self::ALICE_CREDENTIAL_ID, self::ALICE_HANDLE, $this->coseEntries, ['usb', 'internal', 'hybrid', 'usb']));
        $this->store->addCredential($this->record(self::BOB_CREDENTIAL_ID, self::ALICE_HANDLE, $this->coseEntries, null));

        $options = $flow->authenticationOptions(self::ALICE);

        self::assertNotNull($options->allowCredentials);
        self::assertCount(2, $options->allowCredentials);
        self::assertSame(['hybrid', 'internal', 'usb'], $options->allowCredentials[0]->transports);
        self::assertNull($options->allowCredentials[1]->transports);
    }

    public function testGenerateUserHandleReturnsFreshRandomBytes(): void
    {
        $flow = $this->createFlow();

        $handle = $flow->generateUserHandle();

        self::assertSame(64, strlen($handle));
        self::assertNotSame($handle, $flow->generateUserHandle());
    }

    public function testReplayedRegistrationResponseIsRejected(): void
    {
        $flow = $this->createFlow();
        $body = $this->registrationBody($flow->registrationOptions(self::DAVE_HANDLE, self::DAVE)->challenge);

        $flow->register($body);

        $this->assertRegistrationFails(VerificationException::CHALLENGE_MISMATCH, $flow, $body);
        self::assertCount(1, $this->store->savedPasskeys);
    }

    public function testRegisterAcceptsMatchingExpectedUserHandle(): void
    {
        $flow = $this->createFlow();
        $options = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE);

        $registered = $flow->register($this->registrationBody($options->challenge), expectedUserHandle: self::DAVE_HANDLE);

        self::assertSame(self::DAVE_HANDLE, $registered->userHandle);
        self::assertSame([$registered], $this->store->savedPasskeys);
    }

    /**
     * The app can give a label (e.g. a passkey name that the user typed). The flow does not check
     * or change it: the store gets it in saveCredential() and the caller gets it back.
     */
    public function testRegisterPassesLabelToStoreUnchanged(): void
    {
        $flow = $this->createFlow();
        $options = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE);

        $registered = $flow->register(
            $this->registrationBody($options->challenge),
            expectedUserHandle: self::DAVE_HANDLE,
            label: "  Dave's YubiKey  ",
        );

        self::assertSame("  Dave's YubiKey  ", $registered->label);
        self::assertSame([$registered], $this->store->savedPasskeys);
        self::assertSame("  Dave's YubiKey  ", $this->store->savedPasskeys[0]->label);
    }

    public function testRegisterWithoutLabelSavesNullLabel(): void
    {
        $flow = $this->createFlow();
        $options = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE);

        $registered = $flow->register($this->registrationBody($options->challenge));

        self::assertNull($registered->label);
        self::assertSame([$registered], $this->store->savedPasskeys);
        self::assertNull($this->store->savedPasskeys[0]->label);
    }

    public function testRegisterRejectsCeremonyOfAnotherUserHandleBeforePersisting(): void
    {
        $flow = $this->createFlow();

        // The ceremony was minted for dave, but completes in a session authenticated as alice —
        // e.g. options issued in another tab/session of the same browser.
        $options = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE);

        $this->assertRegistrationFails(
            VerificationException::USER_HANDLE_MISMATCH,
            $flow,
            $this->registrationBody($options->challenge),
            expectedUserHandle: self::ALICE_HANDLE,
        );
        self::assertSame([], $this->store->savedPasskeys);

        // The mismatching response still burned the ceremony — a challenge is single-use.
        self::assertSame([], $this->pending->pendingRegistrations);
    }

    public function testRegistrationRejectsDisallowedAlgorithm(): void
    {
        $flow = $this->createFlow();
        [, $ed448CoseEntries] = self::generateKeyAndCoseEntries(CoseAlgorithmIdentifier::Ed448);

        $options = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE);

        $this->assertRegistrationFails(
            VerificationException::UNSUPPORTED_ALGORITHM,
            $flow,
            $this->registrationBody($options->challenge, coseEntries: $ed448CoseEntries),
        );
        self::assertSame([], $this->store->savedPasskeys);
    }

    public function testMalformedRegistrationResponseIsRejected(): void
    {
        $flow = $this->createFlow();

        $this->assertRegistrationFails(VerificationException::MALFORMED_RESPONSE, $flow, 'not json', message: 'Malformed registration response: %s');
        $this->assertRegistrationFails(VerificationException::MALFORMED_RESPONSE, $flow, '{}', message: 'Malformed registration response: %s');
    }

    /**
     * `none` carries no signature, so key-material checks must run before a credential is saved.
     *
     * @param array<int, int|string> $entries
     */
    #[DataProviderExternal(CoseKeyMaterialTest::class, 'provideRejectedKeyMaterial')]
    public function testRegistrationRejectsKeyMaterialBeforePersisting(
        string $message,
        array $entries,
    ): void
    {
        $flow = new class (self::RP_ID, 'Example', [self::ORIGIN], $this->store, $this->pending) extends PasskeyFlow {

            protected function getAllowedAlgorithms(): array
            {
                return [CoseAlgorithmIdentifier::EdDSA, CoseAlgorithmIdentifier::Ed448];
            }

        };
        $options = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE);

        try {
            $flow->register($this->registrationBody($options->challenge, coseEntries: $entries));
            self::fail('Expected key material to be rejected');

        } catch (VerificationException $e) {
            self::assertSame(VerificationException::MALFORMED_RESPONSE, $e->reason);
            $cause = $e->getPrevious()?->getPrevious();
            self::assertInstanceOf(CoseKeyException::class, $cause);
            self::assertSame($message, $cause->getMessage());
        }

        self::assertSame([], $this->store->savedPasskeys);
    }

    /**
     * @param array<int, int|string> $entries
     */
    #[DataProviderExternal(CoseKeyMaterialTest::class, 'provideRejectedEcPoints')]
    public function testNoneRegistrationRejectsOffCurveEcPointsBeforePersisting(
        string $message,
        array $entries,
    ): void
    {
        $flow = new class (self::RP_ID, 'Example', [self::ORIGIN], $this->store, $this->pending) extends PasskeyFlow {

            protected function getAllowedAlgorithms(): array
            {
                return [CoseAlgorithmIdentifier::ES256, CoseAlgorithmIdentifier::ES384, CoseAlgorithmIdentifier::ES512];
            }

        };
        $options = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE);

        try {
            $flow->register($this->registrationBody($options->challenge, coseEntries: $entries));
            self::fail('Expected off-curve point to be rejected');

        } catch (VerificationException $e) {
            self::assertSame(VerificationException::MALFORMED_RESPONSE, $e->reason);
            $malformedData = $e->getPrevious();
            self::assertInstanceOf(MalformedDataException::class, $malformedData);
            $cause = $malformedData->getPrevious();
            self::assertInstanceOf(CoseKeyException::class, $cause);
            self::assertStringMatchesFormat($message, $cause->getMessage());
        }

        self::assertSame([], $this->store->savedPasskeys);
    }

    public function testPendingRegistrationsAndAuthenticationsAreSeparate(): void
    {
        $flow = $this->flowWithAlice();
        $authenticationChallenge = $flow->authenticationOptions()->challenge;
        $registrationChallenge = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE)->challenge;

        // A response of one kind cannot consume — or even burn — a ceremony of the other kind.
        $this->assertRegistrationFails(
            VerificationException::CHALLENGE_MISMATCH,
            $flow,
            $this->registrationBody($authenticationChallenge),
        );
        $this->assertAuthenticationFails(
            VerificationException::CHALLENGE_MISMATCH,
            $flow,
            $this->aliceAssertion($registrationChallenge),
        );
        self::assertCount(1, $this->pending->pendingAuthentications);
        self::assertCount(1, $this->pending->pendingRegistrations);
    }

    // --- Failure wiring ---------------------------------------------------------------------------

    public function testUnknownChallengeIsRejected(): void
    {
        $flow = $this->flowWithAlice();

        $this->assertAuthenticationFails(
            VerificationException::CHALLENGE_MISMATCH,
            $flow,
            $this->aliceAssertion('never-issued-challenge-32-bytes!'),
        );
    }

    public function testMalformedResponseIsRejected(): void
    {
        $flow = $this->flowWithAlice();
        $flow->authenticationOptions();

        $this->assertAuthenticationFails(VerificationException::MALFORMED_RESPONSE, $flow, 'not json', 'Malformed authentication response: %s');
        $this->assertAuthenticationFails(VerificationException::MALFORMED_RESPONSE, $flow, '{}', 'Malformed authentication response: %s');

        // A response that never parsed must not consume the pending ceremony.
        self::assertCount(1, $this->pending->pendingAuthentications);
    }

    public function testFailedVerificationDoesNotUpdateCredential(): void
    {
        $flow = $this->flowWithAlice();
        $options = $flow->authenticationOptions();

        $this->assertAuthenticationFails(
            VerificationException::INVALID_SIGNATURE,
            $flow,
            $this->aliceAssertion($options->challenge, tamperSignature: true),
        );
        self::assertSame([], $this->store->updatedCredentials);
    }

    // --- Policy defaults and overrides -----------------------------------------------------------

    public function testUserVerificationIsRequiredByDefault(): void
    {
        $flow = $this->flowWithAlice();
        $options = $flow->authenticationOptions();

        $this->assertAuthenticationFails(
            VerificationException::USER_NOT_VERIFIED,
            $flow,
            $this->aliceAssertion($options->challenge, flags: AuthenticatorData::FLAG_USER_PRESENT),
        );
    }

    public function testUserVerificationOverrideAcceptsUnverifiedAssertion(): void
    {
        $flow = $this->flowWithAlice(userVerification: UserVerificationRequirement::PREFERRED);
        $options = $flow->authenticationOptions();

        self::assertSame(UserVerificationRequirement::PREFERRED, $options->userVerification);

        $result = $flow->authenticate(
            $this->aliceAssertion($options->challenge, flags: AuthenticatorData::FLAG_USER_PRESENT),
        );
        self::assertFalse($result->userVerified);
    }

    public function testCrossOriginIsRejectedByDefault(): void
    {
        $flow = $this->flowWithAlice();
        $options = $flow->authenticationOptions();

        $this->assertAuthenticationFails(
            VerificationException::CROSS_ORIGIN_NOT_ALLOWED,
            $flow,
            $this->aliceAssertion($options->challenge, crossOrigin: true),
        );
    }

    public function testCrossOriginOverrideAcceptsCrossOriginAssertion(): void
    {
        $flow = $this->flowWithAlice(crossOriginAllowed: true);
        $options = $flow->authenticationOptions();

        $result = $flow->authenticate($this->aliceAssertion($options->challenge, crossOrigin: true));
        self::assertSame(self::ALICE_HANDLE, $result->userHandle);
    }

    // --- Signal API -------------------------------------------------------------------------------

    public function testAllAcceptedCredentialsSignalListsTheUsersCredentials(): void
    {
        $flow = $this->flowWithAlice();

        $signal = $flow->allAcceptedCredentialsSignal(self::ALICE_HANDLE);

        self::assertSame(self::RP_ID, $signal->rpId);
        self::assertSame(self::ALICE_HANDLE, $signal->userId);
        self::assertSame([self::ALICE_CREDENTIAL_ID], $signal->allAcceptedCredentialIds);
    }

    public function testAllAcceptedCredentialsSignalIsEmptyForAccountWithoutPasskeys(): void
    {
        $flow = $this->flowWithAlice();
        $this->store->addUser('carol@example.com', 'carol-handle-0003');

        // An account that has removed its last passkey yields an empty list — which prunes them all.
        $signal = $flow->allAcceptedCredentialsSignal('carol-handle-0003');

        self::assertSame([], $signal->allAcceptedCredentialIds);
    }

    public function testCurrentUserDetailsSignalReflectsTheAccount(): void
    {
        $flow = $this->flowWithAlice();
        $this->store->addUser('renamed@example.com', self::ALICE_HANDLE, 'Alice Renamed');

        $signal = $flow->currentUserDetailsSignal(self::ALICE_HANDLE);

        self::assertSame(self::RP_ID, $signal->rpId);
        self::assertSame(self::ALICE_HANDLE, $signal->userId);
        self::assertSame('renamed@example.com', $signal->name);
        self::assertSame('Alice Renamed', $signal->displayName);
    }

    public function testCurrentUserDetailsSignalThrowsForUnknownUserHandle(): void
    {
        $flow = $this->flowWithAlice();

        $this->expectException(InvalidArgumentException::class);
        $flow->currentUserDetailsSignal('no-such-handle');
    }

    // --- Customisation hooks ----------------------------------------------------------------------

    /**
     * The protected hooks are the documented customisation surface of the flow, so overriding them
     * in a subclass must actually steer the options each ceremony offers.
     */
    public function testOverriddenHooksSteerTheCeremonyOptions(): void
    {
        $flow = $this->customizedFlowWithAlice();

        $registrationOptions = $flow->registrationOptions(self::DAVE_HANDLE, self::DAVE);

        self::assertSame(self::FIXED_CHALLENGE, $registrationOptions->challenge);
        self::assertSame(
            [CoseAlgorithmIdentifier::ES512],
            array_map(static fn (PublicKeyCredentialParameters $parameters) => $parameters->alg, $registrationOptions->pubKeyCredParams),
        );
        self::assertSame(ResidentKeyRequirement::PREFERRED, $registrationOptions->authenticatorSelection?->residentKey);
        self::assertNull($registrationOptions->timeout);

        $authenticationOptions = $flow->authenticationOptions();

        self::assertSame(self::FIXED_CHALLENGE, $authenticationOptions->challenge);
        self::assertNull($authenticationOptions->timeout);
    }

    /**
     * An overridden {@see PasskeyFlow::fabricateAllowCredentials()} replaces the built-in decoy
     * wholesale — the hook exists so the fake descriptors can be made to match an app's real ones.
     */
    public function testOverriddenFabricationReplacesTheBuiltInDecoy(): void
    {
        $flow = $this->customizedFlowWithAlice();

        $options = $flow->authenticationOptions('nobody@example.com');

        self::assertNotNull($options->allowCredentials);
        self::assertSame(
            [self::DECOY_CREDENTIAL_ID],
            array_map(static fn (PublicKeyCredentialDescriptor $descriptor) => $descriptor->id, $options->allowCredentials),
        );
    }

    /**
     * {@see PasskeyFlow::getAllowedTopOrigins()} decides which page may embed the login iframe:
     * the listed embedder is accepted, any other is refused even with cross-origin use allowed.
     */
    public function testOverriddenTopOriginsGateCrossOriginAssertions(): void
    {
        $flow = $this->customizedFlowWithAlice();

        $result = $flow->authenticate($this->aliceAssertion(
            $flow->authenticationOptions()->challenge,
            crossOrigin: true,
            topOrigin: self::EMBEDDER_ORIGIN,
        ));
        self::assertSame(self::ALICE_HANDLE, $result->userHandle);

        $this->assertAuthenticationFails(
            VerificationException::UNTRUSTED_TOP_ORIGIN,
            $flow,
            $this->aliceAssertion(
                $flow->authenticationOptions()->challenge,
                crossOrigin: true,
                topOrigin: 'https://elsewhere.example',
            ),
        );
    }

    /**
     * A passkey an application builds itself (rather than receiving from {@see PasskeyFlow::register()})
     * is a modal, non-conditional registration without a label unless it says otherwise.
     */
    public function testRegisteredPasskeyIsNotConditionalMediationAndHasNoLabelByDefault(): void
    {
        $passkey = new RegisteredPasskey(
            self::DAVE_HANDLE,
            AuthenticatorAttachment::PLATFORM,
            new RegistrationResult(
                credentialId: self::NEW_CREDENTIAL_ID,
                publicKey: CoseKey::fromCborMap(self::cborMap($this->coseEntries)),
                signCount: 0,
                userVerified: true,
                backupEligible: false,
                backupState: false,
                aaguid: self::AAGUID,
                transports: null,
                attestationType: RegistrationResult::ATTESTATION_NONE,
            ),
        );

        self::assertFalse($passkey->conditionalMediation);
        self::assertNull($passkey->label);
    }

    // --- Assertion helpers ------------------------------------------------------------------------

    private function assertAuthenticationFails(
        string $reason,
        PasskeyFlow $flow,
        string $body,
        ?string $message = null,
    ): void
    {
        try {
            $flow->authenticate($body);
            self::fail('Expected authentication to fail with ' . $reason);

        } catch (VerificationException $e) {
            self::assertSame($reason, $e->reason);

            if ($message !== null) {
                self::assertStringMatchesFormat($message, $e->getMessage());
            }
        }
    }

    /**
     * @return array{string, string} the failure's reason and message
     */
    private function authenticationFailure(
        PasskeyFlow $flow,
        string $body,
    ): array
    {
        try {
            $flow->authenticate($body);
            self::fail('Expected authentication to fail');

        } catch (VerificationException $e) {
            return [$e->reason, $e->getMessage()];
        }
    }

    private function assertRegistrationFails(
        string $reason,
        PasskeyFlow $flow,
        string $body,
        ?string $expectedUserHandle = null,
        ?string $message = null,
    ): void
    {
        try {
            $flow->register($body, $expectedUserHandle);
            self::fail('Expected registration to fail with ' . $reason);

        } catch (VerificationException $e) {
            self::assertSame($reason, $e->reason);

            if ($message !== null) {
                self::assertStringMatchesFormat($message, $e->getMessage());
            }
        }
    }

    private static function decodeJsonObject(string $json): stdClass
    {
        $decoded = json_decode($json, flags: JSON_THROW_ON_ERROR);
        self::assertInstanceOf(stdClass::class, $decoded);

        return $decoded;
    }

    // --- Fixture builders -------------------------------------------------------------------------

    private function flowWithAlice(
        ?UserVerificationRequirement $userVerification = null,
        bool $crossOriginAllowed = false,
    ): PasskeyFlow
    {
        $flow = $this->createFlow($userVerification, $crossOriginAllowed);
        $this->store->addUser(self::ALICE, self::ALICE_HANDLE);
        $this->store->addCredential($this->record(self::ALICE_CREDENTIAL_ID, self::ALICE_HANDLE, $this->coseEntries));

        return $flow;
    }

    /**
     * With the passkey defaults, the concrete {@see PasskeyFlow} is used as-is; a policy override
     * exercises the intended customisation path — a subclass overriding the protected hook.
     */
    private function createFlow(
        ?UserVerificationRequirement $userVerification = null,
        bool $crossOriginAllowed = false,
    ): PasskeyFlow
    {
        if ($userVerification === null && !$crossOriginAllowed) {
            return new PasskeyFlow(self::RP_ID, 'Example RP', [self::ORIGIN], $this->store, $this->pending);
        }

        return new class (self::RP_ID, [self::ORIGIN], $this->store, $this->pending, $userVerification, $crossOriginAllowed) extends PasskeyFlow {

            /**
             * @param list<string> $origins
             */
            public function __construct(
                string $rpId,
                array $origins,
                PasskeyStore $store,
                PendingCeremonyStore $pendingStore,
                private readonly ?UserVerificationRequirement $userVerification,
                private readonly bool $crossOriginAllowed,
            )
            {
                parent::__construct($rpId, 'Example RP', $origins, $store, $pendingStore);
            }

            protected function getUserVerificationRequirement(): UserVerificationRequirement
            {
                return $this->userVerification ?? parent::getUserVerificationRequirement();
            }

            protected function isCrossOriginAllowed(): bool
            {
                return $this->crossOriginAllowed || parent::isCrossOriginAllowed();
            }

        };
    }

    /**
     * A flow seeded with Alice (one passkey) whose {@see PasskeyFlow::getEnumerationHardeningSecret()}
     * is overridden, so the §14.6.2 fabrication of `allowCredentials` is switched on.
     */
    private function hardenedFlowWithAlice(string $secret = self::HARDENING_SECRET): PasskeyFlow
    {
        $flow = new class (self::RP_ID, [self::ORIGIN], $this->store, $this->pending, $secret) extends PasskeyFlow {

            /**
             * @param list<string> $origins
             */
            public function __construct(
                string $rpId,
                array $origins,
                PasskeyStore $store,
                PendingCeremonyStore $pendingStore,
                private readonly string $secret,
            )
            {
                parent::__construct($rpId, 'Example RP', $origins, $store, $pendingStore);
            }

            protected function getEnumerationHardeningSecret(): string
            {
                return $this->secret;
            }

        };

        $this->store->addUser(self::ALICE, self::ALICE_HANDLE);
        $this->store->addCredential($this->record(self::ALICE_CREDENTIAL_ID, self::ALICE_HANDLE, $this->coseEntries));

        return $flow;
    }

    /**
     * A flow seeded with Alice whose every remaining protected hook is overridden, so one ceremony
     * exercises the whole customisation surface at once.
     */
    private function customizedFlowWithAlice(): PasskeyFlow
    {
        $flow = new class (self::RP_ID, [self::ORIGIN], $this->store, $this->pending, self::FIXED_CHALLENGE, self::EMBEDDER_ORIGIN, self::DECOY_CREDENTIAL_ID) extends PasskeyFlow {

            /**
             * @param list<string> $origins
             */
            public function __construct(
                string $rpId,
                array $origins,
                PasskeyStore $store,
                PendingCeremonyStore $pendingStore,
                private readonly string $challenge,
                private readonly string $embedderOrigin,
                private readonly string $decoyCredentialId,
            )
            {
                parent::__construct($rpId, 'Example RP', $origins, $store, $pendingStore);
            }

            protected function getAllowedAlgorithms(): array
            {
                return [CoseAlgorithmIdentifier::ES512];
            }

            protected function getResidentKeyRequirement(): ResidentKeyRequirement
            {
                return ResidentKeyRequirement::PREFERRED;
            }

            protected function getTimeout(): ?int
            {
                return null;
            }

            protected function isCrossOriginAllowed(): bool
            {
                return true;
            }

            protected function getAllowedTopOrigins(): array
            {
                return [$this->embedderOrigin];
            }

            protected function generateChallenge(): string
            {
                return $this->challenge;
            }

            /**
             * @return list<PublicKeyCredentialDescriptor>
             */
            protected function fabricateAllowCredentials(string $username): array
            {
                return [
                    new PublicKeyCredentialDescriptor(
                        PublicKeyCredentialType::PUBLIC_KEY,
                        $this->decoyCredentialId,
                        [AuthenticatorTransport::USB],
                    ),
                ];
            }

        };

        $this->store->addUser(self::ALICE, self::ALICE_HANDLE);
        $this->store->addCredential($this->record(self::ALICE_CREDENTIAL_ID, self::ALICE_HANDLE, $this->coseEntries));

        return $flow;
    }

    /**
     * The single fabricated (or real) credential id an authentication options response allow-lists.
     */
    private function onlyAllowCredentialId(PublicKeyCredentialRequestOptions $options): string
    {
        self::assertNotNull($options->allowCredentials);
        self::assertCount(1, $options->allowCredentials);

        return $options->allowCredentials[0]->id;
    }

    /**
     * @param array<int, int|string> $coseEntries
     * @param list<string>|null      $transports
     */
    private function record(
        string $credentialId,
        string $userHandle,
        array $coseEntries,
        ?array $transports = ['internal', 'hybrid'],
    ): CredentialRecord
    {
        return new CredentialRecord(
            credentialId: $credentialId,
            publicKey: CoseKey::fromCborMap(self::cborMap($coseEntries)),
            signCount: 0,
            userHandle: $userHandle,
            uvInitialized: true,
            backupEligible: false,
            backupState: false,
            transports: $transports,
        );
    }

    private function aliceAssertion(
        string $challenge,
        int $signCount = 1,
        ?int $flags = null,
        bool $tamperSignature = false,
        ?bool $crossOrigin = null,
        ?string $topOrigin = null,
    ): string
    {
        return self::assertionBody(
            $this->privateKey,
            $challenge,
            self::ALICE_CREDENTIAL_ID,
            self::ALICE_HANDLE,
            signCount: $signCount,
            flags: $flags,
            tamperSignature: $tamperSignature,
            crossOrigin: $crossOrigin,
            topOrigin: $topOrigin,
        );
    }

    /**
     * Builds the raw request body a browser would post after `navigator.credentials.create()`
     * with a `none`-format attestation object attesting the given COSE key.
     *
     * @param array<int, int|string>|null $coseEntries defaults to the ES256 fixture key
     */
    private function registrationBody(
        string $challenge,
        string $credentialId = self::NEW_CREDENTIAL_ID,
        ?array $coseEntries = null,
        int $flags = self::FLAGS_UP_UV,
    ): string
    {
        $clientDataJson = json_encode([
            'type' => 'webauthn.create',
            'challenge' => Base64::urlEncode($challenge),
            'origin' => self::ORIGIN,
        ], JSON_THROW_ON_ERROR);

        $attestedCredentialData = self::AAGUID
            . pack('n', strlen($credentialId))
            . $credentialId
            . CborTestEncoder::intMap($coseEntries ?? $this->coseEntries);

        $authData = hash('sha256', self::RP_ID, binary: true)
            . chr($flags | AuthenticatorData::FLAG_ATTESTED_CREDENTIAL_DATA)
            . pack('N', 0)
            . $attestedCredentialData;

        $attestationObject = CborTestEncoder::map([
            [CborTestEncoder::textString('fmt'), CborTestEncoder::textString('none')],
            [CborTestEncoder::textString('attStmt'), CborTestEncoder::map([])],
            [CborTestEncoder::textString('authData'), CborTestEncoder::byteString($authData)],
        ]);

        return json_encode([
            'id' => Base64::urlEncode($credentialId),
            'rawId' => Base64::urlEncode($credentialId),
            'type' => 'public-key',
            'authenticatorAttachment' => 'platform',
            'response' => [
                'clientDataJSON' => Base64::urlEncode($clientDataJson),
                'attestationObject' => Base64::urlEncode($attestationObject),
                'transports' => ['internal'],
            ],
        ], JSON_THROW_ON_ERROR);
    }

    /**
     * Builds the raw request body a browser would post after `navigator.credentials.get()` —
     * the `PublicKeyCredential.toJSON()` output — signed live with the given key (ES256).
     */
    private static function assertionBody(
        OpenSSLAsymmetricKey $privateKey,
        string $challenge,
        string $credentialId,
        string $userHandle,
        int $signCount = 1,
        ?int $flags = null,
        bool $tamperSignature = false,
        ?bool $crossOrigin = null,
        ?string $topOrigin = null,
    ): string
    {
        $clientData = [
            'type' => 'webauthn.get',
            'challenge' => Base64::urlEncode($challenge),
            'origin' => self::ORIGIN,
        ];

        if ($crossOrigin !== null) {
            $clientData['crossOrigin'] = $crossOrigin;
        }

        if ($topOrigin !== null) {
            $clientData['topOrigin'] = $topOrigin;
        }

        $clientDataJson = json_encode($clientData, JSON_THROW_ON_ERROR);

        $authData = hash('sha256', self::RP_ID, binary: true)
            . chr($flags ?? self::FLAGS_UP_UV)
            . pack('N', $signCount);

        $signature = self::sign(
            $privateKey,
            $authData . hash('sha256', $clientDataJson, binary: true),
            CoseAlgorithmIdentifier::ES256,
        );

        if ($tamperSignature) {
            $signature[0] = chr(ord($signature[0]) ^ 0x01);
        }

        return json_encode([
            'id' => Base64::urlEncode($credentialId),
            'rawId' => Base64::urlEncode($credentialId),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => Base64::urlEncode($clientDataJson),
                'authenticatorData' => Base64::urlEncode($authData),
                'signature' => Base64::urlEncode($signature),
                'userHandle' => Base64::urlEncode($userHandle),
            ],
        ], JSON_THROW_ON_ERROR);
    }

}
