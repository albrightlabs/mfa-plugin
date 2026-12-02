<?php namespace Albrightlabs\Mfa\Tests\Unit\Classes;

use Albrightlabs\Mfa\Classes\MfaService;
use Albrightlabs\Mfa\Models\MfaSetting;
use Albrightlabs\Mfa\Models\Settings;
use Albrightlabs\Mfa\Tests\MfaPluginTestCase;
use Backend\Models\User;
use Cache;
use Carbon\Carbon;
use DB;
use OTPHP\TOTP;

/**
 * MfaServiceTest verifies all methods of the MfaService class, including
 * TOTP secret generation, QR code URI construction, manual entry key
 * formatting, code verification, rate limiting, and grace period management.
 */
class MfaServiceTest extends MfaPluginTestCase
{
    /**
     * @var MfaService service instance under test.
     */
    protected MfaService $service;

    public function setUp(): void
    {
        parent::setUp();

        $this->service = new MfaService();

        // Clear any leftover cache entries before each test
        Cache::flush();
    }

    public function tearDown(): void
    {
        Cache::flush();

        DB::table('albrightlabs_mfa_settings')->truncate();
        DB::statement('PRAGMA foreign_keys = ON');

        parent::tearDown();
    }

    // -------------------------------------------------------------------------
    // generateSecret

    public function testGeneratedSecretIs32Base32CharactersAndWorksWithTotp()
    {
        $secret = $this->service->generateSecret();

        $this->assertMatchesRegularExpression('/^[A-Z2-7]{32}$/', $secret);
        $this->assertNotSame($secret, $this->service->generateSecret());

        $code = \OTPHP\TOTP::createFromSecret($secret)->now();
        $this->assertTrue(\OTPHP\TOTP::createFromSecret($secret)->verify($code));
        $this->assertSame('XXXX XXXX XXXX XXXX XXXX XXXX XXXX XXXX', preg_replace('/[A-Z2-7]/', 'X', $this->service->getManualEntryKey($secret)));
    }
    // -------------------------------------------------------------------------

    /**
     * testGenerateSecretReturnsNonEmptyString verifies that generateSecret()
     * returns a non-empty string.
     */
    public function testGenerateSecretReturnsNonEmptyString()
    {
        $secret = $this->service->generateSecret();

        $this->assertIsString($secret);
        $this->assertNotEmpty($secret);
    }

    /**
     * testGenerateSecretIsBase32Encoded verifies that the returned secret
     * contains only valid base32 characters (A-Z and 2-7, with optional
     * trailing padding).
     */
    public function testGenerateSecretIsBase32Encoded()
    {
        $secret = $this->service->generateSecret();

        $this->assertMatchesRegularExpression(
            '/^[A-Z2-7]+=*$/',
            $secret,
            "Secret '{$secret}' does not appear to be valid base32."
        );
    }

    /**
     * testGenerateSecretReturnsDifferentValuesOnEachCall verifies that two
     * consecutive calls to generateSecret() produce different secrets,
     * confirming the output is randomised.
     */
    public function testGenerateSecretReturnsDifferentValuesOnEachCall()
    {
        $secret1 = $this->service->generateSecret();
        $secret2 = $this->service->generateSecret();

        $this->assertNotEquals(
            $secret1,
            $secret2,
            'generateSecret() returned the same secret on two consecutive calls.'
        );
    }

    // -------------------------------------------------------------------------
    // getQrCodeUri
    // -------------------------------------------------------------------------

    /**
     * testGetQrCodeUriReturnsOtpauthScheme verifies the returned URI uses the
     * expected otpauth://totp/ scheme used by authenticator applications.
     */
    public function testGetQrCodeUriReturnsOtpauthScheme()
    {
        $user = $this->makeMockUser(1, 'alice@example.com');

        $secret = $this->service->generateSecret();
        $uri    = $this->service->getQrCodeUri($user, $secret);

        $this->assertStringStartsWith('otpauth://totp/', $uri);
    }

    /**
     * testGetQrCodeUriContainsUserEmail verifies that the provisioning URI
     * includes the backend user's email address as the label.
     */
    public function testGetQrCodeUriContainsUserEmail()
    {
        $user = $this->makeMockUser(1, 'alice@example.com');

        $secret = $this->service->generateSecret();
        $uri    = $this->service->getQrCodeUri($user, $secret);

        $this->assertStringContainsString('alice%40example.com', $uri);
    }

    /**
     * testGetQrCodeUriContainsSecretParameter verifies the URI includes a
     * secret= query parameter whose value matches the supplied secret.
     */
    public function testGetQrCodeUriContainsSecretParameter()
    {
        $user   = $this->makeMockUser(1, 'bob@example.com');
        $secret = $this->service->generateSecret();
        $uri    = $this->service->getQrCodeUri($user, $secret);

        $this->assertStringContainsString('secret=' . $secret, $uri);
    }

    /**
     * testGetQrCodeUriContainsIssuerParameter verifies the URI carries an
     * issuer= parameter when an issuer name is configured in Settings.
     */
    public function testGetQrCodeUriContainsIssuerParameter()
    {
        Settings::set('issuer_name', 'TestApp');

        $user   = $this->makeMockUser(1, 'carol@example.com');
        $secret = $this->service->generateSecret();
        $uri    = $this->service->getQrCodeUri($user, $secret);

        $this->assertStringContainsString('issuer=TestApp', $uri);

        Settings::resetDefault();
    }

    // -------------------------------------------------------------------------
    // generateQrCodeDataUri
    // -------------------------------------------------------------------------

    /**
     * testGenerateQrCodeDataUriRejectsNonOtpauthUri verifies that a URI
     * not starting with otpauth:// is rejected and returns an empty string.
     */
    public function testGenerateQrCodeDataUriRejectsNonOtpauthUri()
    {
        $result = $this->service->generateQrCodeDataUri('https://example.com/malicious');

        $this->assertSame('', $result);
    }

    /**
     * testGenerateQrCodeDataUriRejectsEmptyString verifies that an empty
     * string is rejected.
     */
    public function testGenerateQrCodeDataUriRejectsEmptyString()
    {
        $result = $this->service->generateQrCodeDataUri('');

        $this->assertSame('', $result);
    }

    /**
     * testGenerateQrCodeDataUriReturnsValidDataUriForOtpauthUri verifies that
     * a valid otpauth:// URI produces a non-empty data:image/png;base64 string.
     */
    public function testGenerateQrCodeDataUriReturnsValidDataUriForOtpauthUri()
    {
        $secret = $this->service->generateSecret();
        $user   = $this->makeMockUser(1, 'test@example.com');
        $uri    = $this->service->getQrCodeUri($user, $secret);
        $result = $this->service->generateQrCodeDataUri($uri);

        $this->assertStringStartsWith('data:image/png;base64,', $result);
        $this->assertGreaterThan(30, strlen($result), 'QR code data URI should contain meaningful image data.');
    }

    // -------------------------------------------------------------------------
    // getManualEntryKey
    // -------------------------------------------------------------------------

    /**
     * testGetManualEntryKeyFormatsSecretInGroupsOfFour verifies that a known
     * 16-character secret is split into groups of four characters separated
     * by spaces.
     */
    public function testGetManualEntryKeyFormatsSecretInGroupsOfFour()
    {
        $secret    = 'JBSWY3DPEHPK3PXP';
        $formatted = $this->service->getManualEntryKey($secret);

        $this->assertEquals('JBSW Y3DP EHPK 3PXP', $formatted);
    }

    /**
     * testGetManualEntryKeyHandlesEightCharSecret verifies that an 8-character
     * secret is split into exactly two groups.
     */
    public function testGetManualEntryKeyHandlesEightCharSecret()
    {
        $formatted = $this->service->getManualEntryKey('ABCDEFGH');

        $this->assertEquals('ABCD EFGH', $formatted);
    }

    /**
     * testGetManualEntryKeyHandlesNonMultipleOfFour verifies that a secret
     * whose length is not a multiple of four still formats correctly, with the
     * last group containing the remaining characters.
     */
    public function testGetManualEntryKeyHandlesNonMultipleOfFour()
    {
        $formatted = $this->service->getManualEntryKey('ABCDEFGHIJ');

        $this->assertEquals('ABCD EFGH IJ', $formatted);
    }

    /**
     * testGetManualEntryKeyHandlesSingleGroup verifies that a secret with
     * four or fewer characters is returned as a single group without any spaces.
     */
    public function testGetManualEntryKeyHandlesSingleGroup()
    {
        $formatted = $this->service->getManualEntryKey('ABCD');

        $this->assertEquals('ABCD', $formatted);
    }

    // -------------------------------------------------------------------------
    // verifyCode — happy path
    // -------------------------------------------------------------------------

    /**
     * testVerifyCodeReturnsTrueForCurrentCode verifies that a TOTP code
     * generated from a known secret is accepted as valid.
     */
    public function testVerifyCodeReturnsTrueForCurrentCode()
    {
        $secret = $this->service->generateSecret();
        $totp   = TOTP::createFromSecret($secret);
        $code   = $totp->now();

        $result = $this->service->verifyCode($secret, $code, 1);

        $this->assertTrue($result['success']);
        $this->assertEquals('Verification successful.', $result['message']);
    }

    /**
     * testVerifyCodeReturnsFalseForInvalidCode verifies that a deliberately
     * wrong code is rejected and the response indicates failure.
     */
    public function testVerifyCodeReturnsFalseForInvalidCode()
    {
        $secret = $this->service->generateSecret();

        $result = $this->service->verifyCode($secret, '000000', 42);

        $this->assertFalse($result['success']);
        $this->assertStringContainsStringIgnoringCase('Invalid verification code', $result['message']);
    }

    /**
     * testVerifyCodeResponseHasSuccessKey verifies the response array always
     * contains both the 'success' and 'message' keys.
     */
    public function testVerifyCodeResponseHasSuccessAndMessageKeys()
    {
        $secret = $this->service->generateSecret();

        $result = $this->service->verifyCode($secret, '000000', 99);

        $this->assertArrayHasKey('success', $result);
        $this->assertArrayHasKey('message', $result);
    }

    /**
     * testVerifyCodeClearsFailedAttemptsOnSuccess verifies that after a
     * successful verification any prior failed-attempt cache entries are
     * cleared, allowing the user to start fresh.
     */
    public function testVerifyCodeClearsFailedAttemptsOnSuccess()
    {
        $userId = 200;
        $secret = $this->service->generateSecret();

        // Record a couple of failed attempts to build up the counter
        $this->service->verifyCode($secret, '000000', $userId);
        $this->service->verifyCode($secret, '111111', $userId);

        // Now submit a valid code
        $totp   = TOTP::createFromSecret($secret);
        $code   = $totp->now();
        $result = $this->service->verifyCode($secret, $code, $userId);

        $this->assertTrue($result['success']);

        // The failed-attempts cache key must no longer exist
        $this->assertFalse(
            Cache::has("albrightlabs_mfa_failed_attempts_{$userId}"),
            'Failed-attempts cache key was not cleared after a successful verification.'
        );
    }

    // -------------------------------------------------------------------------
    // verifyCode — remaining-attempts message
    // -------------------------------------------------------------------------

    /**
     * testVerifyCodeDecreasesRemainingAttemptsAfterEachFailure verifies that
     * the message returned for a failed code includes a decreasing remaining
     * attempts count.
     */
    public function testVerifyCodeDecreasesRemainingAttemptsAfterEachFailure()
    {
        $userId = 300;
        $secret = $this->service->generateSecret();

        $result1 = $this->service->verifyCode($secret, '000000', $userId);
        $result2 = $this->service->verifyCode($secret, '000000', $userId);

        // First failure: 4 remaining; second failure: 3 remaining
        $this->assertStringContainsString('4 attempts remaining', $result1['message']);
        $this->assertStringContainsString('3 attempts remaining', $result2['message']);
    }

    /**
     * testVerifyCodeShowsSingularAttemptWhenOneLeft verifies that the message
     * reads "1 attempt remaining" (singular) when exactly one attempt is left.
     */
    public function testVerifyCodeShowsSingularAttemptWhenOneLeft()
    {
        $userId = 400;
        $secret = $this->service->generateSecret();

        // Burn through 4 attempts to leave exactly 1 remaining
        for ($i = 0; $i < 4; $i++) {
            $result = $this->service->verifyCode($secret, '000000', $userId);
        }

        $this->assertStringContainsString('1 attempt remaining', $result['message']);
    }

    // -------------------------------------------------------------------------
    // verifyCode — rate limiting
    // -------------------------------------------------------------------------

    /**
     * testVerifyCodeLocksOutAfterMaxFailedAttempts verifies that after
     * RATE_LIMIT_MAX_ATTEMPTS consecutive failures the 5th call returns a
     * lockout message.
     */
    public function testVerifyCodeLocksOutAfterMaxFailedAttempts()
    {
        $userId = 500;
        $secret = $this->service->generateSecret();

        $lastResult = null;
        for ($i = 0; $i < MfaService::RATE_LIMIT_MAX_ATTEMPTS; $i++) {
            $lastResult = $this->service->verifyCode($secret, '000000', $userId);
        }

        $this->assertFalse($lastResult['success']);
        $this->assertStringContainsStringIgnoringCase(
            'Too many failed attempts',
            $lastResult['message']
        );
        $this->assertStringContainsString(
            (string) MfaService::RATE_LIMIT_DECAY_MINUTES,
            $lastResult['message']
        );
    }

    /**
     * testVerifyCodeBlocksImmediatelyOnceLockedOut verifies that once a user
     * is locked out, any subsequent call — even with a valid code — is rejected
     * with the lockout message.
     */
    public function testVerifyCodeBlocksImmediatelyOnceLockedOut()
    {
        $userId = 600;
        $secret = $this->service->generateSecret();

        // Trigger lockout
        for ($i = 0; $i < MfaService::RATE_LIMIT_MAX_ATTEMPTS; $i++) {
            $this->service->verifyCode($secret, '000000', $userId);
        }

        // Even a valid code must be rejected while the lockout is active
        $totp   = TOTP::createFromSecret($secret);
        $code   = $totp->now();
        $result = $this->service->verifyCode($secret, $code, $userId);

        $this->assertFalse($result['success']);
        $this->assertStringContainsStringIgnoringCase('Too many failed attempts', $result['message']);
    }

    /**
     * testLockoutCacheKeyIsSetAfterMaxAttempts verifies the lockout cache key
     * is present after the maximum number of failed attempts.
     */
    public function testLockoutCacheKeyIsSetAfterMaxAttempts()
    {
        $userId = 700;
        $secret = $this->service->generateSecret();

        for ($i = 0; $i < MfaService::RATE_LIMIT_MAX_ATTEMPTS; $i++) {
            $this->service->verifyCode($secret, '000000', $userId);
        }

        $this->assertTrue(
            Cache::has("albrightlabs_mfa_lockout_{$userId}"),
            'Lockout cache key was not set after max failed attempts.'
        );
    }

    /**
     * testFailedAttemptsCacheKeyAccumulatesCorrectly verifies that the
     * failed-attempts counter in cache increments on each failed call.
     */
    public function testFailedAttemptsCacheKeyAccumulatesCorrectly()
    {
        $userId = 800;
        $secret = $this->service->generateSecret();

        $this->service->verifyCode($secret, '000000', $userId);
        $this->assertEquals(1, Cache::get("albrightlabs_mfa_failed_attempts_{$userId}"));

        $this->service->verifyCode($secret, '000000', $userId);
        $this->assertEquals(2, Cache::get("albrightlabs_mfa_failed_attempts_{$userId}"));

        $this->service->verifyCode($secret, '000000', $userId);
        $this->assertEquals(3, Cache::get("albrightlabs_mfa_failed_attempts_{$userId}"));
    }

    /**
     * testRateLimitingIsPerUserId verifies that rate limiting is scoped
     * per user — exhausting one user's attempts does not affect another user.
     */
    public function testRateLimitingIsPerUserId()
    {
        $secret  = $this->service->generateSecret();
        $userId1 = 901;
        $userId2 = 902;

        // Lock out user 901
        for ($i = 0; $i < MfaService::RATE_LIMIT_MAX_ATTEMPTS; $i++) {
            $this->service->verifyCode($secret, '000000', $userId1);
        }

        // User 902 should still be able to verify successfully
        $totp   = TOTP::createFromSecret($secret);
        $code   = $totp->now();
        $result = $this->service->verifyCode($secret, $code, $userId2);

        $this->assertTrue(
            $result['success'],
            'Rate limiting for user 901 should not affect user 902.'
        );
    }

    // -------------------------------------------------------------------------
    // verifyCode — replay protection
    // -------------------------------------------------------------------------

    /**
     * testVerifyCodeRejectsReplayedCode verifies that a successfully used TOTP
     * code is rejected on a second submission to prevent replay attacks.
     */
    public function testVerifyCodeRejectsReplayedCode()
    {
        $userId = 950;
        $secret = $this->service->generateSecret();
        $totp   = TOTP::createFromSecret($secret);
        $code   = $totp->now();

        $first  = $this->service->verifyCode($secret, $code, $userId);
        $second = $this->service->verifyCode($secret, $code, $userId);

        $this->assertTrue($first['success']);
        $this->assertFalse($second['success']);
        $this->assertStringContainsString('already been used', $second['message']);
    }

    /**
     * testVerifyCodeSetsUsedCodeCacheKeyOnSuccess verifies that after a
     * successful verification the used-code cache key is present.
     */
    public function testVerifyCodeSetsUsedCodeCacheKeyOnSuccess()
    {
        $userId = 951;
        $secret = $this->service->generateSecret();
        $totp   = TOTP::createFromSecret($secret);
        $code   = $totp->now();

        $this->service->verifyCode($secret, $code, $userId);

        $this->assertTrue(
            Cache::has("albrightlabs_mfa_used_code_{$userId}_{$code}"),
            'Used-code cache key must be set after a successful verification.'
        );
    }

    // -------------------------------------------------------------------------
    // hasGracePeriodExpired
    // -------------------------------------------------------------------------

    /**
     * testHasGracePeriodExpiredReturnsTrueWhenNoMfaRecord verifies that if a
     * user has no MfaSetting record the grace period is treated as expired.
     */
    public function testHasGracePeriodExpiredReturnsTrueWhenNoMfaRecord()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $user = $this->makeMockUser(1001);

        $this->assertTrue($this->service->hasGracePeriodExpired($user));
    }

    /**
     * testHasGracePeriodExpiredReturnsTrueWhenGracePeriodIsInPast verifies
     * that a user whose grace_period_expires_at is in the past is considered
     * to have an expired grace period.
     */
    public function testHasGracePeriodExpiredReturnsTrueWhenGracePeriodIsInPast()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 1002;

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => Carbon::now()->subDay(),
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        $user = $this->makeMockUser($userId);

        $this->assertTrue($this->service->hasGracePeriodExpired($user));
    }

    /**
     * testHasGracePeriodExpiredReturnsFalseWhenGracePeriodIsInFuture verifies
     * that a user whose grace_period_expires_at is in the future has an active
     * (not yet expired) grace period.
     */
    public function testHasGracePeriodExpiredReturnsFalseWhenGracePeriodIsInFuture()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 1003;

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => Carbon::now()->addDays(5),
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        $user = $this->makeMockUser($userId);

        $this->assertFalse($this->service->hasGracePeriodExpired($user));
    }

    /**
     * testHasGracePeriodExpiredReturnsTrueWhenGracePeriodIsNull verifies
     * that when grace_period_expires_at is NULL the grace period is treated
     * as expired (no window was ever set).
     */
    public function testHasGracePeriodExpiredReturnsTrueWhenGracePeriodIsNull()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 1004;

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => null,
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        $user = $this->makeMockUser($userId);

        $this->assertTrue($this->service->hasGracePeriodExpired($user));
    }

    /**
     * testHasGracePeriodExpiredReturnsFalseWhenMfaIsEnabled verifies that
     * when is_enabled is true the grace period is reported as not expired,
     * regardless of the grace_period_expires_at value.
     */
    public function testHasGracePeriodExpiredReturnsFalseWhenMfaIsEnabled()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 1005;

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => null,
            'is_enabled'              => true,
            'enabled_at'              => Carbon::now()->subDays(1),
            'grace_period_expires_at' => Carbon::now()->subDays(30),
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        $user = $this->makeMockUser($userId);

        $this->assertFalse($this->service->hasGracePeriodExpired($user));
    }

    // -------------------------------------------------------------------------
    // startGracePeriod
    // -------------------------------------------------------------------------

    /**
     * testStartGracePeriodCreatesMfaSettingRecord verifies that calling
     * startGracePeriod() for a user with no existing record creates a new
     * MfaSetting row in the database.
     */
    public function testStartGracePeriodCreatesMfaSettingRecord()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 2001;
        $user   = $this->makeMockUser($userId);

        $this->service->startGracePeriod($user);

        $count = DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->count();
        $this->assertGreaterThan(0, $count, "No MfaSetting record was created for user_id {$userId}.");
    }

    /**
     * testStartGracePeriodSetsGracePeriodExpiresAt verifies that the returned
     * MfaSetting has grace_period_expires_at set to a future timestamp.
     */
    public function testStartGracePeriodSetsGracePeriodExpiresAt()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId  = 2002;
        $user    = $this->makeMockUser($userId);
        $setting = $this->service->startGracePeriod($user);

        $this->assertNotNull($setting->grace_period_expires_at);
        $this->assertTrue(
            Carbon::parse($setting->grace_period_expires_at)->isFuture(),
            'grace_period_expires_at should be a future timestamp.'
        );
    }

    /**
     * testStartGracePeriodRespectsConfiguredDays verifies the grace period
     * expiry is calculated using the grace_period_days setting value.
     */
    public function testStartGracePeriodRespectsConfiguredDays()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        Settings::set('grace_period_days', 14);

        $userId  = 2003;
        $user    = $this->makeMockUser($userId);
        $setting = $this->service->startGracePeriod($user);

        $expectedExpiry = Carbon::now()->addDays(14);
        $actualExpiry   = Carbon::parse($setting->grace_period_expires_at);

        // Allow a 5-second tolerance for test execution time
        $this->assertEqualsWithDelta(
            $expectedExpiry->timestamp,
            $actualExpiry->timestamp,
            5,
            'grace_period_expires_at does not match the configured grace_period_days.'
        );

        Settings::resetDefault();
    }

    /**
     * testStartGracePeriodReturnsMfaSettingInstance verifies that the method
     * returns an instance of MfaSetting.
     */
    public function testStartGracePeriodReturnsMfaSettingInstance()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId  = 2004;
        $user    = $this->makeMockUser($userId);
        $setting = $this->service->startGracePeriod($user);

        $this->assertInstanceOf(MfaSetting::class, $setting);
    }

    /**
     * testStartGracePeriodDoesNotOverwriteExistingGracePeriod verifies that
     * if a MfaSetting record already has grace_period_expires_at set, calling
     * startGracePeriod() again does not reset that value.
     */
    public function testStartGracePeriodDoesNotOverwriteExistingGracePeriod()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId          = 2005;
        $originalExpiry  = Carbon::now()->addDays(7);

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => $originalExpiry,
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        $user    = $this->makeMockUser($userId);
        $setting = $this->service->startGracePeriod($user);

        // The expiry should not have changed
        $this->assertEqualsWithDelta(
            $originalExpiry->timestamp,
            Carbon::parse($setting->grace_period_expires_at)->timestamp,
            2,
            'startGracePeriod() must not overwrite an already-set grace_period_expires_at.'
        );
    }

    // -------------------------------------------------------------------------
    // enableMfa
    // -------------------------------------------------------------------------

    /**
     * testEnableMfaCreatesSettingRecord verifies that enableMfa() creates an
     * MfaSetting row with is_enabled=true when none previously existed.
     */
    public function testEnableMfaCreatesSettingRecord()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 3001;
        $user   = $this->makeMockUser($userId);
        $secret = $this->service->generateSecret();

        $this->service->enableMfa($user, $secret);

        $row = DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->first();

        $this->assertNotNull($row, "enableMfa() must create an MfaSetting row.");
        $this->assertEquals(1, (int) $row->is_enabled, 'is_enabled must be 1 after enableMfa().');
        $this->assertNotNull($row->enabled_at, 'enabled_at must be set after enableMfa().');
    }

    /**
     * testEnableMfaReturnsMfaSettingInstance verifies the return type.
     */
    public function testEnableMfaReturnsMfaSettingInstance()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId  = 3002;
        $user    = $this->makeMockUser($userId);
        $secret  = $this->service->generateSecret();
        $setting = $this->service->enableMfa($user, $secret);

        $this->assertInstanceOf(MfaSetting::class, $setting);
    }

    /**
     * testEnableMfaSetsEnabledAtToNow verifies that enabled_at is set to a
     * timestamp within the current minute.
     */
    public function testEnableMfaSetsEnabledAtToNow()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId  = 3003;
        $user    = $this->makeMockUser($userId);
        $secret  = $this->service->generateSecret();
        $setting = $this->service->enableMfa($user, $secret);

        $this->assertNotNull($setting->enabled_at);
        $this->assertEqualsWithDelta(
            Carbon::now()->timestamp,
            Carbon::parse($setting->enabled_at)->timestamp,
            5
        );
    }

    // -------------------------------------------------------------------------
    // disableMfa
    // -------------------------------------------------------------------------

    /**
     * testDisableMfaSetsIsEnabledToFalse verifies that disableMfa() sets
     * is_enabled to false on an existing enabled record.
     */
    public function testDisableMfaSetsIsEnabledToFalse()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 4001;
        $user   = $this->makeMockUser($userId);
        $secret = $this->service->generateSecret();

        // First enable MFA
        $this->service->enableMfa($user, $secret);

        // Then disable it
        $this->service->disableMfa($user);

        $row = DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->first();

        $this->assertNotNull($row);
        $this->assertEquals(0, (int) $row->is_enabled, 'is_enabled must be 0 after disableMfa().');
    }

    /**
     * testDisableMfaClearsEnabledAt verifies that enabled_at is nulled out
     * after disabling MFA.
     */
    public function testDisableMfaClearsEnabledAt()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 4002;
        $user   = $this->makeMockUser($userId);
        $secret = $this->service->generateSecret();

        $this->service->enableMfa($user, $secret);
        $this->service->disableMfa($user);

        $row = DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->first();

        $this->assertNull($row->enabled_at, 'enabled_at must be null after disableMfa().');
    }

    /**
     * testDisableMfaReturnsMfaSettingInstance verifies the return type.
     */
    public function testDisableMfaReturnsMfaSettingInstance()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId  = 4003;
        $user    = $this->makeMockUser($userId);
        $secret  = $this->service->generateSecret();

        $this->service->enableMfa($user, $secret);
        $setting = $this->service->disableMfa($user);

        $this->assertInstanceOf(MfaSetting::class, $setting);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * makeMockUser builds a minimal mock Backend\Models\User object with the
     * given id and optional email, avoiding any database interaction with the
     * October CMS core backend_users table.
     *
     * @param int    $id
     * @param string $email
     * @return User
     */
    protected function makeMockUser(int $id, string $email = 'test@example.com'): User
    {
        $user        = new User();
        $user->id    = $id;
        $user->email = $email;

        return $user;
    }
}
