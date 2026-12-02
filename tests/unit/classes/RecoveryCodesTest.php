<?php namespace Albrightlabs\Mfa\Tests\Unit\Classes;

use Albrightlabs\Mfa\Classes\MfaService;
use Albrightlabs\Mfa\Models\MfaSetting;
use Albrightlabs\Mfa\Tests\MfaPluginTestCase;
use Cache;
use OTPHP\TOTP;

/**
 * RecoveryCodesTest covers the single-use recovery codes.
 */
class RecoveryCodesTest extends MfaPluginTestCase
{
    protected MfaService $service;

    public function setUp(): void
    {
        parent::setUp();
        Cache::flush();
        $this->service = new MfaService;
    }

    /**
     * enabled returns a persisted user with MFA enabled, the secret and the plain codes.
     */
    protected function enabled(string $email = 'rc@example.com'): array
    {
        $user   = $this->makeRealUser($email);
        $secret = $this->service->generateSecret();
        $this->service->enableMfa($user, $secret);

        return [$user, $secret, $this->service->pullIssuedRecoveryCodes()];
    }

    public function testEnablingMfaIssuesTenCodesInGroupedFormat()
    {
        [, , $codes] = $this->enabled();

        $this->assertCount(10, $codes);
        $this->assertCount(10, array_unique($codes));

        foreach ($codes as $code) {
            $this->assertMatchesRegularExpression('/^[a-z0-9]{5}-[a-z0-9]{5}$/', $code);
        }
    }

    public function testPlainCodesAreReturnedOnlyOnce()
    {
        $user = $this->makeRealUser('once@example.com');
        $this->service->enableMfa($user, $this->service->generateSecret());

        $this->assertCount(10, $this->service->pullIssuedRecoveryCodes());
        $this->assertSame([], $this->service->pullIssuedRecoveryCodes());
    }

    public function testCodesAreStoredHashedNotPlain()
    {
        [$user, , $codes] = $this->enabled();

        $raw = \DB::table('albrightlabs_mfa_settings')->where('user_id', $user->id)->value('recovery_codes');
        $stored = MfaSetting::where('user_id', $user->id)->first()->recovery_codes;

        $this->assertCount(10, $stored);

        foreach ($codes as $code) {
            $this->assertStringNotContainsString($code, $raw);
            $this->assertStringNotContainsString(str_replace('-', '', $code), $raw);
        }

        foreach ($stored as $hash) {
            $this->assertStringStartsWith('$2y$', $hash);
        }
    }

    public function testEachCodeWorksOnce()
    {
        [$user, , $codes] = $this->enabled();

        $this->assertTrue($this->service->verifyRecoveryCode($user, $codes[0])['success']);
        $this->assertSame(9, $this->service->countRecoveryCodes($user));

        $again = $this->service->verifyRecoveryCode($user, $codes[0]);
        $this->assertFalse($again['success']);
        $this->assertSame(9, $this->service->countRecoveryCodes($user));

        // The other codes still work.
        $this->assertTrue($this->service->verifyRecoveryCode($user, $codes[1])['success']);
        $this->assertSame(8, $this->service->countRecoveryCodes($user));
    }

    public function testCodeIsAcceptedWithoutDashOrInUpperCase()
    {
        [$user, , $codes] = $this->enabled();

        $this->assertTrue($this->service->verifyRecoveryCode($user, strtoupper(str_replace('-', '', $codes[0])))['success']);
    }

    public function testWrongCodeCountsTowardsLockoutSharedWithTotp()
    {
        [$user, $secret, $codes] = $this->enabled();

        for ($i = 0; $i < 4; $i++) {
            $result = $this->service->verifyRecoveryCode($user, 'wrong-codes');
            $this->assertFalse($result['success']);
        }

        // The 5th failure is a bad TOTP code: the counter is shared.
        $this->assertFalse($this->service->verifyCode($secret, '000000', $user->id)['success']);

        // Locked out now, even for a valid recovery code and a valid TOTP code.
        $locked = $this->service->verifyRecoveryCode($user, $codes[0]);
        $this->assertFalse($locked['success']);
        $this->assertStringContainsString('Too many failed attempts', $locked['message']);
        $this->assertSame(10, $this->service->countRecoveryCodes($user));
        $this->assertFalse($this->service->verifyCode($secret, TOTP::createFromSecret($secret)->now(), $user->id)['success']);
    }

    public function testRecoveryAttemptsLockOutOnTheFifthFailure()
    {
        [$user, , $codes] = $this->enabled();

        for ($i = 0; $i < 5; $i++) {
            $this->service->verifyRecoveryCode($user, 'wrong-codes');
        }

        $result = $this->service->verifyRecoveryCode($user, $codes[0]);
        $this->assertFalse($result['success']);
        $this->assertStringContainsString('Too many failed attempts', $result['message']);
    }

    public function testSuccessfulRecoveryCodeClearsFailedAttempts()
    {
        [$user, , $codes] = $this->enabled();

        for ($i = 0; $i < 4; $i++) {
            $this->service->verifyRecoveryCode($user, 'wrong-codes');
        }

        $this->assertTrue($this->service->verifyRecoveryCode($user, $codes[0])['success']);

        // Counter was reset, so a new failure reports 4 attempts left.
        $this->assertStringContainsString('4 attempts remaining', $this->service->verifyRecoveryCode($user, 'wrong-codes')['message']);
    }

    public function testRecoveryCodesDoNotWorkWhenMfaIsNotEnabled()
    {
        $user = $this->makeRealUser('off@example.com');

        $this->assertFalse($this->service->verifyRecoveryCode($user, 'abcde-fghjk')['success']);
    }

    public function testRegeneratingNeedsAValidTotpCode()
    {
        [$user, , $codes] = $this->enabled();

        $result = $this->service->regenerateRecoveryCodes($user, '000000');

        $this->assertFalse($result['success']);
        $this->assertSame([], $result['codes']);

        // The old set is untouched.
        $this->assertTrue($this->service->verifyRecoveryCode($user, $codes[0])['success']);
    }

    public function testRegeneratingReplacesTheWholeOldSet()
    {
        [$user, $secret, $old] = $this->enabled();

        $result = $this->service->regenerateRecoveryCodes($user, TOTP::createFromSecret($secret)->now());

        $this->assertTrue($result['success']);
        $this->assertCount(10, $result['codes']);
        $this->assertSame([], array_intersect($old, $result['codes']));
        $this->assertSame(10, $this->service->countRecoveryCodes($user));

        foreach ($old as $code) {
            $this->assertFalse($this->service->verifyRecoveryCode($user, $code)['success']);
            Cache::flush();
        }

        $this->assertTrue($this->service->verifyRecoveryCode($user, $result['codes'][0])['success']);
    }

    public function testRegeneratingWhenMfaIsNotEnabledFails()
    {
        $user = $this->makeRealUser('none@example.com');

        $this->assertFalse($this->service->regenerateRecoveryCodes($user, '123456')['success']);
    }

    public function testDisablingClearsRecoveryCodes()
    {
        [$user] = $this->enabled();

        $this->service->disableMfa($user);

        $this->assertSame(0, $this->service->countRecoveryCodes($user));
        $this->assertNull(\DB::table('albrightlabs_mfa_settings')->where('user_id', $user->id)->value('recovery_codes'));
    }

    public function testResettingClearsRecoveryCodes()
    {
        [$user] = $this->enabled();

        $this->service->resetMfa($user);

        $this->assertSame(0, $this->service->countRecoveryCodes($user));
        $this->assertNull(\DB::table('albrightlabs_mfa_settings')->where('user_id', $user->id)->value('recovery_codes'));
    }
}
