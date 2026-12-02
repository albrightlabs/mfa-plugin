<?php namespace Albrightlabs\Mfa\Tests\Unit\Console;

use Albrightlabs\Mfa\Classes\MfaService;
use Albrightlabs\Mfa\Models\MfaSetting;
use Albrightlabs\Mfa\Tests\MfaPluginTestCase;
use Artisan;
use System\Models\EventLog;

/**
 * ResetMfaCommandTest covers `php artisan mfa:reset {email}`.
 */
class ResetMfaCommandTest extends MfaPluginTestCase
{
    public function testCommandIsRegistered()
    {
        $this->assertArrayHasKey('mfa:reset', Artisan::all());
    }

    public function testResetsSecretCodesAndEnabledFlagThenExpiresGracePeriod()
    {
        $user    = $this->makeRealUser('Locked.Out@Example.com');
        $service = new MfaService;
        $service->enableMfa($user, $service->generateSecret());

        // Case-insensitive match on the email.
        $exit = Artisan::call('mfa:reset', ['email' => 'locked.out@example.COM']);

        $this->assertSame(0, $exit);
        $output = Artisan::output();
        $this->assertStringContainsString('MFA reset for', $output);
        $this->assertStringContainsString('must set up MFA again', $output);

        $setting = MfaSetting::where('user_id', $user->id)->first();
        $this->assertFalse((bool) $setting->is_enabled);
        $this->assertNull($setting->secret);
        $this->assertNull($setting->recovery_codes);
        $this->assertNull($setting->enabled_at);
        // Setup is forced on the next page: no new grace period.
        $this->assertFalse(\Carbon\Carbon::parse($setting->grace_period_expires_at)->isFuture());
    }

    public function testWritesAnEventLogLine()
    {
        $user = $this->makeRealUser('log@example.com');

        Artisan::call('mfa:reset', ['email' => 'log@example.com']);

        $this->assertTrue(EventLog::where('message', 'like', '%log@example.com%')->exists());
    }

    public function testUnknownEmailExitsNonZero()
    {
        $exit = Artisan::call('mfa:reset', ['email' => 'nobody@example.com']);

        $this->assertNotSame(0, $exit);
        $this->assertStringContainsString('No backend user found', Artisan::output());
        $this->assertSame(0, MfaSetting::count());
    }
}
