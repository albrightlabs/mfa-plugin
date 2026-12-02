<?php namespace Albrightlabs\Mfa\Tests\Unit\Classes;

use Albrightlabs\Mfa\Classes\MfaGate;
use Albrightlabs\Mfa\Classes\MfaService;
use Albrightlabs\Mfa\Controllers\Mfa;
use Albrightlabs\Mfa\Models\MfaSetting;
use Albrightlabs\Mfa\Models\Settings;
use Albrightlabs\Mfa\Plugin;
use Albrightlabs\Mfa\Tests\MfaPluginTestCase;
use Backend\Controllers\Users;
use BackendAuth;
use Cache;
use Carbon\Carbon;
use DB;
use Illuminate\Support\Facades\RateLimiter;
use OTPHP\TOTP;
use Request;
use Session;
use System\Models\EventLog;

/**
 * SecurityHardeningTest covers the review fixes: setup binding, the two rate
 * limits, settings permission and validation, superuser-only reset and the
 * grace period rules.
 */
class SecurityHardeningTest extends MfaPluginTestCase
{
    protected MfaService $service;

    public function setUp(): void
    {
        parent::setUp();
        Cache::flush();
        Session::flush();
        $this->service = new MfaService;
        (new Plugin($this->app))->boot();
    }

    public function tearDown(): void
    {
        Session::flush();
        Carbon::setTestNow();
        parent::tearDown();
    }

    protected function postData(array $data): void
    {
        $request = Request::create('/test', 'POST', $data);
        app()->instance('request', $request);
        Request::swap($request);
    }

    protected function enabledUser(string $email): array
    {
        $user   = $this->makeRealUser($email);
        $secret = $this->service->generateSecret();
        $this->service->enableMfa($user, $secret);
        $this->service->pullIssuedRecoveryCodes();

        return [$user, $secret];
    }

    protected function superUser(string $email): \Backend\Models\User
    {
        $user = $this->makeRealUser($email);
        $user->is_superuser = true;
        $user->save();

        return $user;
    }

    // -- 1. setup cannot replace an enabled secret ---------------------------

    public function testSetupEnableIsRefusedForAnUserWhoAlreadyHasMfa()
    {
        [$x, $xSecret] = $this->enabledUser('x@example.com');
        $before = MfaSetting::where('user_id', $x->id)->first();
        $hashes = $before->recovery_codes;

        // Y starts setup and leaves a pending secret in the session...
        $y = $this->makeRealUser('y@example.com');
        BackendAuth::setUser($y);
        $attacker = $this->service->generateSecret();
        $this->service->rememberSetupSecret(MfaService::SETUP_SESSION_KEY, $y, $attacker);

        // ...then the session becomes X's, who has MFA enabled.
        BackendAuth::setUser($x);
        $this->postData(['code' => TOTP::createFromSecret($attacker)->now()]);

        try {
            (new Mfa)->setup_onEnable();
            $this->fail('setup_onEnable must refuse an enabled user.');
        } catch (\ApplicationException $e) {
            $this->assertStringContainsString('already enabled', $e->getMessage());
        }

        $after = MfaSetting::where('user_id', $x->id)->first();
        $this->assertSame($xSecret, $after->secret);
        $this->assertSame($hashes, $after->recovery_codes);
    }

    public function testMyAccountEnableIsRefusedForAnUserWhoAlreadyHasMfa()
    {
        [$x, $xSecret] = $this->enabledUser('x2@example.com');
        BackendAuth::setUser($x);
        $attacker = $this->service->generateSecret();
        $this->service->rememberSetupSecret(MfaService::PROFILE_SETUP_SESSION_KEY, $x, $attacker);
        $this->postData(['code' => TOTP::createFromSecret($attacker)->now()]);

        $this->expectException(\ApplicationException::class);

        try {
            (new Users)->myaccount_onEnableMfa();
        } finally {
            $this->assertSame($xSecret, MfaSetting::where('user_id', $x->id)->first()->secret);
        }
    }

    public function testPendingSecretOfAnotherUserIsRejected()
    {
        $x = $this->makeRealUser('x3@example.com');
        $y = $this->makeRealUser('y3@example.com');
        $secret = $this->service->generateSecret();

        $this->service->rememberSetupSecret(MfaService::SETUP_SESSION_KEY, $y, $secret);

        $this->assertNull($this->service->pendingSetupSecret(MfaService::SETUP_SESSION_KEY, $x));
        $this->assertSame($secret, $this->service->pendingSetupSecret(MfaService::SETUP_SESSION_KEY, $y));

        // The old unbound string format is not trusted either.
        Session::put(MfaService::SETUP_SESSION_KEY, $secret);
        $this->assertNull($this->service->pendingSetupSecret(MfaService::SETUP_SESSION_KEY, $y));

        // And enabling as X with Y's pending secret fails.
        $this->service->rememberSetupSecret(MfaService::SETUP_SESSION_KEY, $y, $secret);
        BackendAuth::setUser($x);
        $this->postData(['code' => TOTP::createFromSecret($secret)->now()]);
        $this->expectException(\ApplicationException::class);
        (new Mfa)->setup_onEnable();
    }

    public function testSetupPageRedirectsToDashboardWhenMfaIsEnabled()
    {
        [$x] = $this->enabledUser('x4@example.com');
        BackendAuth::setUser($x);

        $result = (new Mfa)->setup();

        $this->assertInstanceOf(\Symfony\Component\HttpFoundation\RedirectResponse::class, $result);
        $this->assertStringNotContainsString('mfa/setup', $result->getTargetUrl());
    }

    // -- 2. rate limits -----------------------------------------------------

    public function testShortLimitCountsEveryAttemptAndLocksAfterFive()
    {
        [$user, $secret] = $this->enabledUser('rl@example.com');

        for ($i = 1; $i <= 4; $i++) {
            $r = $this->service->verifyCode($secret, '000000', $user->id);
            $this->assertStringContainsString((5 - $i) . ' attempt', $r['message']);
        }

        $this->assertStringContainsString('Too many failed attempts', $this->service->verifyCode($secret, '000000', $user->id)['message']);

        // Valid code is refused while locked, and stays refused.
        $r = $this->service->verifyCode($secret, TOTP::createFromSecret($secret)->now(), $user->id);
        $this->assertFalse($r['success']);
    }

    public function testShortLimitUsesTheRateLimiterAndHitsBeforeChecking()
    {
        [$user, $secret] = $this->enabledUser('rl2@example.com');
        $key = "albrightlabs_mfa_failed_attempts_{$user->id}";

        // Simulate five parallel requests that each already took their hit.
        for ($i = 0; $i < 5; $i++) {
            RateLimiter::hit($key, 300);
        }

        // The sixth cannot get in, even with a correct code.
        $r = $this->service->verifyCode($secret, TOTP::createFromSecret($secret)->now(), $user->id);
        $this->assertFalse($r['success']);
        $this->assertSame(6, RateLimiter::attempts($key));
    }

    public function testLongLimitLocksFor24HoursAfterTwentyFailures()
    {
        [$user, $secret] = $this->enabledUser('long@example.com');

        for ($i = 0; $i < 20; $i++) {
            $r = $this->service->verifyCode($secret, '000000', $user->id);
            // Stay under the short limit so only the long one can trip.
            RateLimiter::clear("albrightlabs_mfa_failed_attempts_{$user->id}");
            Cache::forget("albrightlabs_mfa_lockout_{$user->id}");
        }

        $this->assertStringContainsString('Contact an administrator', $r['message']);

        $r = $this->service->verifyCode($secret, TOTP::createFromSecret($secret)->now(), $user->id);
        $this->assertFalse($r['success']);
        $this->assertStringContainsString('Contact an administrator', $r['message']);

        // Still locked an hour later, free after the 24 hours.
        Carbon::setTestNow(Carbon::now()->addHour());
        $this->assertFalse($this->service->verifyCode($secret, TOTP::createFromSecret($secret)->now(), $user->id)['success']);
        $this->assertStringContainsString('Contact an administrator', $this->service->verifyRecoveryCode($user, 'abcde-fghjk')['message']);
    }

    public function testResetClearsBothLimits()
    {
        [$user, $secret] = $this->enabledUser('clr@example.com');

        for ($i = 0; $i < 20; $i++) {
            $this->service->verifyCode($secret, '000000', $user->id);
            RateLimiter::clear("albrightlabs_mfa_failed_attempts_{$user->id}");
            Cache::forget("albrightlabs_mfa_lockout_{$user->id}");
        }
        for ($i = 0; $i < 5; $i++) {
            $this->service->verifyCode($secret, '000000', $user->id);
        }

        $this->service->resetMfa($user);

        $this->assertFalse(Cache::has("albrightlabs_mfa_lockout_{$user->id}"));
        $this->assertFalse(Cache::has("albrightlabs_mfa_long_lockout_{$user->id}"));
        $this->assertSame(0, RateLimiter::attempts("albrightlabs_mfa_failed_attempts_{$user->id}"));
        $this->assertSame(0, RateLimiter::attempts("albrightlabs_mfa_long_failures_{$user->id}"));

        $r = $this->service->verifyCode($secret, TOTP::createFromSecret($secret)->now(), $user->id);
        $this->assertTrue($r['success']);
    }

    public function testFailuresAndLockoutsAreWrittenToTheEventLogWithEmailAndIp()
    {
        [$user, $secret] = $this->enabledUser('log2@example.com');
        Request::instance()->server->set('REMOTE_ADDR', '203.0.113.9');

        $this->service->verifyCode($secret, '000000', $user->id);
        $this->service->verifyRecoveryCode($user, 'abcde-fghjk');

        $messages = EventLog::pluck('message')->all();
        $failed = array_filter($messages, fn ($m) => str_contains($m, 'log2@example.com') && str_contains($m, '203.0.113.9'));
        $this->assertCount(2, $failed);
        $this->assertNotEmpty(array_filter($messages, fn ($m) => str_contains($m, 'authenticator code')));
        $this->assertNotEmpty(array_filter($messages, fn ($m) => str_contains($m, 'recovery code')));

        for ($i = 0; $i < 3; $i++) {
            $this->service->verifyCode($secret, '000000', $user->id);
        }

        $this->assertNotEmpty(array_filter(EventLog::pluck('message')->all(), fn ($m) => str_contains($m, 'MFA locked for 5 minutes') && str_contains($m, 'log2@example.com')));
    }

    // -- 3. settings --------------------------------------------------------

    public function testSettingsItemRequiresTheManageSettingsPermission()
    {
        $permissions = (new Plugin($this->app))->registerPermissions();
        $this->assertSame('Manage MFA settings', $permissions['albrightlabs.mfa.manage_settings']['label']);
        $this->assertArrayNotHasKey('albrightlabs.mfa.reset_others', $permissions);

        $item = (new Plugin($this->app))->registerSettings()['mfasettings'];
        $this->assertSame(['albrightlabs.mfa.manage_settings'], $item['permissions']);
    }

    public function testGracePeriodDaysMustBeAnIntegerFromZeroToThirty()
    {
        foreach ([0, 7, 30] as $ok) {
            $settings = Settings::instance();
            $settings->grace_period_days = $ok;
            $settings->save();
            $this->assertSame($ok, (int) Settings::get('grace_period_days'));
        }

        foreach ([-1, 31, 1.5, 'abc'] as $bad) {
            $settings = Settings::instance();
            $settings->grace_period_days = $bad;

            try {
                $settings->save();
                $this->fail("grace_period_days = {$bad} must be rejected.");
            } catch (\October\Rain\Database\ModelException $e) {
                $this->assertTrue(true);
            }
        }
    }

    // -- 4. reset is superuser only ----------------------------------------

    public function testResetIsSuperuserOnlyAndLoggedAsTheRealUser()
    {
        $admin = $this->superUser('boss@example.com');
        $other = $this->makeRealUser('regular@example.com');
        [$victim] = $this->enabledUser('victim@example.com');

        // A regular user is refused.
        BackendAuth::setUser($other);
        $this->postData(['user_id' => $victim->id]);
        try {
            (new Users)->onResetMfa();
            $this->fail('A non-superuser must not reset MFA.');
        } catch (\ApplicationException $e) {
            $this->assertTrue((bool) MfaSetting::where('user_id', $victim->id)->first()->is_enabled);
        }

        // The superuser impersonating the regular user: the real user decides and is logged.
        Session::put('admin_auth_impersonate', $admin->id);
        BackendAuth::setUser($other);
        $this->postData(['user_id' => $victim->id]);
        (new Users)->onResetMfa();

        $setting = MfaSetting::where('user_id', $victim->id)->first();
        $this->assertFalse((bool) $setting->is_enabled);
        $this->assertNull($setting->recovery_codes);
        $this->assertFalse(Carbon::parse($setting->grace_period_expires_at)->isFuture());

        $log = EventLog::where('message', 'like', '%MFA reset by superuser%')->first();
        $this->assertStringContainsString('boss@example.com', $log->message);
        $this->assertStringNotContainsString('regular@example.com', $log->message);
    }

    public function testResetUserMustSetUpOnTheNextPage()
    {
        [$victim] = $this->enabledUser('next@example.com');
        $this->service->resetMfa($victim);
        BackendAuth::setUser($victim);

        $this->assertFalse(MfaGate::passes());
        $this->assertStringContainsString('albrightlabs/mfa/mfa/setup', MfaGate::redirect()->getTargetUrl());
    }

    public function testAdminControlsPartialRendersNothingForNonSuperusers()
    {
        $regular = $this->makeRealUser('nobody@example.com');
        BackendAuth::setUser($regular);

        $html = (new Users)->makePartial('$/albrightlabs/mfa/controllers/mfa/_mfa_admin_controls.htm', ['formModel' => $regular]);

        $this->assertSame('', trim($html));
    }

    // -- 5. grace period ----------------------------------------------------

    public function testMigrationSeedsExistingUsersWithSevenDaysAndSkipsTrashedOnes()
    {
        $alive = $this->makeRealUser('alive@example.com');
        $gone  = $this->makeRealUser('gone@example.com');
        DB::table('backend_users')->where('id', $gone->id)->update(['deleted_at' => Carbon::now()]);

        $migration = require plugins_path('albrightlabs/mfa/updates/create_mfa_settings_table.php');
        $migration->down();
        $this->assertFalse(\Schema::hasTable('albrightlabs_mfa_settings'));

        $migration->up();

        $row = DB::table('albrightlabs_mfa_settings')->where('user_id', $alive->id)->first();
        $this->assertNotNull($row);
        $this->assertFalse((bool) $row->is_enabled);
        $this->assertEqualsWithDelta(7, Carbon::now()->diffInDays(Carbon::parse($row->grace_period_expires_at), true), 0.01);
        $this->assertNull(DB::table('albrightlabs_mfa_settings')->where('user_id', $gone->id)->first());
    }

    public function testUserCreatedAfterInstallGetsCreatedAtPlusSevenDays()
    {
        $user = $this->makeRealUser('fresh@example.com');
        DB::table('backend_users')->where('id', $user->id)->update(['created_at' => Carbon::now()->subDays(3)]);
        $user = \Backend\Models\User::find($user->id);

        $setting = $this->service->startGracePeriod($user);

        $this->assertEqualsWithDelta(4, Carbon::now()->diffInDays(Carbon::parse($setting->grace_period_expires_at), true), 0.01);

        BackendAuth::setUser($user);
        $this->assertTrue(MfaGate::passes());
    }

    public function testDormantUserCreatedLongAgoIsForcedToSetUp()
    {
        $user = $this->makeRealUser('dormant@example.com');
        DB::table('backend_users')->where('id', $user->id)->update(['created_at' => Carbon::now()->subDays(90)]);
        BackendAuth::setUser(\Backend\Models\User::find($user->id));

        $this->assertFalse(MfaGate::passes());
        $this->assertStringContainsString('albrightlabs/mfa/mfa/setup', MfaGate::redirect()->getTargetUrl());
    }

    public function testCreatingTheRowTwiceDoesNotThrow()
    {
        $user = $this->makeRealUser('race@example.com');

        $first  = $this->service->startGracePeriod($user);
        // What a second parallel request would do after losing the race.
        DB::table('albrightlabs_mfa_settings')->where('user_id', $user->id)->delete();
        $a = $this->service->startGracePeriod($user);
        $b = $this->service->startGracePeriod($user);

        $this->assertSame($a->id, $b->id);
        $this->assertSame(1, MfaSetting::where('user_id', $user->id)->count());
        $this->assertNotNull($first);
    }
}
