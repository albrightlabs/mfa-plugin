<?php namespace Albrightlabs\Mfa\Tests\Unit\Classes;

use Albrightlabs\Mfa\Classes\MfaGate;
use Albrightlabs\Mfa\Classes\MfaService;
use Albrightlabs\Mfa\Models\MfaSetting;
use Albrightlabs\Mfa\Models\Settings;
use Albrightlabs\Mfa\Plugin;
use Albrightlabs\Mfa\Tests\MfaPluginTestCase;
use BackendAuth;
use Carbon\Carbon;
use Event;
use Request;
use Session;

/**
 * MfaGateTest covers the verified flag, impersonation, MfaGate::passes() and
 * the grace period, plus the beforeDisplay listener that shares that logic.
 */
class MfaGateTest extends MfaPluginTestCase
{
    public function setUp(): void
    {
        parent::setUp();
        Session::flush();
        (new Plugin($this->app))->boot();
    }

    public function tearDown(): void
    {
        Session::flush();
        parent::tearDown();
    }

    protected function enableFor($user): void
    {
        (new MfaService)->enableMfa($user, 'JBSWY3DPEHPK3PXP');
    }

    protected function fireDisplay(): mixed
    {
        return Event::fire('backend.page.beforeDisplay', [new \stdClass, 'index', []], true);
    }

    // -- passes() -----------------------------------------------------------

    public function testPassesWhenNobodyIsSignedIn()
    {
        BackendAuth::logout();

        $this->assertTrue(MfaGate::passes());
    }

    public function testFailsWhenMfaIsEnabledAndSessionNotVerified()
    {
        $user = $this->makeRealUser('a@example.com');
        $this->enableFor($user);
        BackendAuth::setUser($user);

        $this->assertFalse(MfaGate::passes());
    }

    public function testPassesWhenMfaIsEnabledAndSessionVerified()
    {
        $user = $this->makeRealUser('b@example.com');
        $this->enableFor($user);
        BackendAuth::setUser($user);
        MfaGate::markVerified();

        $this->assertTrue(MfaGate::passes());
    }

    public function testPassesInActiveGracePeriodWithoutMfa()
    {
        $user = $this->makeRealUser('c@example.com');
        (new MfaService)->startGracePeriod($user);
        BackendAuth::setUser($user);

        $this->assertTrue(MfaGate::passes());
    }

    public function testFailsWhenGracePeriodExpired()
    {
        $user = $this->makeRealUser('d@example.com');
        MfaSetting::create(['user_id' => $user->id, 'grace_period_expires_at' => Carbon::now()->subMinute()]);
        BackendAuth::setUser($user);

        $this->assertFalse(MfaGate::passes());
    }

    public function testAUserWithNoRecordGetsAGracePeriodInsteadOfBeingForcedToSetUp()
    {
        // Signed in before the plugin was installed, or restored by "remember me".
        $user = $this->makeRealUser('e@example.com');
        BackendAuth::setUser($user);

        $this->assertTrue(MfaGate::passes());

        $setting = MfaSetting::where('user_id', $user->id)->first();
        $this->assertNotNull($setting);
        $this->assertFalse((bool) $setting->is_enabled);
        $this->assertSame(7, (int) round(Carbon::now()->diffInDays(Carbon::parse($setting->grace_period_expires_at), true)));

        // Once that grace period has run out, setup is required.
        Carbon::setTestNow(Carbon::now()->addDays(8));
        try {
            $this->assertFalse(MfaGate::passes());
        } finally {
            Carbon::setTestNow();
        }
    }

    // -- verified flag ------------------------------------------------------

    public function testVerifiedFlagStoresTheUserId()
    {
        $user = $this->makeRealUser('f@example.com');
        BackendAuth::setUser($user);

        MfaGate::markVerified();

        $this->assertSame((int) $user->id, Session::get('mfa_verified_user_id'));
        $this->assertNull(Session::get('mfa_verified'));
    }

    public function testAnotherUsersIdDoesNotPass()
    {
        $user  = $this->makeRealUser('g@example.com');
        $other = $this->makeRealUser('h@example.com');
        $this->enableFor($user);
        BackendAuth::setUser($user);

        Session::put('mfa_verified_user_id', (int) $other->id);

        $this->assertFalse(MfaGate::passes());
    }

    public function testBareTrueDoesNotPass()
    {
        $user = $this->makeRealUser('i@example.com');
        $this->enableFor($user);
        BackendAuth::setUser($user);

        Session::put('mfa_verified_user_id', true);
        $this->assertFalse(MfaGate::passes());

        Session::put('mfa_verified', true);
        $this->assertFalse(MfaGate::passes());
    }

    public function testLoginEventClearsTheVerifiedFlagAndPendingSetupSecrets()
    {
        $user  = $this->makeRealUser('j@example.com');
        $other = $this->makeRealUser('k@example.com');
        Session::put('mfa_verified_user_id', (int) $user->id);
        Session::put('mfa_setup_secret', ['user_id' => (int) $user->id, 'secret' => 'AAAA']);
        Session::put('mfa_profile_setup_secret', ['user_id' => (int) $user->id, 'secret' => 'BBBB']);

        Event::fire('backend.user.login', [$other]);

        $this->assertNull(Session::get('mfa_verified_user_id'));
        $this->assertNull(Session::get('mfa_setup_secret'));
        $this->assertNull(Session::get('mfa_profile_setup_secret'));
        // Signing in no longer starts a grace period.
        $this->assertNull(MfaSetting::where('user_id', $other->id)->first());
    }

    // -- impersonation ------------------------------------------------------

    protected function impersonate($real, $target): void
    {
        // What BackendAuth::impersonate() leaves in a real session: the target is
        // the current user and the impersonator's id is kept under this key.
        Session::put('admin_auth_impersonate', $real->id);
        BackendAuth::setUser($target);
        $this->assertTrue(BackendAuth::isImpersonator());
    }

    public function testRealUserDecidesWhileImpersonating()
    {
        $admin  = $this->makeRealUser('admin@example.com');
        $target = $this->makeRealUser('target@example.com');
        $this->enableFor($admin);
        $this->impersonate($admin, $target);

        $this->assertSame((int) $admin->id, (int) MfaGate::realUser()->id);

        // Impersonator has MFA on and is unverified: blocked, even though the
        // impersonated user has a live grace period.
        (new MfaService)->startGracePeriod($target);
        $this->assertFalse(MfaGate::passes());

        // Verified as the real user: passes, whatever the target's MFA state.
        MfaGate::markVerified();
        $this->assertSame((int) $admin->id, Session::get('mfa_verified_user_id'));
        $this->assertTrue(MfaGate::passes());
    }

    public function testImpersonatedUsersVerifiedIdDoesNotPass()
    {
        $admin  = $this->makeRealUser('admin2@example.com');
        $target = $this->makeRealUser('target2@example.com');
        $this->enableFor($admin);
        $this->enableFor($target);
        $this->impersonate($admin, $target);

        Session::put('mfa_verified_user_id', (int) $target->id);

        $this->assertFalse(MfaGate::passes());
    }

    public function testImpersonationNeverSendsTheAdminToSetUpAsTheTarget()
    {
        $admin  = $this->makeRealUser('admin3@example.com');
        $target = $this->makeRealUser('target3@example.com');
        $this->enableFor($admin);
        $this->impersonate($admin, $target);

        // The target has no MFA at all, the admin has it enabled: verify, not setup.
        $this->assertStringContainsString('albrightlabs/mfa/mfa/verify', MfaGate::redirect()->getTargetUrl());
        $this->assertStringContainsString('albrightlabs/mfa/mfa/verify', $this->fireDisplay()->getTargetUrl());
    }

    public function testMyAccountHandlersRefuseWhileImpersonating()
    {
        $admin  = $this->makeRealUser('admin4@example.com');
        $target = $this->makeRealUser('target4@example.com');
        $this->impersonate($admin, $target);

        $this->expectException(\ApplicationException::class);
        Plugin::profileUser();
    }

    // -- redirect() and the listener ---------------------------------------

    public function testRedirectGoesToSetupWhenMfaIsNotEnabled()
    {
        $user = $this->makeRealUser('l@example.com');
        BackendAuth::setUser($user);

        $this->assertStringContainsString('albrightlabs/mfa/mfa/setup', MfaGate::redirect()->getTargetUrl());
    }

    public function testListenerIsSilentWhenGatePasses()
    {
        $user = $this->makeRealUser('m@example.com');
        (new MfaService)->startGracePeriod($user);
        BackendAuth::setUser($user);

        $this->assertNull($this->fireDisplay());
    }

    public function testListenerAllowsAuthAuthGatesAndMfaControllers()
    {
        $user = $this->makeRealUser('n@example.com');
        $this->enableFor($user);
        BackendAuth::setUser($user);

        foreach ([\Backend\Controllers\Auth::class, \Backend\Controllers\AuthGates::class, \Albrightlabs\Mfa\Controllers\Mfa::class] as $class) {
            $controller = (new \ReflectionClass($class))->newInstanceWithoutConstructor();

            $this->assertNull(Event::fire('backend.page.beforeDisplay', [$controller, 'index', []], true), $class);
        }
    }

    public function testListenerReturnsAjaxRedirectForAjaxRequestsBeforeTheHandlerRuns()
    {
        $user = $this->makeRealUser('o@example.com');
        $this->enableFor($user);
        BackendAuth::setUser($user);

        Request::instance()->headers->set('X-Requested-With', 'XMLHttpRequest');
        $this->assertTrue(Request::ajax());

        $result = $this->fireDisplay();

        // Backend\Classes\Controller::run() returns a non-null result from this
        // event straight away, before execAjaxHandlers() is reached.
        $this->assertNotNull($result);
        $this->assertNotInstanceOf(\Symfony\Component\HttpFoundation\RedirectResponse::class, $result);

        if (function_exists('ajax')) {
            $this->assertInstanceOf(\Larajax\Classes\AjaxResponse::class, $result);
            $payload = $result->toResponse(request())->getContent();
            $this->assertStringContainsString('albrightlabs', $payload);
            $this->assertStringContainsString('mfa\/verify', $payload);
        }
        else {
            $this->assertStringContainsString('mfa/verify', $result->headers->get('X-OCTOBER-REDIRECT'));
        }

        Request::instance()->headers->remove('X-Requested-With');
    }

    // -- returning to the intended page --------------------------------------

    public function testIntendedPageMustBeABackendPageOnThisSite()
    {
        $base = rtrim(\Backend::url(''), '/');

        $this->assertTrue(MfaGate::isSafeIntended($base . '/albrightlabs/albrightlabs/rfps/preview/237'));
        $this->assertTrue(MfaGate::isSafeIntended($base . '/albrightlabs/albrightlabs/signals?tab=closed'));
        $this->assertTrue(MfaGate::isSafeIntended($base));

        $this->assertFalse(MfaGate::isSafeIntended('https://evil.example.com/admin/x'), 'another host');
        $this->assertFalse(MfaGate::isSafeIntended($base . '-evil/x'), 'a lookalike path');
        $this->assertFalse(MfaGate::isSafeIntended($base . '/albrightlabs/mfa/mfa/verify'), 'the MFA page itself');
        $this->assertFalse(MfaGate::isSafeIntended($base . '/backend/auth/signin'), 'the sign-in page');
        $this->assertFalse(MfaGate::isSafeIntended(null));
        $this->assertFalse(MfaGate::isSafeIntended(''));
    }

    public function testRedirectRemembersThePageBeingOpenedAndVerifyReturnsToIt()
    {
        $user = $this->makeRealUser('intended@example.com');
        $this->enableFor($user);
        BackendAuth::setUser($user);

        $page = rtrim(\Backend::url(''), '/') . '/albrightlabs/albrightlabs/rfps/preview/237';
        $this->app->instance('request', \Illuminate\Http\Request::create($page, 'GET'));
        Request::clearResolvedInstance('request');

        MfaGate::redirect();

        $this->assertSame($page, Session::get(MfaGate::INTENDED_KEY));
        $this->assertSame($page, MfaGate::pullIntended());
        $this->assertNull(Session::get(MfaGate::INTENDED_KEY), 'used once');
        $this->assertSame(\Backend::url('backend'), MfaGate::pullIntended(), 'nothing remembered: the dashboard');
    }

    public function testAnAjaxRequestRemembersThePageItCameFrom()
    {
        $user = $this->makeRealUser('ajax-intended@example.com');
        $this->enableFor($user);
        BackendAuth::setUser($user);

        $from = rtrim(\Backend::url(''), '/') . '/albrightlabs/albrightlabs/tasks/preview/12';
        $request = \Illuminate\Http\Request::create(rtrim(\Backend::url(''), '/') . '/albrightlabs/albrightlabs/tasks/preview/12', 'POST');
        $request->headers->set('X-Requested-With', 'XMLHttpRequest');
        $request->headers->set('referer', $from);
        $this->app->instance('request', $request);
        Request::clearResolvedInstance('request');

        MfaGate::redirect();

        $this->assertSame($from, Session::get(MfaGate::INTENDED_KEY));
    }

    public function testAnOffSiteRefererIsNotRemembered()
    {
        $user = $this->makeRealUser('offsite@example.com');
        $this->enableFor($user);
        BackendAuth::setUser($user);

        $request = \Illuminate\Http\Request::create(rtrim(\Backend::url(''), '/') . '/x', 'POST');
        $request->headers->set('X-Requested-With', 'XMLHttpRequest');
        $request->headers->set('referer', 'https://evil.example.com/phish');
        $this->app->instance('request', $request);
        Request::clearResolvedInstance('request');

        MfaGate::redirect();

        $this->assertNull(Session::get(MfaGate::INTENDED_KEY));
    }

    // -- grace period -------------------------------------------------------

    public function testGracePeriodIsSevenDaysFromUserCreationNotFirstSignIn()
    {
        $user = $this->makeRealUser('p@example.com');
        \DB::table('backend_users')->where('id', $user->id)->update(['created_at' => '2026-01-01 12:00:00']);
        $user = \Backend\Models\User::find($user->id);

        Carbon::setTestNow(Carbon::parse('2026-01-05 09:00:00'));
        Event::fire('backend.user.login', [$user]);
        BackendAuth::setUser($user);

        try {
            // First gate pass creates the row from created_at + 7 days.
            $this->assertTrue(MfaGate::passes());
            $expires = Carbon::parse(MfaSetting::where('user_id', $user->id)->first()->grace_period_expires_at);
            $this->assertTrue($expires->equalTo(Carbon::parse('2026-01-08 12:00:00')));

            Carbon::setTestNow(Carbon::parse('2026-01-08 12:00:01'));
            $this->assertFalse(MfaGate::passes());
            $this->assertStringContainsString('albrightlabs/mfa/mfa/setup', $this->fireDisplay()->getTargetUrl());
        } finally {
            Carbon::setTestNow();
        }
    }

    public function testIssuerFallsBackToAppName()
    {
        config(['app.name' => 'Acme Admin']);
        $user = $this->makeRealUser('q@example.com');
        $service = new MfaService;

        $this->assertStringContainsString('issuer=Acme%20Admin', $service->getQrCodeUri($user, 'JBSWY3DPEHPK3PXP'));

        Settings::set('issuer_name', 'Custom Co');
        $this->assertStringContainsString('issuer=Custom%20Co', $service->getQrCodeUri($user, 'JBSWY3DPEHPK3PXP'));
    }
}
