<?php namespace Albrightlabs\Mfa\Tests\Unit\Plugin;

use Albrightlabs\Mfa\Plugin;
use Albrightlabs\Mfa\Classes\MfaService;
use Albrightlabs\Mfa\Models\MfaSetting;
use Albrightlabs\Mfa\Tests\MfaPluginTestCase;
use Carbon\Carbon;
use DB;
use Event;
use Session;

/**
 * PluginBootTest verifies that Plugin::boot() registers the expected event
 * listeners and that each listener behaves correctly.
 *
 *  - backend.user.login  → calls MfaService::startGracePeriod()
 *  - backend.page.beforeDisplay → enforces MFA verification / setup redirect
 */
class PluginBootTest extends MfaPluginTestCase
{
    /**
     * @var Plugin
     */
    protected Plugin $plugin;

    public function setUp(): void
    {
        parent::setUp();
        $this->plugin = $this->loadPlugin('Albrightlabs.Mfa');
    }

    public function tearDown(): void
    {
        DB::table('albrightlabs_mfa_settings')->truncate();
        DB::statement('PRAGMA foreign_keys = ON');
        Session::flush();
        parent::tearDown();
    }

    // -------------------------------------------------------------------------
    // Event listener registration
    // -------------------------------------------------------------------------

    /**
     * testBootRegistersLoginEventListener verifies that after boot() the
     * backend.user.login event has at least one registered listener.
     */
    public function testBootRegistersLoginEventListener()
    {
        // Call boot to register listeners
        $this->plugin->boot();

        $listeners = Event::getListeners('backend.user.login');

        $this->assertNotEmpty(
            $listeners,
            "Plugin::boot() must register a listener for 'backend.user.login'."
        );
    }

    /**
     * testBootRegistersBeforeDisplayEventListener verifies that after boot()
     * the backend.page.beforeDisplay listener is registered with a priority
     * above zero, so it runs (and can halt the event) before other listeners.
     */
    public function testBootRegistersBeforeDisplayEventListener()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'    => 8099,
            'secret'     => 'SOMESECRET',
            'is_enabled' => true,
            'created_at' => Carbon::now(),
            'updated_at' => Carbon::now(),
        ]);

        \BackendAuth::setUser($this->makeMockUser(8099));

        // halt = true returns the first non-null result; only a high-priority
        // listener can win against listeners registered earlier at priority 0.
        Event::listen('backend.page.beforeDisplay', function () {
            return 'lower priority listener';
        });

        $result = Event::fire('backend.page.beforeDisplay', [new \stdClass(), 'index', []], true);

        $this->assertInstanceOf(
            \Symfony\Component\HttpFoundation\RedirectResponse::class,
            $result,
            "The MFA listener must run before other 'backend.page.beforeDisplay' listeners."
        );
    }

    // -------------------------------------------------------------------------
    // backend.user.login listener
    // -------------------------------------------------------------------------

    /**
     * testLoginListenerDoesNotStartGracePeriod verifies that signing in no longer
     * starts a grace period: it counts from the user's created_at instead.
     */
    public function testLoginListenerDoesNotStartGracePeriod()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 7001;

        Event::fire('backend.user.login', [$this->makeMockUser($userId)]);

        $this->assertEquals(0, DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->count());
    }

    /**
     * testLoginListenerDoesNotOverwriteExistingGracePeriod verifies that
     * firing backend.user.login a second time (e.g. re-login) does not reset
     * the grace_period_expires_at already stored for the user.
     */
    public function testLoginListenerDoesNotOverwriteExistingGracePeriod()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId          = 7002;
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

        $user = $this->makeMockUser($userId);
        Event::fire('backend.user.login', [$user]);

        $row = DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->first();

        $this->assertEqualsWithDelta(
            $originalExpiry->timestamp,
            Carbon::parse($row->grace_period_expires_at)->timestamp,
            2,
            'The login listener must not overwrite an already-set grace period.'
        );
    }

    // -------------------------------------------------------------------------
    // backend.page.beforeDisplay listener — MFA enabled, session not verified
    // -------------------------------------------------------------------------

    /**
     * testBeforeDisplayRedirectsToVerifyWhenMfaEnabledAndSessionNotSet verifies
     * that for a user with MFA enabled and no mfa_verified session flag the
     * listener returns a redirect to the verify action.
     */
    public function testBeforeDisplayRedirectsToVerifyWhenMfaEnabledAndSessionNotSet()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 8001;
        $user   = $this->makeMockUser($userId);

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => 'SOMESECRET',
            'is_enabled'              => true,
            'enabled_at'              => Carbon::now()->subDays(1),
            'grace_period_expires_at' => null,
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        // No mfa_verified in session
        Session::forget('mfa_verified_user_id');

        // Mock BackendAuth to return our test user
        \BackendAuth::setUser($user);

        // Use a non-MFA, non-Auth controller stub
        $controller = new \stdClass();
        // The listener uses get_class($controller), so we just need it not to
        // be the MFA or Auth controller — stdClass satisfies that.

        $result = Event::fire('backend.page.beforeDisplay', [$controller, 'index', []]);

        // At least one listener should return a redirect response
        $redirect = collect($result)->first(function ($r) {
            return $r instanceof \Illuminate\Http\RedirectResponse || $r instanceof \Symfony\Component\HttpFoundation\RedirectResponse;
        });

        $this->assertNotNull(
            $redirect,
            'The beforeDisplay listener must return a redirect when MFA is enabled but session is not verified.'
        );

        $this->assertStringContainsString(
            'albrightlabs/mfa/mfa/verify',
            $redirect->getTargetUrl(),
            'Redirect must target the MFA verify page.'
        );
    }

    /**
     * testBeforeDisplayDoesNotRedirectWhenMfaVerifiedSessionIsSet verifies
     * that when mfa_verified is already in the session no redirect is triggered.
     */
    public function testBeforeDisplayDoesNotRedirectWhenMfaVerifiedSessionIsSet()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 8002;
        $user   = $this->makeMockUser($userId);

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => 'SOMESECRET',
            'is_enabled'              => true,
            'enabled_at'              => Carbon::now()->subDays(1),
            'grace_period_expires_at' => null,
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        Session::put('mfa_verified_user_id', $userId);
        \BackendAuth::setUser($user);

        $controller = new \stdClass();

        $result = Event::fire('backend.page.beforeDisplay', [$controller, 'index', []]);

        $redirected = collect($result)->filter(function ($r) {
            return $r instanceof \Illuminate\Http\RedirectResponse || $r instanceof \Symfony\Component\HttpFoundation\RedirectResponse;
        })->isNotEmpty();

        $this->assertFalse(
            $redirected,
            'The beforeDisplay listener must NOT redirect when mfa_verified session flag is set.'
        );

        Session::forget('mfa_verified_user_id');
    }

    /**
     * testBeforeDisplayRedirectsToSetupWhenGracePeriodExpired verifies that a
     * user without MFA enabled but with an expired grace period is redirected
     * to the setup action.
     */
    public function testBeforeDisplayRedirectsToSetupWhenGracePeriodExpired()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 8003;
        $user   = $this->makeMockUser($userId);

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => Carbon::now()->subDay(), // expired
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        Session::forget('mfa_verified_user_id');
        \BackendAuth::setUser($user);

        $controller = new \stdClass();
        $result = Event::fire('backend.page.beforeDisplay', [$controller, 'index', []]);

        $redirect = collect($result)->first(function ($r) {
            return $r instanceof \Illuminate\Http\RedirectResponse || $r instanceof \Symfony\Component\HttpFoundation\RedirectResponse;
        });

        $this->assertNotNull(
            $redirect,
            'The beforeDisplay listener must redirect to setup when grace period has expired.'
        );

        $this->assertStringContainsString(
            'albrightlabs/mfa/mfa/setup',
            $redirect->getTargetUrl(),
            'Redirect must target the MFA setup page.'
        );
    }

    /**
     * testBeforeDisplayDoesNotRedirectWhenGracePeriodIsActive verifies that a
     * user without MFA enabled but still within their grace period is NOT
     * redirected to setup.
     */
    public function testBeforeDisplayDoesNotRedirectWhenGracePeriodIsActive()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 8004;
        $user   = $this->makeMockUser($userId);

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => Carbon::now()->addDays(7), // still active
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        Session::forget('mfa_verified_user_id');
        \BackendAuth::setUser($user);

        $controller = new \stdClass();
        $result = Event::fire('backend.page.beforeDisplay', [$controller, 'index', []]);

        $redirected = collect($result)->filter(function ($r) {
            return $r instanceof \Illuminate\Http\RedirectResponse || $r instanceof \Symfony\Component\HttpFoundation\RedirectResponse;
        })->isNotEmpty();

        $this->assertFalse(
            $redirected,
            'The beforeDisplay listener must NOT redirect while the grace period is still active.'
        );
    }

    // -------------------------------------------------------------------------
    // backend.page.beforeDisplay — controller bypass guards
    // -------------------------------------------------------------------------

    /**
     * testBeforeDisplaySkipsMfaController verifies that the listener returns
     * null (no redirect) when the active controller is the MFA controller itself,
     * preventing an infinite redirect loop.
     */
    public function testBeforeDisplaySkipsMfaController()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 8005;
        $user   = $this->makeMockUser($userId);

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => 'SOMESECRET',
            'is_enabled'              => true,
            'enabled_at'              => Carbon::now()->subDays(1),
            'grace_period_expires_at' => null,
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        Session::forget('mfa_verified_user_id');
        \BackendAuth::setUser($user);

        // Pass the actual MFA controller — listener must skip it
        $mfaController = new \Albrightlabs\Mfa\Controllers\Mfa();

        $result = Event::fire('backend.page.beforeDisplay', [$mfaController, 'verify', []]);

        $redirected = collect($result)->filter(function ($r) {
            return $r instanceof \Illuminate\Http\RedirectResponse || $r instanceof \Symfony\Component\HttpFoundation\RedirectResponse;
        })->isNotEmpty();

        $this->assertFalse(
            $redirected,
            'The beforeDisplay listener must NOT redirect when the controller is Albrightlabs\\Mfa\\Controllers\\Mfa.'
        );

        Session::forget('mfa_verified_user_id');
    }

    /**
     * testBeforeDisplaySkipsAuthController verifies that the listener returns
     * null when the active controller is the Backend Auth controller, avoiding
     * redirect loops on the sign-in page.
     */
    public function testBeforeDisplaySkipsAuthController()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 8006;
        $user   = $this->makeMockUser($userId);

        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => 'SOMESECRET',
            'is_enabled'              => true,
            'enabled_at'              => Carbon::now()->subDays(1),
            'grace_period_expires_at' => null,
            'created_at'              => Carbon::now(),
            'updated_at'              => Carbon::now(),
        ]);

        Session::forget('mfa_verified_user_id');
        \BackendAuth::setUser($user);

        // Pass the Backend Auth controller — listener must skip it
        $authController = new \Backend\Controllers\Auth();

        $result = Event::fire('backend.page.beforeDisplay', [$authController, 'signin', []]);

        $redirected = collect($result)->filter(function ($r) {
            return $r instanceof \Illuminate\Http\RedirectResponse || $r instanceof \Symfony\Component\HttpFoundation\RedirectResponse;
        })->isNotEmpty();

        $this->assertFalse(
            $redirected,
            'The beforeDisplay listener must NOT redirect when the controller is Backend\\Controllers\\Auth.'
        );

        Session::forget('mfa_verified_user_id');
    }

    /**
     * testBeforeDisplayDoesNothingWhenNoUserAuthenticated verifies that the
     * listener returns without a redirect when BackendAuth::getUser() is null.
     */
    public function testBeforeDisplayDoesNothingWhenNoUserAuthenticated()
    {
        $this->plugin->boot();

        // Clear the authenticated user via reflection (setUser requires Authenticatable)
        $this->clearBackendAuthUser();

        $controller = new \stdClass();
        $result = Event::fire('backend.page.beforeDisplay', [$controller, 'index', []]);

        $redirected = collect($result)->filter(function ($r) {
            return $r instanceof \Illuminate\Http\RedirectResponse || $r instanceof \Symfony\Component\HttpFoundation\RedirectResponse;
        })->isNotEmpty();

        $this->assertFalse(
            $redirected,
            'The beforeDisplay listener must NOT redirect when no user is authenticated.'
        );
    }

    // -------------------------------------------------------------------------
    // Session mfa_verified flag semantics
    // -------------------------------------------------------------------------

    /**
     * testMfaVerifiedSessionFlagDefaultsToFalsy verifies that a freshly started
     * session does not contain the mfa_verified key (i.e. the user is not
     * pre-authorised).
     */
    public function testMfaVerifiedSessionFlagDefaultsToFalsy()
    {
        Session::forget('mfa_verified_user_id');

        $this->assertFalsy(Session::get('mfa_verified_user_id'));
    }

    /**
     * testMfaVerifiedSessionFlagCanBeSetAndRead verifies that the session flag
     * can be written and subsequently read back correctly.
     */
    public function testMfaVerifiedSessionFlagCanBeSetAndRead()
    {
        Session::put('mfa_verified_user_id', 42);

        $this->assertSame(42, Session::get('mfa_verified_user_id'));

        Session::forget('mfa_verified_user_id');
    }

    /**
     * testMfaVerifiedSessionFlagCanBeCleared verifies that calling
     * Session::forget() removes the flag.
     */
    public function testMfaVerifiedSessionFlagCanBeCleared()
    {
        Session::put('mfa_verified_user_id', 42);
        Session::forget('mfa_verified_user_id');

        $this->assertNull(Session::get('mfa_verified_user_id'));
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * assertFalsy asserts that the given value is falsy (null, false, 0, '').
     */
    protected function assertFalsy($value, string $message = '')
    {
        $this->assertFalse((bool) $value, $message ?: "Expected a falsy value, got: " . var_export($value, true));
    }

    /**
     * clearBackendAuthUser clears the currently authenticated backend user via
     * reflection, avoiding the type restriction on BackendAuth::setUser().
     */
    protected function clearBackendAuthUser(): void
    {
        $manager    = \BackendAuth::getFacadeRoot();
        $reflection = new \ReflectionClass($manager);
        $property   = $reflection->getProperty('user');
        $property->setAccessible(true);
        $property->setValue($manager, null);

        // Also clear the checkCache so check() will re-evaluate
        if ($reflection->hasProperty('checkCache')) {
            $cacheProperty = $reflection->getProperty('checkCache');
            $cacheProperty->setAccessible(true);
            $cacheProperty->setValue($manager, null);
        }
    }

    /**
     * makeMockUser builds a minimal mock Backend\Models\User with the given
     * id, without touching the backend_users table.
     */
    protected function makeMockUser(int $id, string $email = 'test@example.com'): \Backend\Models\User
    {
        $user        = new \Backend\Models\User();
        $user->id    = $id;
        $user->email = $email;

        return $user;
    }
}
