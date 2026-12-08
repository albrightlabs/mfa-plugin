<?php namespace Albrightlabs\Mfa\Tests\Unit\Controllers;

use Albrightlabs\Mfa\Controllers\Mfa;
use Albrightlabs\Mfa\Models\MfaSetting;
use Albrightlabs\Mfa\Tests\MfaPluginTestCase;
use Carbon\Carbon;
use Cache;
use DB;
use Illuminate\Http\Request;
use OTPHP\TOTP;
use ReflectionClass;
use Session;

/**
 * MfaControllerTest verifies the Mfa backend controller configuration,
 * including public action declarations, verify/setup handler behaviour,
 * session flag management, and database side effects.
 */
class MfaControllerTest extends MfaPluginTestCase
{
    /**
     * @var Request|null the original request instance saved before each test.
     */
    protected ?Request $originalRequest = null;

    public function setUp(): void
    {
        parent::setUp();
        Cache::flush();
        $this->originalRequest = app('request');
    }

    public function tearDown(): void
    {
        // Restore original request so subsequent tests are not affected
        if ($this->originalRequest !== null) {
            app()->instance('request', $this->originalRequest);
            \Request::swap($this->originalRequest);
        }

        Cache::flush();
        Session::flush();
        DB::table('albrightlabs_mfa_settings')->truncate();
        DB::statement('PRAGMA foreign_keys = ON');
        parent::tearDown();
    }

    // -------------------------------------------------------------------------
    // Controller configuration
    // -------------------------------------------------------------------------

    /**
     * testVerifyIsNotInPublicActions verifies that 'verify' is NOT declared
     * as a public action — the user is already authenticated via password
     * login before reaching MFA pages.
     */
    public function testVerifyIsNotInPublicActions()
    {
        $controller = new Mfa();

        $reflection = new ReflectionClass($controller);
        $property   = $reflection->getProperty('publicActions');
        $property->setAccessible(true);
        $publicActions = $property->getValue($controller);

        $this->assertNotContains(
            'verify',
            $publicActions,
            "'verify' must NOT be listed in \$publicActions — user is already authenticated."
        );
    }

    /**
     * testSetupIsNotInPublicActions verifies that 'setup' is NOT declared as
     * a public action — it requires an authenticated session.
     */
    public function testSetupIsNotInPublicActions()
    {
        $controller = new Mfa();

        $reflection = new ReflectionClass($controller);
        $property   = $reflection->getProperty('publicActions');
        $property->setAccessible(true);
        $publicActions = $property->getValue($controller);

        $this->assertNotContains(
            'setup',
            $publicActions,
            "'setup' must NOT be listed in \$publicActions — it requires authentication."
        );
    }

    /**
     * testControllerExtendsBackendController verifies the Mfa controller
     * extends the October CMS Backend Controller base class.
     */
    public function testControllerExtendsBackendController()
    {
        $controller = new Mfa();

        $this->assertInstanceOf(
            \Backend\Classes\Controller::class,
            $controller
        );
    }

    /**
     * testLayoutIsSetToAuth verifies the controller uses the 'auth' layout
     * so the verify and setup pages render with the authentication chrome.
     */
    public function testLayoutIsSetToAuth()
    {
        $controller = new Mfa();

        $reflection = new ReflectionClass($controller);
        $property   = $reflection->getProperty('layout');
        $property->setAccessible(true);
        $layout = $property->getValue($controller);

        $this->assertEquals(
            'auth',
            $layout,
            "Controller layout must be 'auth'."
        );
    }

    /**
     * The code and setup pages take the sign-in page's body class by default,
     * so CSS that restyles the sign-in page restyles them too.
     */
    public function testMatchesSigninStyleByDefault()
    {
        $this->assertTrue(Mfa::matchesSigninStyle());
        $this->assertEquals('signin', (new Mfa())->bodyClass);
    }

    /**
     * Turning the setting off leaves October's default auth page.
     */
    public function testSigninStyleCanBeTurnedOff()
    {
        \Albrightlabs\Mfa\Models\Settings::set('match_signin_style', false);

        $this->assertFalse(Mfa::matchesSigninStyle());
        $this->assertNotEquals('signin', (new Mfa())->bodyClass);
    }

    /**
     * testVerifyMethodExists verifies the 'verify' action method is present
     * on the controller.
     */
    public function testVerifyMethodExists()
    {
        $this->assertTrue(
            method_exists(Mfa::class, 'verify'),
            "Method verify() must exist on " . Mfa::class
        );
    }

    /**
     * testVerifyOnSubmitMethodExists verifies the 'verify_onSubmit' AJAX
     * handler is present on the controller.
     */
    public function testVerifyOnSubmitMethodExists()
    {
        $this->assertTrue(
            method_exists(Mfa::class, 'verify_onSubmit'),
            "Method verify_onSubmit() must exist on " . Mfa::class
        );
    }

    /**
     * testSetupMethodExists verifies the 'setup' action method is present
     * on the controller.
     */
    public function testSetupMethodExists()
    {
        $this->assertTrue(
            method_exists(Mfa::class, 'setup'),
            "Method setup() must exist on " . Mfa::class
        );
    }

    /**
     * testSetupOnEnableMethodExists verifies the 'setup_onEnable' AJAX
     * handler is present on the controller.
     */
    public function testSetupOnEnableMethodExists()
    {
        $this->assertTrue(
            method_exists(Mfa::class, 'setup_onEnable'),
            "Method setup_onEnable() must exist on " . Mfa::class
        );
    }

    /**
     * testRegisterDefaultVueComponentsMethodExists verifies the override method
     * required when using the auth layout is present.
     */
    public function testRegisterDefaultVueComponentsMethodExists()
    {
        $this->assertTrue(
            method_exists(Mfa::class, 'registerDefaultVueComponents'),
            "Method registerDefaultVueComponents() must exist on " . Mfa::class
        );
    }

    // -------------------------------------------------------------------------
    // verify_onSubmit — happy path
    // -------------------------------------------------------------------------

    /**
     * testVerifyOnSubmitSetsMfaVerifiedSessionFlagOnSuccess verifies that a
     * successful TOTP code submission sets the mfa_verified session flag to true.
     */
    public function testVerifyOnSubmitSetsMfaVerifiedSessionFlagOnSuccess()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 5001;
        $user   = $this->makeMockUser($userId);

        // Generate a real TOTP secret and a valid code
        $service = new \Albrightlabs\Mfa\Classes\MfaService();
        $secret  = $service->generateSecret();
        $totp    = TOTP::createFromSecret($secret);
        $code    = $totp->now();

        // Insert via Eloquent so the Encryptable trait encrypts the secret
        $this->persistEnabledMfaSetting($userId, $secret);

        // Set the mock user and simulate a POST request with the code
        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => $code]);

        $controller = new Mfa();
        $controller->verify_onSubmit();

        $this->assertSame(
            $userId,
            Session::get('mfa_verified_user_id'),
            'Session flag mfa_verified_user_id must be the user id after a successful TOTP submission.'
        );
    }

    /**
     * testVerifyOnSubmitThrowsExceptionForInvalidCode verifies that submitting
     * a wrong TOTP code throws an ApplicationException (not a silent failure).
     */
    public function testVerifyOnSubmitThrowsExceptionForInvalidCode()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 5002;
        $user   = $this->makeMockUser($userId);

        $service = new \Albrightlabs\Mfa\Classes\MfaService();
        $secret  = $service->generateSecret();

        $this->persistEnabledMfaSetting($userId, $secret);

        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => '000000']);

        $controller = new Mfa();

        $this->expectException(\ApplicationException::class);
        $controller->verify_onSubmit();
    }

    /**
     * testVerifyOnSubmitThrowsValidationExceptionForNonSixDigitCode verifies
     * that a code that fails the required|digits:6 rule raises a
     * ValidationException before any TOTP check is attempted.
     */
    public function testVerifyOnSubmitThrowsValidationExceptionForNonSixDigitCode()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 5003;
        $user   = $this->makeMockUser($userId);

        $service = new \Albrightlabs\Mfa\Classes\MfaService();
        $secret  = $service->generateSecret();

        $this->persistEnabledMfaSetting($userId, $secret);

        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => 'abc']);

        $controller = new Mfa();

        $this->expectException(\ValidationException::class);
        $controller->verify_onSubmit();
    }

    /**
     * testVerifyOnSubmitThrowsApplicationExceptionWhenMfaNotEnabled verifies
     * that submitting a code when MFA is not enabled for the user throws an
     * ApplicationException.
     */
    public function testVerifyOnSubmitThrowsApplicationExceptionWhenMfaNotEnabled()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 5004;
        $user   = $this->makeMockUser($userId);

        // MFA is NOT enabled for this user — insert a row with is_enabled=false
        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => Carbon::now()->addDays(7)->toDateTimeString(),
            'created_at'              => Carbon::now()->toDateTimeString(),
            'updated_at'              => Carbon::now()->toDateTimeString(),
        ]);

        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => '123456']);

        $controller = new Mfa();

        $this->expectException(\ApplicationException::class);
        $controller->verify_onSubmit();
    }

    /**
     * testVerifyOnSubmitDoesNotSetSessionFlagOnInvalidCode verifies that after
     * an invalid code submission the mfa_verified session flag remains absent.
     */
    public function testVerifyOnSubmitDoesNotSetSessionFlagOnInvalidCode()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 5005;
        $user   = $this->makeMockUser($userId);

        $service = new \Albrightlabs\Mfa\Classes\MfaService();
        $secret  = $service->generateSecret();

        $this->persistEnabledMfaSetting($userId, $secret);

        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => '000000']);

        $controller = new Mfa();

        try {
            $controller->verify_onSubmit();
        } catch (\Exception $e) {
            // Expected — invalid code throws ApplicationException
        }

        $this->assertFalse(
            (bool) Session::get('mfa_verified_user_id'),
            'mfa_verified session flag must not be set when code verification fails.'
        );
    }

    // -------------------------------------------------------------------------
    // setup_onEnable — happy path
    // -------------------------------------------------------------------------

    /**
     * testSetupOnEnableEnablesMfaInDatabaseOnSuccess verifies that a valid
     * initial TOTP code enables MFA by persisting is_enabled=true in the
     * albrightlabs_mfa_settings table.
     */
    public function testSetupOnEnableEnablesMfaInDatabaseOnSuccess()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 6001;
        $user   = $this->makeMockUser($userId);

        $service = new \Albrightlabs\Mfa\Classes\MfaService();
        $secret  = $service->generateSecret();
        $totp    = TOTP::createFromSecret($secret);
        $code    = $totp->now();

        // Store the setup secret in session as the controller expects
        Session::put('mfa_setup_secret', ['user_id' => $userId, 'secret' => $secret]);

        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => $code]);

        $controller = new Mfa();
        $controller->setup_onEnable();

        $row = DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->first();

        $this->assertNotNull($row, "A MfaSetting row must be created for user_id {$userId}.");
        $this->assertEquals(1, (int) $row->is_enabled, 'is_enabled must be 1 after successful setup.');
        $this->assertNotNull($row->enabled_at, 'enabled_at must be populated after setup.');
    }

    /**
     * testSetupOnEnableSetsSecretInDatabase verifies the secret stored in
     * the database row matches the setup session secret after successful setup.
     */
    public function testSetupOnEnableSetsSecretInDatabase()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 6002;
        $user   = $this->makeMockUser($userId);

        $service = new \Albrightlabs\Mfa\Classes\MfaService();
        $secret  = $service->generateSecret();
        $totp    = TOTP::createFromSecret($secret);
        $code    = $totp->now();

        Session::put('mfa_setup_secret', ['user_id' => $userId, 'secret' => $secret]);

        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => $code]);

        $controller = new Mfa();
        $controller->setup_onEnable();

        // Retrieve via Eloquent so the Encryptable trait decrypts the secret
        $setting = MfaSetting::where('user_id', $userId)->first();

        $this->assertNotNull($setting, "MfaSetting must exist for user_id {$userId}.");
        $this->assertEquals(
            $secret,
            $setting->secret,
            'The decrypted secret in database must match the session setup secret.'
        );
    }

    /**
     * testSetupOnEnableSetsSessionFlagOnSuccess verifies that after a
     * successful MFA setup the mfa_verified session flag is set to true.
     */
    public function testSetupOnEnableSetsSessionFlagOnSuccess()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 6003;
        $user   = $this->makeMockUser($userId);

        $service = new \Albrightlabs\Mfa\Classes\MfaService();
        $secret  = $service->generateSecret();
        $totp    = TOTP::createFromSecret($secret);
        $code    = $totp->now();

        Session::put('mfa_setup_secret', ['user_id' => $userId, 'secret' => $secret]);

        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => $code]);

        $controller = new Mfa();
        $controller->setup_onEnable();

        $this->assertSame(
            $userId,
            Session::get('mfa_verified_user_id'),
            'mfa_verified_user_id must be the user id after successful MFA setup.'
        );
    }

    /**
     * testSetupOnEnableClearsSetupSecretFromSessionOnSuccess verifies that
     * the mfa_setup_secret session key is cleared after successful setup to
     * prevent secret reuse.
     */
    public function testSetupOnEnableClearsSetupSecretFromSessionOnSuccess()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 6004;
        $user   = $this->makeMockUser($userId);

        $service = new \Albrightlabs\Mfa\Classes\MfaService();
        $secret  = $service->generateSecret();
        $totp    = TOTP::createFromSecret($secret);
        $code    = $totp->now();

        Session::put('mfa_setup_secret', ['user_id' => $userId, 'secret' => $secret]);

        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => $code]);

        $controller = new Mfa();
        $controller->setup_onEnable();

        $this->assertNull(
            Session::get('mfa_setup_secret'),
            'mfa_setup_secret session key must be removed after successful MFA setup.'
        );
    }

    /**
     * testSetupOnEnableThrowsExceptionForInvalidCode verifies that submitting
     * a wrong initial TOTP code during setup raises an ApplicationException.
     */
    public function testSetupOnEnableThrowsExceptionForInvalidCode()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 6005;
        $user   = $this->makeMockUser($userId);

        $service = new \Albrightlabs\Mfa\Classes\MfaService();
        $secret  = $service->generateSecret();

        Session::put('mfa_setup_secret', ['user_id' => $userId, 'secret' => $secret]);

        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => '000000']);

        $controller = new Mfa();

        $this->expectException(\ApplicationException::class);
        $controller->setup_onEnable();
    }

    /**
     * testSetupOnEnableThrowsValidationExceptionForNonSixDigitCode verifies
     * that the required|digits:6 rule is applied before any TOTP check.
     */
    public function testSetupOnEnableThrowsValidationExceptionForNonSixDigitCode()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 6006;
        $user   = $this->makeMockUser($userId);

        $service = new \Albrightlabs\Mfa\Classes\MfaService();
        $secret  = $service->generateSecret();

        Session::put('mfa_setup_secret', ['user_id' => $userId, 'secret' => $secret]);

        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => 'bad']);

        $controller = new Mfa();

        $this->expectException(\ValidationException::class);
        $controller->setup_onEnable();
    }

    /**
     * testSetupOnEnableThrowsExceptionWhenSetupSecretMissingFromSession verifies
     * that if mfa_setup_secret is not in the session (e.g. expired) an
     * ApplicationException is thrown asking the user to refresh.
     */
    public function testSetupOnEnableThrowsExceptionWhenSetupSecretMissingFromSession()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 6007;
        $user   = $this->makeMockUser($userId);

        // Ensure no setup secret exists
        Session::forget('mfa_setup_secret');

        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => '123456']);

        $controller = new Mfa();

        $this->expectException(\ApplicationException::class);
        $controller->setup_onEnable();
    }

    /**
     * testSetupOnEnableDoesNotEnableMfaOnInvalidCode verifies that when the
     * submitted code is wrong the database row is NOT updated to is_enabled=true.
     */
    public function testSetupOnEnableDoesNotEnableMfaOnInvalidCode()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 6008;
        $user   = $this->makeMockUser($userId);

        $service = new \Albrightlabs\Mfa\Classes\MfaService();
        $secret  = $service->generateSecret();

        Session::put('mfa_setup_secret', ['user_id' => $userId, 'secret' => $secret]);

        \BackendAuth::setUser($user);
        $this->mockPostRequest(['code' => '000000']);

        $controller = new Mfa();

        try {
            $controller->setup_onEnable();
        } catch (\Exception $e) {
            // Expected
        }

        $row = DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->first();

        // Either no row at all, or the row must have is_enabled = false
        if ($row !== null) {
            $this->assertEquals(
                0,
                (int) $row->is_enabled,
                'is_enabled must remain false when setup_onEnable fails due to a wrong code.'
            );
        } else {
            $this->assertNull($row, 'No MfaSetting row should exist after a failed setup.');
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * persistEnabledMfaSetting saves an enabled MfaSetting for the given user
     * via the Eloquent model so the secret is encrypted by the Encryptable trait.
     * FK enforcement must already be disabled before calling this.
     *
     * @param int    $userId
     * @param string $secret raw TOTP secret (will be encrypted on save)
     */
    protected function persistEnabledMfaSetting(int $userId, string $secret): MfaSetting
    {
        $setting = new MfaSetting();
        $setting->user_id    = $userId;
        $setting->secret     = $secret;
        $setting->is_enabled = true;
        $setting->enabled_at = Carbon::now()->subDays(1);
        $setting->save();

        return $setting;
    }

    /**
     * mockPostRequest replaces the current request instance with a simulated
     * POST request carrying the given data. This allows post() helper calls
     * inside controllers to see the posted values during tests.
     *
     * @param array $data POST data key-value pairs
     */
    protected function mockPostRequest(array $data): void
    {
        $request = Request::create('/test', 'POST', $data);
        app()->instance('request', $request);
        \Request::swap($request);
    }

    /**
     * makeMockUser builds a minimal mock Backend\Models\User with the given
     * id, avoiding any direct interaction with backend_users.
     */
    protected function makeMockUser(int $id, string $email = 'test@example.com'): \Backend\Models\User
    {
        $user        = new \Backend\Models\User();
        $user->id    = $id;
        $user->email = $email;

        return $user;
    }
}
