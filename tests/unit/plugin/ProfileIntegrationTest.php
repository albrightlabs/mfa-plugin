<?php namespace Albrightlabs\Mfa\Tests\Unit\Plugin;

use Albrightlabs\Mfa\Classes\MfaService;
use Albrightlabs\Mfa\Models\MfaSetting;
use Albrightlabs\Mfa\Plugin;
use Albrightlabs\Mfa\Tests\MfaPluginTestCase;
use Backend\Controllers\Users;
use Carbon\Carbon;
use DB;
use Event;
use Illuminate\Http\Request;
use OTPHP\TOTP;
use Session;

/**
 * ProfileIntegrationTest verifies the MFA plugin's integration with the
 * backend user profile page (myaccount context), including:
 *
 *  - backend.form.extendFields listener registration and field injection
 *  - Dynamic AJAX handler registration on Backend\Controllers\Users
 *  - myaccount_onEnableMfa behaviour
 *  - myaccount_onDisableMfa behaviour
 *  - myaccount_onGetMfaSetup behaviour
 *  - Existence of the _mfa_status.htm and _mfa_setup.htm partials
 */
class ProfileIntegrationTest extends MfaPluginTestCase
{
    /**
     * @var Plugin plugin instance under test.
     */
    protected Plugin $plugin;

    /**
     * @var Request|null original request saved before each test.
     */
    protected ?Request $originalRequest = null;

    public function setUp(): void
    {
        parent::setUp();

        $this->plugin          = $this->loadPlugin('Albrightlabs.Mfa');
        $this->originalRequest = app('request');
    }

    public function tearDown(): void
    {
        if ($this->originalRequest !== null) {
            app()->instance('request', $this->originalRequest);
            \Request::swap($this->originalRequest);
        }

        DB::table('albrightlabs_mfa_settings')->truncate();
        DB::statement('PRAGMA foreign_keys = ON');
        Session::flush();

        parent::tearDown();
    }

    // -------------------------------------------------------------------------
    // Partial file existence
    // -------------------------------------------------------------------------

    /**
     * testMfaStatusPartialExists verifies that the _mfa_status.htm partial
     * file is present at the expected path within the plugin.
     */
    public function testMfaStatusPartialExists()
    {
        $path = plugins_path('albrightlabs/mfa/controllers/mfa/_mfa_status.htm');

        $this->assertFileExists(
            $path,
            "_mfa_status.htm partial must exist at {$path}."
        );
    }

    /**
     * testMfaSetupPartialExists verifies that the _mfa_setup.htm partial
     * file is present at the expected path within the plugin.
     */
    public function testMfaSetupPartialExists()
    {
        $path = plugins_path('albrightlabs/mfa/controllers/mfa/_mfa_setup.htm');

        $this->assertFileExists(
            $path,
            "_mfa_setup.htm partial must exist at {$path}."
        );
    }

    /**
     * testMfaStatusPartialContainsRequiredContainer verifies that the status
     * partial includes the #mfa-profile-container div element that AJAX
     * responses replace in the DOM.
     */
    public function testMfaStatusPartialContainsRequiredContainer()
    {
        $path    = plugins_path('albrightlabs/mfa/controllers/mfa/_mfa_status.htm');
        $content = file_get_contents($path);

        $this->assertStringContainsString(
            'id="mfa-profile-container"',
            $content,
            'The status partial must contain the #mfa-profile-container wrapper div.'
        );
    }

    /**
     * testMfaSetupPartialContainsVerificationInput verifies that the setup
     * partial includes the verification code input expected by the
     * myaccount_onEnableMfa handler.
     */
    public function testMfaSetupPartialContainsVerificationInput()
    {
        $path    = plugins_path('albrightlabs/mfa/controllers/mfa/_mfa_setup.htm');
        $content = file_get_contents($path);

        $this->assertStringContainsString(
            'name="code"',
            $content,
            'The setup partial must include a code input for TOTP verification.'
        );
    }

    // -------------------------------------------------------------------------
    // backend.form.extendFields — listener registration
    // -------------------------------------------------------------------------

    /**
     * testBootRegistersFormExtendFieldsListener verifies that Plugin::boot()
     * registers a listener for the backend.form.extendFields event.
     */
    public function testBootRegistersFormExtendFieldsListener()
    {
        $this->plugin->boot();

        $listeners = Event::getListeners('backend.form.extendFields');

        $this->assertNotEmpty(
            $listeners,
            "Plugin::boot() must register a listener for 'backend.form.extendFields'."
        );
    }

    /**
     * testFormExtendFieldsIgnoresNonUsersControllerContext verifies that the
     * listener does not inject fields when the widget controller is not
     * Backend\Controllers\Users.
     */
    public function testFormExtendFieldsIgnoresNonUsersControllerContext()
    {
        $this->plugin->boot();

        // Build a stub form widget backed by a non-Users controller
        $otherController = new \Albrightlabs\Mfa\Controllers\Mfa();

        $widget = $this->getMockBuilder(\Backend\Widgets\Form::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getController', 'getContext', 'addTabFields'])
            ->getMock();

        $widget->expects($this->any())
               ->method('getController')
               ->willReturn($otherController);

        $widget->expects($this->never())
               ->method('addTabFields');

        Event::fire('backend.form.extendFields', [$widget]);
    }

    /**
     * testFormExtendFieldsIgnoresNonMyaccountContext verifies that the listener
     * does not inject fields when the form context is not 'myaccount', even
     * when the controller is Backend\Controllers\Users.
     */
    public function testFormExtendFieldsIgnoresNonMyaccountContext()
    {
        $this->plugin->boot();

        $usersController = new Users();

        $widget = $this->getMockBuilder(\Backend\Widgets\Form::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getController', 'getContext', 'addTabFields'])
            ->getMock();

        $widget->expects($this->any())
               ->method('getController')
               ->willReturn($usersController);

        $widget->expects($this->any())
               ->method('getContext')
               ->willReturn('update'); // not 'myaccount'

        $widget->expects($this->never())
               ->method('addTabFields');

        Event::fire('backend.form.extendFields', [$widget]);
    }

    /**
     * testFormExtendFieldsInjectsMfaTabForMyaccountContext verifies that when
     * the form widget is for Backend\Controllers\Users in the myaccount context
     * the listener calls addTabFields() to inject the MFA tab.
     *
     * We use $this->atLeastOnce() because the plugin may already be booted
     * by the test framework prior to the explicit boot() call in each test,
     * meaning the listener can be registered (and fire) more than once.
     */
    public function testFormExtendFieldsInjectsMfaTabForMyaccountContext()
    {
        $this->plugin->boot();

        $usersController = new Users();

        $injectedFields = null;

        $widget = $this->getMockBuilder(\Backend\Widgets\Form::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getController', 'getContext', 'addTabFields'])
            ->getMock();

        $widget->expects($this->any())
               ->method('getController')
               ->willReturn($usersController);

        $widget->expects($this->any())
               ->method('getContext')
               ->willReturn('myaccount');

        $widget->expects($this->atLeastOnce())
               ->method('addTabFields')
               ->with($this->callback(function ($fields) use (&$injectedFields) {
                   $injectedFields = $fields;
                   return true;
               }));

        Event::fire('backend.form.extendFields', [$widget]);

        // The injected fields should exist and include 'mfa_status'
        $this->assertNotNull($injectedFields, 'addTabFields() must have been called with field definitions.');
        $this->assertArrayHasKey('mfa_status', $injectedFields, "Injected fields must include 'mfa_status'.");
    }

    /**
     * testFormExtendFieldsMfaStatusFieldHasCorrectTab verifies the injected
     * field uses the 'MFA' tab label.
     */
    public function testFormExtendFieldsMfaStatusFieldHasCorrectTab()
    {
        $this->plugin->boot();

        $usersController = new Users();

        $injectedFields = null;

        $widget = $this->getMockBuilder(\Backend\Widgets\Form::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getController', 'getContext', 'addTabFields'])
            ->getMock();

        $widget->expects($this->any())
               ->method('getController')
               ->willReturn($usersController);

        $widget->expects($this->any())
               ->method('getContext')
               ->willReturn('myaccount');

        $widget->expects($this->atLeastOnce())
               ->method('addTabFields')
               ->with($this->callback(function ($fields) use (&$injectedFields) {
                   $injectedFields = $fields;
                   return true;
               }));

        Event::fire('backend.form.extendFields', [$widget]);

        $this->assertEquals(
            'MFA',
            $injectedFields['mfa_status']['tab'],
            "The mfa_status field must be placed in the 'MFA' tab."
        );
    }

    /**
     * testFormExtendFieldsMfaStatusFieldIsPartialType verifies the injected
     * field is of type 'partial' so October CMS renders it with makePartial().
     */
    public function testFormExtendFieldsMfaStatusFieldIsPartialType()
    {
        $this->plugin->boot();

        $usersController = new Users();
        $injectedFields  = null;

        $widget = $this->getMockBuilder(\Backend\Widgets\Form::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getController', 'getContext', 'addTabFields'])
            ->getMock();

        $widget->expects($this->any())
               ->method('getController')
               ->willReturn($usersController);

        $widget->expects($this->any())
               ->method('getContext')
               ->willReturn('myaccount');

        $widget->expects($this->atLeastOnce())
               ->method('addTabFields')
               ->with($this->callback(function ($fields) use (&$injectedFields) {
                   $injectedFields = $fields;
                   return true;
               }));

        Event::fire('backend.form.extendFields', [$widget]);

        $this->assertEquals(
            'partial',
            $injectedFields['mfa_status']['type'],
            "The mfa_status field must be of type 'partial'."
        );
    }

    /**
     * testFormExtendFieldsMfaStatusFieldPathPointsToStatusPartial verifies
     * the partial path in the injected field points to the _mfa_status.htm file.
     */
    public function testFormExtendFieldsMfaStatusFieldPathPointsToStatusPartial()
    {
        $this->plugin->boot();

        $usersController = new Users();
        $injectedFields  = null;

        $widget = $this->getMockBuilder(\Backend\Widgets\Form::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getController', 'getContext', 'addTabFields'])
            ->getMock();

        $widget->expects($this->any())
               ->method('getController')
               ->willReturn($usersController);

        $widget->expects($this->any())
               ->method('getContext')
               ->willReturn('myaccount');

        $widget->expects($this->atLeastOnce())
               ->method('addTabFields')
               ->with($this->callback(function ($fields) use (&$injectedFields) {
                   $injectedFields = $fields;
                   return true;
               }));

        Event::fire('backend.form.extendFields', [$widget]);

        $this->assertStringContainsString(
            '_mfa_status.htm',
            $injectedFields['mfa_status']['path'],
            "The mfa_status partial path must reference _mfa_status.htm."
        );
    }

    // -------------------------------------------------------------------------
    // Dynamic AJAX handler registration
    // -------------------------------------------------------------------------

    /**
     * testUsersControllerHasMyaccountOnEnableMfaMethod verifies that the
     * Plugin::boot() extension adds myaccount_onEnableMfa to the Users controller.
     */
    public function testUsersControllerHasMyaccountOnEnableMfaMethod()
    {
        $this->plugin->boot();

        $controller = new Users();

        $this->assertTrue(
            $controller->methodExists('myaccount_onEnableMfa'),
            'Backend\Controllers\Users must have a dynamic myaccount_onEnableMfa method after boot().'
        );
    }

    /**
     * testUsersControllerHasMyaccountOnDisableMfaMethod verifies that the
     * Plugin::boot() extension adds myaccount_onDisableMfa to the Users controller.
     */
    public function testUsersControllerHasMyaccountOnDisableMfaMethod()
    {
        $this->plugin->boot();

        $controller = new Users();

        $this->assertTrue(
            $controller->methodExists('myaccount_onDisableMfa'),
            'Backend\Controllers\Users must have a dynamic myaccount_onDisableMfa method after boot().'
        );
    }

    /**
     * testUsersControllerHasMyaccountOnGetMfaSetupMethod verifies that the
     * Plugin::boot() extension adds myaccount_onGetMfaSetup to the Users controller.
     */
    public function testUsersControllerHasMyaccountOnGetMfaSetupMethod()
    {
        $this->plugin->boot();

        $controller = new Users();

        $this->assertTrue(
            $controller->methodExists('myaccount_onGetMfaSetup'),
            'Backend\Controllers\Users must have a dynamic myaccount_onGetMfaSetup method after boot().'
        );
    }

    // -------------------------------------------------------------------------
    // myaccount_onEnableMfa
    // -------------------------------------------------------------------------

    /**
     * testMyaccountOnEnableMfaThrowsExceptionWhenNotAuthenticated verifies that
     * calling myaccount_onEnableMfa without an authenticated user throws
     * ApplicationException.
     */
    public function testMyaccountOnEnableMfaThrowsExceptionWhenNotAuthenticated()
    {
        $this->plugin->boot();

        $this->clearBackendAuthUser();

        $controller = new Users();

        $this->expectException(\ApplicationException::class);
        $controller->myaccount_onEnableMfa();
    }

    /**
     * testMyaccountOnEnableMfaThrowsValidationExceptionForNonSixDigitCode
     * verifies that a code failing digits:6 validation raises ValidationException
     * before any TOTP logic is reached.
     */
    public function testMyaccountOnEnableMfaThrowsValidationExceptionForNonSixDigitCode()
    {
        $this->plugin->boot();

        $userId = 9001;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        $this->mockPostRequest(['code' => 'abc']);

        $controller = new Users();

        $this->expectException(\ValidationException::class);
        $controller->myaccount_onEnableMfa();
    }

    /**
     * testMyaccountOnEnableMfaThrowsExceptionWhenSetupSecretMissing verifies
     * that without mfa_profile_setup_secret in session an ApplicationException
     * is thrown asking the user to refresh.
     */
    public function testMyaccountOnEnableMfaThrowsExceptionWhenSetupSecretMissing()
    {
        $this->plugin->boot();

        $userId = 9002;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        Session::forget('mfa_profile_setup_secret');
        $this->mockPostRequest(['code' => '123456']);

        $controller = new Users();

        $this->expectException(\ApplicationException::class);
        $controller->myaccount_onEnableMfa();
    }

    /**
     * testMyaccountOnEnableMfaThrowsExceptionForInvalidCode verifies that an
     * invalid TOTP code results in an ApplicationException.
     */
    public function testMyaccountOnEnableMfaThrowsExceptionForInvalidCode()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 9003;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        $service = new MfaService();
        $secret  = $service->generateSecret();

        Session::put('mfa_profile_setup_secret', ['user_id' => $userId, 'secret' => $secret]);
        $this->mockPostRequest(['code' => '000000']);

        $controller = new Users();

        $this->expectException(\ApplicationException::class);
        $controller->myaccount_onEnableMfa();
    }

    /**
     * testMyaccountOnEnableMfaEnablesMfaInDatabaseOnSuccess verifies that
     * submitting a valid TOTP code with the setup secret in session persists
     * is_enabled=true in the albrightlabs_mfa_settings table.
     */
    public function testMyaccountOnEnableMfaEnablesMfaInDatabaseOnSuccess()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 9004;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        $service = new MfaService();
        $secret  = $service->generateSecret();
        $totp    = TOTP::createFromSecret($secret);
        $code    = $totp->now();

        Session::put('mfa_profile_setup_secret', ['user_id' => $userId, 'secret' => $secret]);
        $this->mockPostRequest(['code' => $code]);

        $controller = new Users();
        $controller->myaccount_onEnableMfa();

        $row = DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->first();

        $this->assertNotNull($row, "myaccount_onEnableMfa must create an MfaSetting row for user {$userId}.");
        $this->assertEquals(1, (int) $row->is_enabled, 'is_enabled must be 1 after successful enable.');
        $this->assertNotNull($row->enabled_at, 'enabled_at must be set after successful enable.');
    }

    /**
     * testMyaccountOnEnableMfaSetsSessionVerifiedFlagOnSuccess verifies that
     * after a successful enable the mfa_verified session flag is set to true.
     */
    public function testMyaccountOnEnableMfaSetsSessionVerifiedFlagOnSuccess()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 9005;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        $service = new MfaService();
        $secret  = $service->generateSecret();
        $totp    = TOTP::createFromSecret($secret);
        $code    = $totp->now();

        Session::put('mfa_profile_setup_secret', ['user_id' => $userId, 'secret' => $secret]);
        $this->mockPostRequest(['code' => $code]);

        $controller = new Users();
        $controller->myaccount_onEnableMfa();

        $this->assertSame(
            $userId,
            Session::get('mfa_verified_user_id'),
            'mfa_verified_user_id must be the user id after myaccount_onEnableMfa succeeds.'
        );
    }

    /**
     * testMyaccountOnEnableMfaClearsSetupSecretFromSessionOnSuccess verifies
     * that the mfa_profile_setup_secret session key is removed after successful
     * enable to prevent secret reuse.
     */
    public function testMyaccountOnEnableMfaClearsSetupSecretFromSessionOnSuccess()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 9006;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        $service = new MfaService();
        $secret  = $service->generateSecret();
        $totp    = TOTP::createFromSecret($secret);
        $code    = $totp->now();

        Session::put('mfa_profile_setup_secret', ['user_id' => $userId, 'secret' => $secret]);
        $this->mockPostRequest(['code' => $code]);

        $controller = new Users();
        $controller->myaccount_onEnableMfa();

        $this->assertNull(
            Session::get('mfa_profile_setup_secret'),
            'mfa_profile_setup_secret must be removed from session after successful enable.'
        );
    }

    /**
     * testMyaccountOnEnableMfaReturnsArrayWithMfaContainerKey verifies that
     * on success the handler returns an array whose key targets the
     * #mfa-profile-container DOM element.
     */
    public function testMyaccountOnEnableMfaReturnsArrayWithMfaContainerKey()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 9007;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        $service = new MfaService();
        $secret  = $service->generateSecret();
        $totp    = TOTP::createFromSecret($secret);
        $code    = $totp->now();

        Session::put('mfa_profile_setup_secret', ['user_id' => $userId, 'secret' => $secret]);
        $this->mockPostRequest(['code' => $code]);

        $controller = new Users();
        $response   = $controller->myaccount_onEnableMfa();

        $this->assertIsArray($response, 'myaccount_onEnableMfa must return an array on success.');
        $this->assertArrayHasKey(
            '#mfa-profile-container',
            $response,
            "Response must include the '#mfa-profile-container' key for AJAX partial update."
        );
    }

    // -------------------------------------------------------------------------
    // myaccount_onDisableMfa
    // -------------------------------------------------------------------------

    /**
     * testMyaccountOnDisableMfaThrowsExceptionWhenNotAuthenticated verifies
     * that calling the handler without an authenticated user throws
     * ApplicationException.
     */
    public function testMyaccountOnDisableMfaThrowsExceptionWhenNotAuthenticated()
    {
        $this->plugin->boot();

        $this->clearBackendAuthUser();

        $controller = new Users();

        $this->expectException(\ApplicationException::class);
        $controller->myaccount_onDisableMfa();
    }

    /**
     * testMyaccountOnDisableMfaThrowsValidationExceptionForNonSixDigitCode
     * verifies that a code failing validation raises ValidationException.
     */
    public function testMyaccountOnDisableMfaThrowsValidationExceptionForNonSixDigitCode()
    {
        $this->plugin->boot();

        $userId = 9010;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        $this->mockPostRequest(['code' => 'bad']);

        $controller = new Users();

        $this->expectException(\ValidationException::class);
        $controller->myaccount_onDisableMfa();
    }

    /**
     * testMyaccountOnDisableMfaThrowsExceptionWhenMfaNotEnabled verifies that
     * trying to disable MFA when it is not enabled throws ApplicationException.
     */
    public function testMyaccountOnDisableMfaThrowsExceptionWhenMfaNotEnabled()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 9011;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        // Insert a row with is_enabled=false
        DB::table('albrightlabs_mfa_settings')->insert([
            'user_id'                 => $userId,
            'secret'                  => null,
            'is_enabled'              => false,
            'enabled_at'              => null,
            'grace_period_expires_at' => Carbon::now()->addDays(7)->toDateTimeString(),
            'created_at'              => Carbon::now()->toDateTimeString(),
            'updated_at'              => Carbon::now()->toDateTimeString(),
        ]);

        $this->mockPostRequest(['code' => '123456']);

        $controller = new Users();

        $this->expectException(\ApplicationException::class);
        $controller->myaccount_onDisableMfa();
    }

    /**
     * testMyaccountOnDisableMfaThrowsExceptionForInvalidCode verifies that
     * submitting a wrong TOTP code when MFA is enabled raises ApplicationException.
     */
    public function testMyaccountOnDisableMfaThrowsExceptionForInvalidCode()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 9012;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        $service = new MfaService();
        $secret  = $service->generateSecret();
        $this->persistEnabledMfaSetting($userId, $secret);

        $this->mockPostRequest(['code' => '000000']);

        $controller = new Users();

        $this->expectException(\ApplicationException::class);
        $controller->myaccount_onDisableMfa();
    }

    /**
     * testMyaccountOnDisableMfaDisablesMfaInDatabaseOnSuccess verifies that
     * submitting a valid code when MFA is enabled sets is_enabled=false.
     */
    public function testMyaccountOnDisableMfaDisablesMfaInDatabaseOnSuccess()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 9013;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        $service = new MfaService();
        $secret  = $service->generateSecret();
        $totp    = TOTP::createFromSecret($secret);
        $code    = $totp->now();

        $this->persistEnabledMfaSetting($userId, $secret);

        Session::put('mfa_verified_user_id', $userId);
        $this->mockPostRequest(['code' => $code]);

        $controller = new Users();
        $controller->myaccount_onDisableMfa();

        $row = DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->first();

        $this->assertNotNull($row);
        $this->assertEquals(0, (int) $row->is_enabled, 'is_enabled must be 0 after myaccount_onDisableMfa succeeds.');
    }

    /**
     * testMyaccountOnDisableMfaClearsSessionVerifiedFlagOnSuccess verifies
     * that after disabling MFA the mfa_verified session flag is removed.
     */
    public function testMyaccountOnDisableMfaClearsSessionVerifiedFlagOnSuccess()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 9014;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        $service = new MfaService();
        $secret  = $service->generateSecret();
        $totp    = TOTP::createFromSecret($secret);
        $code    = $totp->now();

        $this->persistEnabledMfaSetting($userId, $secret);

        Session::put('mfa_verified_user_id', $userId);
        $this->mockPostRequest(['code' => $code]);

        $controller = new Users();
        $controller->myaccount_onDisableMfa();

        $this->assertNull(
            Session::get('mfa_verified_user_id'),
            'mfa_verified session flag must be cleared after myaccount_onDisableMfa succeeds.'
        );
    }

    /**
     * testMyaccountOnDisableMfaReturnsArrayWithMfaContainerKey verifies that
     * on success the handler returns an array whose key targets
     * #mfa-profile-container.
     */
    public function testMyaccountOnDisableMfaReturnsArrayWithMfaContainerKey()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $userId = 9015;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        $service = new MfaService();
        $secret  = $service->generateSecret();
        $totp    = TOTP::createFromSecret($secret);
        $code    = $totp->now();

        $this->persistEnabledMfaSetting($userId, $secret);

        Session::put('mfa_verified_user_id', $userId);
        $this->mockPostRequest(['code' => $code]);

        $controller = new Users();
        $response   = $controller->myaccount_onDisableMfa();

        $this->assertIsArray($response, 'myaccount_onDisableMfa must return an array on success.');
        $this->assertArrayHasKey(
            '#mfa-profile-container',
            $response,
            "Response must include the '#mfa-profile-container' key for AJAX partial update."
        );
    }

    // -------------------------------------------------------------------------
    // myaccount_onGetMfaSetup
    // -------------------------------------------------------------------------

    /**
     * testMyaccountOnGetMfaSetupThrowsExceptionWhenNotAuthenticated verifies
     * that calling the handler without an authenticated user throws
     * ApplicationException.
     */
    public function testMyaccountOnGetMfaSetupThrowsExceptionWhenNotAuthenticated()
    {
        $this->plugin->boot();

        $this->clearBackendAuthUser();

        $controller = new Users();

        $this->expectException(\ApplicationException::class);
        $controller->myaccount_onGetMfaSetup();
    }

    /**
     * testMyaccountOnGetMfaSetupStoresSecretInSession verifies that calling
     * the handler stores the generated TOTP secret in
     * the mfa_profile_setup_secret session key.
     */
    public function testMyaccountOnGetMfaSetupStoresSecretInSession()
    {
        $this->plugin->boot();

        $userId = 9020;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        Session::forget('mfa_profile_setup_secret');
        $this->mockPostRequest([]);

        $controller = new Users();
        $controller->myaccount_onGetMfaSetup();

        $secret = Session::get('mfa_profile_setup_secret');

        $this->assertNotEmpty(
            $secret,
            'myaccount_onGetMfaSetup must store the TOTP secret in mfa_profile_setup_secret session key.'
        );
    }

    /**
     * testMyaccountOnGetMfaSetupReusesExistingSessionSecret verifies that if
     * a setup secret is already in session the handler reuses it rather than
     * generating a new one, preserving the in-progress setup flow.
     */
    public function testMyaccountOnGetMfaSetupReusesExistingSessionSecret()
    {
        $this->plugin->boot();

        $userId = 9021;
        $user   = $this->makeMockUser($userId);
        \BackendAuth::setUser($user);

        $existingSecret = 'JBSWY3DPEHPK3PXP';
        Session::put('mfa_profile_setup_secret', ['user_id' => $userId, 'secret' => $existingSecret]);
        $this->mockPostRequest([]);

        $controller = new Users();
        $controller->myaccount_onGetMfaSetup();

        $this->assertEquals(
            ['user_id' => $userId, 'secret' => $existingSecret],
            Session::get('mfa_profile_setup_secret'),
            'Handler must reuse an existing mfa_profile_setup_secret rather than replacing it.'
        );
    }

    /**
     * testMyaccountOnGetMfaSetupReturnsNonEmptyString verifies that the
     * handler returns a non-empty string (the rendered setup partial HTML).
     */
    public function testMyaccountOnGetMfaSetupReturnsNonEmptyString()
    {
        $this->plugin->boot();

        $userId = 9022;
        $user   = $this->makeMockUser($userId, 'setuptest@example.com');
        \BackendAuth::setUser($user);

        Session::forget('mfa_profile_setup_secret');
        $this->mockPostRequest([]);

        $controller = new Users();
        $response   = $controller->myaccount_onGetMfaSetup();

        $this->assertIsArray($response, 'myaccount_onGetMfaSetup must return an array for AJAX partial update.');
        $this->assertArrayHasKey('#mfa-setup-area', $response, 'Response must contain #mfa-setup-area key.');
        $this->assertNotEmpty($response['#mfa-setup-area'], 'myaccount_onGetMfaSetup must return non-empty HTML.');
    }

    /**
     * testMyaccountOnGetMfaSetupReturnedHtmlContainsMfaSetupPanel verifies
     * that the HTML returned by the handler contains the expected setup panel
     * structure from _mfa_setup.htm.
     */
    public function testMyaccountOnGetMfaSetupReturnedHtmlContainsMfaSetupPanel()
    {
        $this->plugin->boot();

        $userId = 9023;
        $user   = $this->makeMockUser($userId, 'paneltest@example.com');
        \BackendAuth::setUser($user);

        Session::forget('mfa_profile_setup_secret');
        $this->mockPostRequest([]);

        $controller = new Users();
        $response   = $controller->myaccount_onGetMfaSetup();

        $this->assertIsArray($response, 'myaccount_onGetMfaSetup must return an array.');
        $html = $response['#mfa-setup-area'];

        $this->assertStringContainsString(
            'mfa-setup-btn',
            $html,
            'The returned HTML must contain the mfa-setup-btn CSS class from _mfa_setup.htm.'
        );
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * mockPostRequest replaces the current request with a simulated POST
     * request carrying the given data.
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
     * persistEnabledMfaSetting saves an enabled MfaSetting via Eloquent so
     * the secret is encrypted by the Encryptable trait.
     * FK enforcement must be disabled before calling this.
     *
     * @param int    $userId
     * @param string $secret raw TOTP secret
     */
    protected function persistEnabledMfaSetting(int $userId, string $secret): MfaSetting
    {
        $setting             = new MfaSetting();
        $setting->user_id    = $userId;
        $setting->secret     = $secret;
        $setting->is_enabled = true;
        $setting->enabled_at = Carbon::now()->subDays(1);
        $setting->save();

        return $setting;
    }

    /**
     * clearBackendAuthUser clears the currently authenticated backend user via
     * reflection to avoid the type restriction on BackendAuth::setUser().
     */
    protected function clearBackendAuthUser(): void
    {
        $manager    = \BackendAuth::getFacadeRoot();
        $reflection = new \ReflectionClass($manager);
        $property   = $reflection->getProperty('user');
        $property->setAccessible(true);
        $property->setValue($manager, null);

        if ($reflection->hasProperty('checkCache')) {
            $cacheProperty = $reflection->getProperty('checkCache');
            $cacheProperty->setAccessible(true);
            $cacheProperty->setValue($manager, null);
        }
    }

    /**
     * makeMockUser builds a minimal mock Backend\Models\User with the given
     * id, without touching the backend_users table.
     *
     * @param int    $id
     * @param string $email
     */
    protected function makeMockUser(int $id, string $email = 'test@example.com'): \Backend\Models\User
    {
        $user        = new \Backend\Models\User();
        $user->id    = $id;
        $user->email = $email;

        return $user;
    }
}
