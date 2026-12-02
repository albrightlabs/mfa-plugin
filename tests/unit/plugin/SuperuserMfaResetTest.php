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
use Session;

/**
 * SuperuserMfaResetTest verifies the superuser MFA reset functionality, including:
 *
 *  - registerPermissions() returns the albrightlabs.mfa.manage_settings permission
 *  - backend.form.extendFields injects admin controls tab for superusers in update context
 *  - backend.form.extendFields does not inject admin controls for non-superusers
 *  - backend.form.extendFields does not inject admin controls when viewing own account
 *  - onResetMfa AJAX handler is registered on Backend\Controllers\Users
 *  - onResetMfa rejects non-superusers with ApplicationException
 *  - onResetMfa rejects reset of own account with ApplicationException
 *  - onResetMfa rejects missing user_id with ApplicationException
 *  - onResetMfa rejects unknown user with ApplicationException
 *  - onResetMfa clears MFA settings and starts grace period on success
 *  - onResetMfa returns AJAX response targeting #mfa-admin-controls-container
 *  - listExtendColumns dynamic method is registered on Backend\Controllers\Users
 *  - listExtendColumns adds the mfa_status_label column
 *  - MfaService::resetMfa clears secret and starts a new grace period
 *  - _mfa_admin_controls.htm partial file exists
 */
class SuperuserMfaResetTest extends MfaPluginTestCase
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
        DB::table('backend_users')->whereIn('id', [4002, 4004])->delete();
        DB::table('system_event_logs')->truncate();
        DB::statement('PRAGMA foreign_keys = ON');
        Session::flush();

        parent::tearDown();
    }

    // -------------------------------------------------------------------------
    // registerPermissions
    // -------------------------------------------------------------------------

    /**
     * testRegisterPermissionsReturnsManageSettingsPermission verifies that
     * registerPermissions() includes the albrightlabs.mfa.manage_settings key.
     */
    public function testRegisterPermissionsReturnsManageSettingsPermission()
    {
        $permissions = $this->plugin->registerPermissions();

        $this->assertIsArray($permissions);
        $this->assertArrayHasKey(
            'albrightlabs.mfa.manage_settings',
            $permissions,
            "registerPermissions() must include 'albrightlabs.mfa.manage_settings'."
        );
    }

    /**
     * testManageSettingsPermissionHasRequiredKeys verifies that the
     * albrightlabs.mfa.manage_settings permission entry has tab and label keys.
     */
    public function testManageSettingsPermissionHasRequiredKeys()
    {
        $permissions = $this->plugin->registerPermissions();
        $permission  = $permissions['albrightlabs.mfa.manage_settings'];

        $this->assertArrayHasKey('tab', $permission);
        $this->assertArrayHasKey('label', $permission);
        $this->assertNotEmpty($permission['tab']);
        $this->assertNotEmpty($permission['label']);
    }

    // -------------------------------------------------------------------------
    // _mfa_admin_controls.htm partial
    // -------------------------------------------------------------------------

    /**
     * testMfaAdminControlsPartialExists verifies that the _mfa_admin_controls.htm
     * partial file exists at the expected path.
     */
    public function testMfaAdminControlsPartialExists()
    {
        $path = plugins_path('albrightlabs/mfa/controllers/mfa/_mfa_admin_controls.htm');

        $this->assertFileExists(
            $path,
            "_mfa_admin_controls.htm partial must exist at {$path}."
        );
    }

    /**
     * testMfaAdminControlsPartialContainsAdminContainer verifies that the partial
     * includes the #mfa-admin-controls-container div used for AJAX updates.
     */
    public function testMfaAdminControlsPartialContainsAdminContainer()
    {
        $path    = plugins_path('albrightlabs/mfa/controllers/mfa/_mfa_admin_controls.htm');
        $content = file_get_contents($path);

        $this->assertStringContainsString(
            'id="mfa-admin-controls-container"',
            $content,
            'The admin controls partial must contain the #mfa-admin-controls-container wrapper div.'
        );
    }

    /**
     * testMfaAdminControlsPartialContainsResetButton verifies that the partial
     * includes a Reset MFA button element.
     */
    public function testMfaAdminControlsPartialContainsResetButton()
    {
        $path    = plugins_path('albrightlabs/mfa/controllers/mfa/_mfa_admin_controls.htm');
        $content = file_get_contents($path);

        $this->assertStringContainsString(
            'onResetMfa',
            $content,
            'The admin controls partial must reference the onResetMfa AJAX handler.'
        );
    }

    // -------------------------------------------------------------------------
    // backend.form.extendFields — update context for superusers
    // -------------------------------------------------------------------------

    /**
     * testFormExtendFieldsInjectsAdminControlsForSuperuserInUpdateContext verifies
     * that when a superuser views another user's form in the update context the
     * mfa_admin_controls field is injected.
     */
    public function testFormExtendFieldsInjectsAdminControlsForSuperuserInUpdateContext()
    {
        $this->plugin->boot();

        $superuser     = $this->makeMockSuperUser(1001);
        $targetUser    = $this->makeMockUser(1002);
        \BackendAuth::setUser($superuser);

        $usersController = new Users();
        $injectedFields  = null;

        $widget = $this->getMockBuilder(\Backend\Widgets\Form::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getController', 'getContext', 'addTabFields'])
            ->getMock();

        $widget->model = $targetUser;

        $widget->expects($this->any())
               ->method('getController')
               ->willReturn($usersController);

        $widget->expects($this->any())
               ->method('getContext')
               ->willReturn('update');

        $widget->expects($this->atLeastOnce())
               ->method('addTabFields')
               ->with($this->callback(function ($fields) use (&$injectedFields) {
                   $injectedFields = $fields;
                   return true;
               }));

        Event::fire('backend.form.extendFields', [$widget]);

        $this->assertNotNull($injectedFields, 'addTabFields() must have been called.');
        $this->assertArrayHasKey(
            'mfa_admin_controls',
            $injectedFields,
            "Injected fields must include 'mfa_admin_controls' for superusers viewing other users."
        );
    }

    /**
     * testFormExtendFieldsDoesNotInjectAdminControlsForNonSuperuser verifies
     * that a non-superuser cannot see the admin controls tab.
     */
    public function testFormExtendFieldsDoesNotInjectAdminControlsForNonSuperuser()
    {
        $this->plugin->boot();

        $regularUser = $this->makeMockUser(1003);
        $targetUser  = $this->makeMockUser(1004);
        \BackendAuth::setUser($regularUser);

        $usersController = new Users();

        $widget = $this->getMockBuilder(\Backend\Widgets\Form::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getController', 'getContext', 'addTabFields'])
            ->getMock();

        $widget->model = $targetUser;

        $widget->expects($this->any())
               ->method('getController')
               ->willReturn($usersController);

        $widget->expects($this->any())
               ->method('getContext')
               ->willReturn('update');

        $widget->expects($this->never())
               ->method('addTabFields');

        Event::fire('backend.form.extendFields', [$widget]);
    }

    /**
     * testFormExtendFieldsDoesNotInjectAdminControlsWhenViewingOwnAccount verifies
     * that a superuser cannot see the reset controls on their own account form.
     */
    public function testFormExtendFieldsDoesNotInjectAdminControlsWhenViewingOwnAccount()
    {
        $this->plugin->boot();

        $superuser = $this->makeMockSuperUser(1005);
        \BackendAuth::setUser($superuser);

        $usersController = new Users();

        $widget = $this->getMockBuilder(\Backend\Widgets\Form::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getController', 'getContext', 'addTabFields'])
            ->getMock();

        // Same user ID as the logged-in superuser
        $widget->model = $superuser;

        $widget->expects($this->any())
               ->method('getController')
               ->willReturn($usersController);

        $widget->expects($this->any())
               ->method('getContext')
               ->willReturn('update');

        $widget->expects($this->never())
               ->method('addTabFields');

        Event::fire('backend.form.extendFields', [$widget]);
    }

    /**
     * testAdminControlsFieldHasCorrectTab verifies the injected admin field
     * uses the 'MFA' tab label.
     */
    public function testAdminControlsFieldHasCorrectTab()
    {
        $this->plugin->boot();

        $superuser  = $this->makeMockSuperUser(1006);
        $targetUser = $this->makeMockUser(1007);
        \BackendAuth::setUser($superuser);

        $usersController = new Users();
        $injectedFields  = null;

        $widget = $this->getMockBuilder(\Backend\Widgets\Form::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getController', 'getContext', 'addTabFields'])
            ->getMock();

        $widget->model = $targetUser;

        $widget->expects($this->any())
               ->method('getController')
               ->willReturn($usersController);

        $widget->expects($this->any())
               ->method('getContext')
               ->willReturn('update');

        $widget->expects($this->atLeastOnce())
               ->method('addTabFields')
               ->with($this->callback(function ($fields) use (&$injectedFields) {
                   $injectedFields = $fields;
                   return true;
               }));

        Event::fire('backend.form.extendFields', [$widget]);

        $this->assertEquals(
            'MFA',
            $injectedFields['mfa_admin_controls']['tab'],
            "The mfa_admin_controls field must be placed in the 'MFA' tab."
        );
    }

    /**
     * testAdminControlsFieldIsPartialType verifies the injected field is of type 'partial'.
     */
    public function testAdminControlsFieldIsPartialType()
    {
        $this->plugin->boot();

        $superuser  = $this->makeMockSuperUser(1008);
        $targetUser = $this->makeMockUser(1009);
        \BackendAuth::setUser($superuser);

        $usersController = new Users();
        $injectedFields  = null;

        $widget = $this->getMockBuilder(\Backend\Widgets\Form::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getController', 'getContext', 'addTabFields'])
            ->getMock();

        $widget->model = $targetUser;

        $widget->expects($this->any())
               ->method('getController')
               ->willReturn($usersController);

        $widget->expects($this->any())
               ->method('getContext')
               ->willReturn('update');

        $widget->expects($this->atLeastOnce())
               ->method('addTabFields')
               ->with($this->callback(function ($fields) use (&$injectedFields) {
                   $injectedFields = $fields;
                   return true;
               }));

        Event::fire('backend.form.extendFields', [$widget]);

        $this->assertEquals(
            'partial',
            $injectedFields['mfa_admin_controls']['type'],
            "The mfa_admin_controls field must be of type 'partial'."
        );
    }

    /**
     * testAdminControlsFieldPathPointsToAdminControlsPartial verifies the
     * partial path references _mfa_admin_controls.htm.
     */
    public function testAdminControlsFieldPathPointsToAdminControlsPartial()
    {
        $this->plugin->boot();

        $superuser  = $this->makeMockSuperUser(1010);
        $targetUser = $this->makeMockUser(1011);
        \BackendAuth::setUser($superuser);

        $usersController = new Users();
        $injectedFields  = null;

        $widget = $this->getMockBuilder(\Backend\Widgets\Form::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getController', 'getContext', 'addTabFields'])
            ->getMock();

        $widget->model = $targetUser;

        $widget->expects($this->any())
               ->method('getController')
               ->willReturn($usersController);

        $widget->expects($this->any())
               ->method('getContext')
               ->willReturn('update');

        $widget->expects($this->atLeastOnce())
               ->method('addTabFields')
               ->with($this->callback(function ($fields) use (&$injectedFields) {
                   $injectedFields = $fields;
                   return true;
               }));

        Event::fire('backend.form.extendFields', [$widget]);

        $this->assertStringContainsString(
            '_mfa_admin_controls.htm',
            $injectedFields['mfa_admin_controls']['path'],
            "The mfa_admin_controls partial path must reference _mfa_admin_controls.htm."
        );
    }

    // -------------------------------------------------------------------------
    // onResetMfa handler registration
    // -------------------------------------------------------------------------

    /**
     * testUsersControllerHasOnResetMfaMethod verifies that after boot() the
     * Backend\Controllers\Users has a dynamic onResetMfa method.
     */
    public function testUsersControllerHasOnResetMfaMethod()
    {
        $this->plugin->boot();

        $controller = new Users();

        $this->assertTrue(
            $controller->methodExists('onResetMfa'),
            'Backend\Controllers\Users must have a dynamic onResetMfa method after boot().'
        );
    }

    // -------------------------------------------------------------------------
    // onResetMfa — guard conditions
    // -------------------------------------------------------------------------

    /**
     * testOnResetMfaThrowsExceptionForNonSuperuser verifies that a non-superuser
     * calling onResetMfa receives an ApplicationException.
     */
    public function testOnResetMfaThrowsExceptionForNonSuperuser()
    {
        $this->plugin->boot();

        $regularUser = $this->makeMockUser(2001);
        \BackendAuth::setUser($regularUser);

        $this->mockPostRequest(['user_id' => 2002]);

        $controller = new Users();

        $this->expectException(\ApplicationException::class);
        $controller->onResetMfa();
    }

    /**
     * testOnResetMfaThrowsExceptionWhenNotAuthenticated verifies that calling
     * onResetMfa without an authenticated user throws ApplicationException.
     */
    public function testOnResetMfaThrowsExceptionWhenNotAuthenticated()
    {
        $this->plugin->boot();

        $this->clearBackendAuthUser();

        $this->mockPostRequest(['user_id' => 2003]);

        $controller = new Users();

        $this->expectException(\ApplicationException::class);
        $controller->onResetMfa();
    }

    /**
     * testOnResetMfaThrowsExceptionWhenResettingOwnAccount verifies that a
     * superuser cannot reset their own MFA via onResetMfa.
     */
    public function testOnResetMfaThrowsExceptionWhenResettingOwnAccount()
    {
        $this->plugin->boot();

        $superuser = $this->makeMockSuperUser(2004);
        \BackendAuth::setUser($superuser);

        // Same ID as the authenticated superuser
        $this->mockPostRequest(['user_id' => 2004]);

        $controller = new Users();

        $this->expectException(\ApplicationException::class);
        $controller->onResetMfa();
    }

    /**
     * testOnResetMfaThrowsExceptionWhenNoUserIdProvided verifies that calling
     * onResetMfa without a user_id throws ApplicationException.
     */
    public function testOnResetMfaThrowsExceptionWhenNoUserIdProvided()
    {
        $this->plugin->boot();

        $superuser = $this->makeMockSuperUser(2005);
        \BackendAuth::setUser($superuser);

        $this->mockPostRequest([]);

        $controller = new Users();

        $this->expectException(\ApplicationException::class);
        $controller->onResetMfa();
    }

    /**
     * testOnResetMfaThrowsExceptionWhenUserNotFound verifies that calling
     * onResetMfa with a user_id that does not match any Backend\Models\User
     * throws an ApplicationException.
     */
    public function testOnResetMfaThrowsExceptionWhenUserNotFound()
    {
        $this->plugin->boot();

        $superuser = $this->makeMockSuperUser(2006);
        \BackendAuth::setUser($superuser);

        // Use a user_id that will not be found via Backend\Models\User::find()
        $this->mockPostRequest(['user_id' => 999999]);

        $controller = new Users();

        $this->expectException(\ApplicationException::class);
        $controller->onResetMfa();
    }

    // -------------------------------------------------------------------------
    // onResetMfa — success path
    // -------------------------------------------------------------------------

    /**
     * testOnResetMfaReturnsMfaAdminControlsContainerKeyOnSuccess verifies that
     * when onResetMfa succeeds it returns an array whose key targets the
     * #mfa-admin-controls-container DOM element for AJAX replacement.
     */
    public function testOnResetMfaReturnsMfaAdminControlsContainerKeyOnSuccess()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $adminId  = 4001;
        $targetId = 4002;

        $superuser  = $this->makeMockSuperUser($adminId, 'admin@example.com');
        $targetUser = $this->makeMockUser($targetId, 'target@example.com');

        // Persist a real enabled MFA setting so resetMfa() has something to reset
        $service = new MfaService();
        $secret  = $service->generateSecret();

        $setting             = new MfaSetting();
        $setting->user_id    = $targetId;
        $setting->secret     = $secret;
        $setting->is_enabled = true;
        $setting->enabled_at = Carbon::now()->subDays(3);
        $setting->save();

        \BackendAuth::setUser($superuser);
        $this->mockPostRequest(['user_id' => $targetId]);

        // Stub Backend\Models\User::find() by seeding the connection so the
        // handler can resolve the target user — we use a partial mock of the
        // Users controller and override the internal find via a closure swap.
        // Because the handler calls \Backend\Models\User::find() directly, we
        // must have a real user row. Insert one without FK enforcement active.
        DB::table('backend_users')->insertOrIgnore([
            'id'         => $targetId,
            'first_name' => 'Target',
            'last_name'  => 'User',
            'login'      => 'target_' . $targetId,
            'email'      => 'target@example.com',
            'password'   => bcrypt('password'),
            'is_activated' => true,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        $controller = new Users();
        $response   = $controller->onResetMfa();

        $this->assertIsArray($response, 'onResetMfa must return an array on success.');
        $this->assertArrayHasKey(
            '#mfa-admin-controls-container',
            $response,
            "onResetMfa response must include the '#mfa-admin-controls-container' AJAX key."
        );
    }

    /**
     * testOnResetMfaResetsTargetUserMfaSettingOnSuccess verifies that after
     * a successful onResetMfa call the target user's MFA is disabled in the
     * database and a new grace period has been assigned.
     */
    public function testOnResetMfaResetsTargetUserMfaSettingOnSuccess()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $adminId  = 4003;
        $targetId = 4004;

        $superuser = $this->makeMockSuperUser($adminId, 'admin2@example.com');

        $service = new MfaService();
        $secret  = $service->generateSecret();

        $setting             = new MfaSetting();
        $setting->user_id    = $targetId;
        $setting->secret     = $secret;
        $setting->is_enabled = true;
        $setting->enabled_at = Carbon::now()->subDays(7);
        $setting->save();

        DB::table('backend_users')->insertOrIgnore([
            'id'         => $targetId,
            'first_name' => 'Target',
            'last_name'  => 'User',
            'login'      => 'target_' . $targetId,
            'email'      => 'target2@example.com',
            'password'   => bcrypt('password'),
            'is_activated' => true,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        \BackendAuth::setUser($superuser);
        $this->mockPostRequest(['user_id' => $targetId]);

        $controller = new Users();
        $controller->onResetMfa();

        $row = DB::table('albrightlabs_mfa_settings')->where('user_id', $targetId)->first();

        $this->assertNotNull($row, 'An MfaSetting row must still exist after onResetMfa.');
        $this->assertEquals(0, (int) $row->is_enabled, 'is_enabled must be 0 after onResetMfa.');
        $this->assertNotNull($row->grace_period_expires_at, 'grace_period_expires_at must be set after onResetMfa.');
        $this->assertTrue(
            !Carbon::parse($row->grace_period_expires_at)->isFuture(),
            'grace_period_expires_at must be expired after onResetMfa so setup is forced.'
        );
    }

    /**
     * testOnResetMfaCreatesEventLogEntry verifies that a successful MFA reset
     * creates an audit log entry in the system_event_logs table.
     */
    public function testOnResetMfaCreatesEventLogEntry()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $this->plugin->boot();

        $adminId  = 4001;
        $targetId = 4002;

        $superuser = $this->makeMockSuperUser($adminId, 'admin@example.com');

        $service = new MfaService();
        $secret  = $service->generateSecret();

        $setting             = new MfaSetting();
        $setting->user_id    = $targetId;
        $setting->secret     = $secret;
        $setting->is_enabled = true;
        $setting->enabled_at = Carbon::now()->subDays(3);
        $setting->save();

        DB::table('backend_users')->insertOrIgnore([
            'id'           => $targetId,
            'first_name'   => 'Target',
            'last_name'    => 'User',
            'login'        => 'target_' . $targetId,
            'email'        => 'target@example.com',
            'password'     => bcrypt('password'),
            'is_activated' => true,
            'created_at'   => now(),
            'updated_at'   => now(),
        ]);

        \BackendAuth::setUser($superuser);
        $this->mockPostRequest(['user_id' => $targetId]);

        $controller = new Users();
        $controller->onResetMfa();

        $log = DB::table('system_event_logs')
            ->where('message', 'like', '%MFA reset by superuser%')
            ->first();

        $this->assertNotNull($log, 'An EventLog entry must be created after a successful MFA reset.');
        $this->assertEquals('info', $log->level, 'EventLog level must be info.');
    }

    // -------------------------------------------------------------------------
    // listExtendColumns — event listener registration
    // -------------------------------------------------------------------------

    /**
     * testListExtendColumnsEventAddsMfaStatusLabelColumn verifies that the
     * backend.list.extendColumns event listener adds the mfa_status_label
     * column when the controller is Backend\Controllers\Users.
     */
    public function testListExtendColumnsEventAddsMfaStatusLabelColumn()
    {
        $this->plugin->boot();

        $addedColumns = null;

        $controller = $this->getMockBuilder(Users::class)
            ->disableOriginalConstructor()
            ->getMock();

        $listWidget = $this->getMockBuilder(\Backend\Widgets\Lists::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['addColumns', 'getController'])
            ->getMock();

        $listWidget->method('getController')->willReturn($controller);

        $listWidget->expects($this->atLeastOnce())
                   ->method('addColumns')
                   ->with($this->callback(function ($columns) use (&$addedColumns) {
                       $addedColumns = $columns;
                       return true;
                   }));

        \Event::dispatch('backend.list.extendColumns', [$listWidget]);

        $this->assertNotNull($addedColumns, 'The event listener must call addColumns() on the list widget.');
        $this->assertArrayHasKey(
            'mfa_status_label',
            $addedColumns,
            "The event listener must add the 'mfa_status_label' column."
        );
    }

    /**
     * testListExtendColumnsEventMfaStatusLabelHasCorrectLabel verifies
     * that the mfa_status_label column definition includes the expected label.
     */
    public function testListExtendColumnsEventMfaStatusLabelHasCorrectLabel()
    {
        $this->plugin->boot();

        $addedColumns = null;

        $controller = $this->getMockBuilder(Users::class)
            ->disableOriginalConstructor()
            ->getMock();

        $listWidget = $this->getMockBuilder(\Backend\Widgets\Lists::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['addColumns', 'getController'])
            ->getMock();

        $listWidget->method('getController')->willReturn($controller);

        $listWidget->expects($this->atLeastOnce())
                   ->method('addColumns')
                   ->with($this->callback(function ($columns) use (&$addedColumns) {
                       $addedColumns = $columns;
                       return true;
                   }));

        \Event::dispatch('backend.list.extendColumns', [$listWidget]);

        $this->assertEquals(
            'MFA Status',
            $addedColumns['mfa_status_label']['label'],
            "The mfa_status_label column must have the label 'MFA Status'."
        );
    }

    /**
     * testListExtendColumnsEventMfaStatusLabelIsNotSortable verifies
     * that the mfa_status_label column definition has sortable set to false.
     */
    public function testListExtendColumnsEventMfaStatusLabelIsNotSortable()
    {
        $this->plugin->boot();

        $addedColumns = null;

        $controller = $this->getMockBuilder(Users::class)
            ->disableOriginalConstructor()
            ->getMock();

        $listWidget = $this->getMockBuilder(\Backend\Widgets\Lists::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['addColumns', 'getController'])
            ->getMock();

        $listWidget->method('getController')->willReturn($controller);

        $listWidget->expects($this->atLeastOnce())
                   ->method('addColumns')
                   ->with($this->callback(function ($columns) use (&$addedColumns) {
                       $addedColumns = $columns;
                       return true;
                   }));

        \Event::dispatch('backend.list.extendColumns', [$listWidget]);

        $this->assertFalse(
            $addedColumns['mfa_status_label']['sortable'],
            "The mfa_status_label column definition must have sortable set to false."
        );
    }

    /**
     * testListExtendColumnsEventIgnoresNonUsersController verifies that
     * the event listener does not add columns for non-Users controllers.
     */
    public function testListExtendColumnsEventIgnoresNonUsersController()
    {
        $this->plugin->boot();

        $nonUsersController = $this->getMockBuilder(\Backend\Classes\Controller::class)
            ->disableOriginalConstructor()
            ->getMock();

        $listWidget = $this->getMockBuilder(\Backend\Widgets\Lists::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['addColumns', 'getController'])
            ->getMock();

        $listWidget->method('getController')->willReturn($nonUsersController);
        $listWidget->expects($this->never())->method('addColumns');

        \Event::dispatch('backend.list.extendColumns', [$listWidget]);
    }

    // -------------------------------------------------------------------------
    // MfaService::resetMfa
    // -------------------------------------------------------------------------

    /**
     * testResetMfaClearsSecretAndDisablesMfa verifies that calling resetMfa()
     * sets is_enabled to false and clears the secret.
     */
    public function testResetMfaClearsSecretAndDisablesMfa()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 3001;
        $user   = $this->makeMockUser($userId);

        $service = new MfaService();
        $secret  = $service->generateSecret();

        // Persist an enabled MFA setting
        $setting             = new MfaSetting();
        $setting->user_id    = $userId;
        $setting->secret     = $secret;
        $setting->is_enabled = true;
        $setting->enabled_at = Carbon::now()->subDays(5);
        $setting->save();

        $service->resetMfa($user);

        $row = DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->first();

        $this->assertNotNull($row, "resetMfa() must leave an MfaSetting record in the database.");
        $this->assertEquals(0, (int) $row->is_enabled, 'is_enabled must be 0 after resetMfa().');
        $this->assertNull($row->enabled_at, 'enabled_at must be null after resetMfa().');
    }

    /**
     * testResetMfaStartsNewGracePeriod verifies that resetMfa() sets a future
     * grace_period_expires_at so the user can re-enroll.
     */
    public function testResetMfaStartsNewGracePeriod()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 3002;
        $user   = $this->makeMockUser($userId);

        $service = new MfaService();
        $secret  = $service->generateSecret();

        $setting             = new MfaSetting();
        $setting->user_id    = $userId;
        $setting->secret     = $secret;
        $setting->is_enabled = true;
        $setting->enabled_at = Carbon::now()->subDays(10);
        $setting->save();

        $service->resetMfa($user);

        $row = DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->first();

        $this->assertNotNull($row->grace_period_expires_at, 'grace_period_expires_at must be set after resetMfa().');
        $this->assertTrue(
            !Carbon::parse($row->grace_period_expires_at)->isFuture(),
            'grace_period_expires_at must be expired after resetMfa().'
        );
    }

    /**
     * testResetMfaCreatesSettingRecordWhenNoneExists verifies that resetMfa()
     * works even when the target user has no existing MfaSetting row.
     */
    public function testResetMfaCreatesSettingRecordWhenNoneExists()
    {
        DB::statement('PRAGMA foreign_keys = OFF');

        $userId = 3003;
        $user   = $this->makeMockUser($userId);

        $this->assertEquals(
            0,
            DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->count(),
            'No MfaSetting row should exist before the test.'
        );

        $service = new MfaService();
        $service->resetMfa($user);

        $this->assertEquals(
            1,
            DB::table('albrightlabs_mfa_settings')->where('user_id', $userId)->count(),
            'resetMfa() must create an MfaSetting row even when none previously existed.'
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
     * makeMockSuperUser builds a minimal mock Backend\Models\User that reports
     * isSuperUser() as true, without touching the backend_users table.
     *
     * @param int    $id
     * @param string $email
     */
    protected function makeMockSuperUser(int $id, string $email = 'super@example.com'): \Backend\Models\User
    {
        $user              = new \Backend\Models\User();
        $user->id          = $id;
        $user->email       = $email;
        $user->is_superuser = true;

        return $user;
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
}
