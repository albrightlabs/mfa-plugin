<?php namespace Albrightlabs\Mfa;

use Event;
use Flash;
use Session;
use Validator;
use BackendAuth;
use ApplicationException;
use ValidationException;
use System\Classes\PluginBase;
use System\Models\EventLog;
use Albrightlabs\Mfa\Classes\MfaGate;
use Albrightlabs\Mfa\Classes\MfaService;
use Albrightlabs\Mfa\Models\MfaSetting;

/**
 * Plugin Information File
 *
 * @link https://docs.octobercms.com/4.x/extend/system/plugins.html
 */
class Plugin extends PluginBase
{
    /**
     * pluginDetails about this plugin.
     */
    public function pluginDetails()
    {
        return [
            'name' => 'MFA',
            'description' => 'Multi-factor authentication for backend users.',
            'author' => 'Albright Labs LLC',
            'icon' => 'icon-lock'
        ];
    }

    /**
     * register method, called when the plugin is first registered.
     */
    public function register()
    {
        $this->registerConsoleCommand('albrightlabs.mfa.reset', \Albrightlabs\Mfa\Console\ResetMfa::class);
    }

    /**
     * boot method, called right before the request route.
     */
    public function boot()
    {
        // Session::regenerate(true) keeps session data, so a sign-in clears the verified
        // flag and any pending setup secret left by whoever used the session before.
        Event::listen('backend.user.login', function ($user) {
            MfaGate::clearVerified();
            MfaService::forgetSetupSecrets();
        });

        // Extend the backend Users form to add MFA management tab in myaccount context
        Event::listen('backend.form.extendFields', function ($widget) {
            if (!$widget->getController() instanceof \Backend\Controllers\Users) {
                return;
            }

            $context = $widget->getContext();

            if ($context === 'myaccount') {
                $widget->addTabFields([
                    'mfa_status' => [
                        'tab'  => 'MFA',
                        'type' => 'partial',
                        'path' => '$/albrightlabs/mfa/controllers/mfa/_mfa_status.htm',
                    ],
                ]);
                return;
            }

            // Show admin MFA controls on the update context for superusers viewing other users
            if ($context !== 'update') {
                return;
            }

            $currentUser = MfaGate::realUser();

            if (!$currentUser || !$currentUser->isSuperUser()) {
                return;
            }

            $targetUser = $widget->model;

            if (!$targetUser || $targetUser->id === $currentUser->id) {
                return;
            }

            $widget->addTabFields([
                'mfa_admin_controls' => [
                    'tab'  => 'MFA',
                    'type' => 'partial',
                    'path' => '$/albrightlabs/mfa/controllers/mfa/_mfa_admin_controls.htm',
                ],
            ]);
        });

        // Extend the backend user list to include a MFA status column
        Event::listen('backend.list.extendColumns', function ($widget) {
            if (!$widget->getController() instanceof \Backend\Controllers\Users) {
                return;
            }

            $widget->addColumns([
                'mfa_status_label' => [
                    'label'      => 'MFA Status',
                    'type'       => 'partial',
                    'path'       => '$/albrightlabs/mfa/controllers/mfa/_mfa_list_column.htm',
                    'sortable'   => false,
                    'searchable' => false,
                ],
            ]);
        });

        // Add AJAX handlers to the Backend Users controller for MFA management
        \Backend\Controllers\Users::extend(function ($controller) {
            $controller->addDynamicMethod('onResetMfa', function () use ($controller) {
                // Superusers only, judged by the real user while impersonating.
                $currentUser = MfaGate::realUser();

                if (!$currentUser || !$currentUser->isSuperUser()) {
                    throw new ApplicationException(__('Only superusers can reset MFA for other users.'));
                }

                $targetUserId = (int) post('user_id');

                if (!$targetUserId) {
                    throw new ApplicationException(__('No user specified.'));
                }

                if ($targetUserId === $currentUser->id) {
                    throw new ApplicationException(__('You cannot reset your own MFA via this interface.'));
                }

                $targetUser = \Backend\Models\User::find($targetUserId);

                if (!$targetUser) {
                    throw new ApplicationException(__('User not found.'));
                }

                $service = new MfaService;
                $service->resetMfa($targetUser);

                EventLog::add(
                    __('MFA reset by superuser :admin for user :user', [
                        'admin' => $currentUser->email,
                        'user'  => $targetUser->email,
                    ]),
                    'info'
                );

                Flash::success(__('MFA has been reset. The user must set up MFA again on their next page.'));

                return ['#mfa-admin-controls-container' => $controller->makePartial('$/albrightlabs/mfa/controllers/mfa/_mfa_admin_controls.htm', [
                    'formModel' => $targetUser,
                ])];
            });

            $controller->addDynamicMethod('myaccount_onEnableMfa', function () use ($controller) {
                $user = \Albrightlabs\Mfa\Plugin::profileUser();

                $rules = [
                    'code' => 'required|digits:6',
                ];

                $validation = Validator::make(post(), $rules, [], [
                    'code' => __('Verification Code'),
                ]);

                if ($validation->fails()) {
                    throw new ValidationException($validation);
                }

                $existing = MfaSetting::where('user_id', $user->id)->first();

                if ($existing && $existing->is_enabled) {
                    throw new ApplicationException(__('MFA is already enabled on your account.'));
                }

                $service = new MfaService;
                $secret  = $service->pendingSetupSecret(MfaService::PROFILE_SETUP_SESSION_KEY, $user);

                if (!$secret) {
                    throw new ApplicationException(__('Setup session has expired. Please refresh the page and try again.'));
                }
                $result  = $service->verifyCode($secret, post('code'), $user->id);

                if (!$result['success']) {
                    throw new ApplicationException($result['message']);
                }

                $service->enableMfa($user, $secret);
                $recoveryCodes = $service->pullIssuedRecoveryCodes();

                Session::forget(MfaService::PROFILE_SETUP_SESSION_KEY);
                MfaGate::markVerified($user);

                Flash::success(__('Two-factor authentication has been enabled.'));

                return ['#mfa-profile-container' => $controller->makePartial('$/albrightlabs/mfa/controllers/mfa/_mfa_status.htm', [
                    'recoveryCodes' => $recoveryCodes,
                ])];
            });

            $controller->addDynamicMethod('myaccount_onDisableMfa', function () use ($controller) {
                $user = \Albrightlabs\Mfa\Plugin::profileUser();

                $rules = [
                    'code' => 'required|digits:6',
                ];

                $validation = Validator::make(post(), $rules, [], [
                    'code' => __('Verification Code'),
                ]);

                if ($validation->fails()) {
                    throw new ValidationException($validation);
                }

                $setting = MfaSetting::where('user_id', $user->id)->first();

                if (!$setting || !$setting->is_enabled) {
                    throw new ApplicationException(__('MFA is not enabled on your account.'));
                }

                $service = new MfaService;
                $result  = $service->verifyCode($setting->secret, post('code'), $user->id);

                if (!$result['success']) {
                    throw new ApplicationException($result['message']);
                }

                $service->disableMfa($user);

                MfaGate::clearVerified();

                Flash::success(__('Two-factor authentication has been disabled.'));

                return ['#mfa-profile-container' => $controller->makePartial('$/albrightlabs/mfa/controllers/mfa/_mfa_status.htm')];
            });

            $controller->addDynamicMethod('myaccount_onRegenerateRecoveryCodes', function () use ($controller) {
                $user = \Albrightlabs\Mfa\Plugin::profileUser();

                $validation = Validator::make(post(), ['regenerate_code' => 'required|digits:6'], [], [
                    'regenerate_code' => __('Verification Code'),
                ]);

                if ($validation->fails()) {
                    throw new ValidationException($validation);
                }

                $service = new MfaService;
                $result  = $service->regenerateRecoveryCodes($user, post('regenerate_code'));

                if (!$result['success']) {
                    throw new ApplicationException($result['message']);
                }

                Flash::success(__('New recovery codes generated. Your old codes no longer work.'));

                return ['#mfa-profile-container' => $controller->makePartial('$/albrightlabs/mfa/controllers/mfa/_mfa_status.htm', [
                    'recoveryCodes' => $result['codes'],
                ])];
            });

            $controller->addDynamicMethod('myaccount_onGetMfaSetup', function () use ($controller) {
                $user = \Albrightlabs\Mfa\Plugin::profileUser();

                $existing = MfaSetting::where('user_id', $user->id)->first();

                if ($existing && $existing->is_enabled) {
                    throw new ApplicationException(__('MFA is already enabled on your account.'));
                }

                $service = new MfaService;

                $secret = $service->pendingSetupSecret(MfaService::PROFILE_SETUP_SESSION_KEY, $user);

                if (!$secret) {
                    $secret = $service->generateSecret();
                    $service->rememberSetupSecret(MfaService::PROFILE_SETUP_SESSION_KEY, $user, $secret);
                }

                $otpauthUri    = $service->getQrCodeUri($user, $secret);
                $qrCodeDataUri = $service->generateQrCodeDataUri($otpauthUri);
                $manualKey     = $service->getManualEntryKey($secret);

                return ['#mfa-setup-area' => $controller->makePartial('$/albrightlabs/mfa/controllers/mfa/_mfa_setup.htm', [
                    'qrCodeDataUri' => $qrCodeDataUri,
                    'manualKey'     => $manualKey,
                ])];
            });
        });

        // Enforce MFA verification on every backend page request. The high priority
        // puts this ahead of other beforeDisplay listeners that redirect, and the
        // event fires before AJAX handlers run, so a redirect here also stops them.
        Event::listen('backend.page.beforeDisplay', function ($controller, $action, $params) {
            if (in_array(get_class($controller), [
                \Albrightlabs\Mfa\Controllers\Mfa::class,
                \Backend\Controllers\Auth::class,
                \Backend\Controllers\AuthGates::class,
            ], true)) {
                return;
            }

            if (!MfaGate::passes()) {
                return MfaGate::redirect();
            }
        }, 100);
    }

    /**
     * profileUser returns the user whose My Account MFA is being managed. MFA is
     * never changed on behalf of an impersonated user.
     */
    public static function profileUser(): \Backend\Models\User
    {
        $user = BackendAuth::getUser();

        if (!$user) {
            throw new ApplicationException(__('You must be logged in.'));
        }

        if (BackendAuth::isImpersonator()) {
            throw new ApplicationException(__('MFA cannot be changed while impersonating another user.'));
        }

        return $user;
    }

    /**
     * registerPermissions used by the backend.
     */
    public function registerPermissions()
    {
        return [
            'albrightlabs.mfa.manage_settings' => [
                'tab'   => 'MFA',
                'label' => 'Manage MFA settings',
            ],
        ];
    }

    /**
     * registerSettings used by the backend.
     */
    public function registerSettings()
    {
        return [
            'mfasettings' => [
                'label'       => 'MFA Settings',
                'description' => 'Configure multi-factor authentication settings.',
                'category'    => 'MFA',
                'icon'        => 'icon-lock',
                'class'       => \Albrightlabs\Mfa\Models\Settings::class,
                'order'       => 500,
                'permissions' => ['albrightlabs.mfa.manage_settings'],
                'keywords'    => 'mfa multi-factor authentication settings'
            ]
        ];
    }
}
