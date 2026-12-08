<?php namespace Albrightlabs\Mfa\Controllers;

use Flash;
use Backend;
use Session;
use Validator;
use BackendAuth;
use Backend\Classes\Controller;
use Albrightlabs\Mfa\Classes\MfaGate;
use Albrightlabs\Mfa\Classes\MfaService;
use Albrightlabs\Mfa\Models\MfaSetting;
use Albrightlabs\Mfa\Models\Settings;
use ApplicationException;
use ValidationException;

/**
 * Mfa Backend Controller
 *
 * Handles TOTP verification and MFA setup for backend users.
 */
class Mfa extends Controller
{
    /**
     * @var array publicActions — all actions require backend authentication.
     * The user has already passed password login before reaching MFA pages.
     */
    protected $publicActions = [];

    /**
     * __construct the controller
     */
    public function __construct()
    {
        parent::__construct();

        $this->layout = 'auth';

        // The code and setup pages look like the sign-in page: the same body
        // class, so a theme or custom backend CSS that restyles the sign-in
        // page restyles these too. Settings > Multi-Factor Authentication,
        // on by default.
        if (static::matchesSigninStyle()) {
            $this->bodyClass = 'signin';
        }
    }

    /**
     * matchesSigninStyle is whether the MFA pages take the sign-in page's look
     */
    public static function matchesSigninStyle(): bool
    {
        return (bool) Settings::get('match_signin_style', true);
    }

    /**
     * registerDefaultVueComponents is required when overriding auth layout
     */
    public function registerDefaultVueComponents()
    {
    }

    /**
     * verify displays the TOTP code entry form
     */
    public function verify()
    {
        $user = MfaGate::realUser();

        if (!$user) {
            return Backend::redirect('backend/auth/signin');
        }

        $setting = MfaSetting::where('user_id', $user->id)->first();

        if (!$setting || !$setting->is_enabled || MfaGate::isVerified($user)) {
            return MfaGate::redirectToIntended();
        }
    }

    /**
     * verify_onSubmit processes the TOTP code submission
     */
    public function verify_onSubmit()
    {
        $user = MfaGate::realUser();

        if (!$user) {
            return Backend::redirect('backend/auth/signin');
        }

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
            throw new ApplicationException(__('MFA is not enabled for your account.'));
        }

        $service = new MfaService;
        $result  = $service->verifyCode($setting->secret, post('code'), $user->id);

        if (!$result['success']) {
            throw new ApplicationException($result['message']);
        }

        MfaGate::markVerified($user);

        // Back to the page the user was opening, not the dashboard.
        return MfaGate::redirectToIntended();
    }

    /**
     * verify_onRecover signs in with a single-use recovery code
     */
    public function verify_onRecover()
    {
        $user = MfaGate::realUser();

        if (!$user) {
            return Backend::redirect('backend/auth/signin');
        }

        $validation = Validator::make(post(), ['recovery_code' => 'required|string|max:32'], [], [
            'recovery_code' => __('Recovery Code'),
        ]);

        if ($validation->fails()) {
            throw new ValidationException($validation);
        }

        $setting = MfaSetting::where('user_id', $user->id)->first();

        if (!$setting || !$setting->is_enabled) {
            throw new ApplicationException(__('MFA is not enabled for your account.'));
        }

        $service = new MfaService;
        $result  = $service->verifyRecoveryCode($user, post('recovery_code'));

        if (!$result['success']) {
            throw new ApplicationException($result['message']);
        }

        MfaGate::markVerified($user);

        Flash::warning(__('Recovery code used. :count recovery codes left.', [
            'count' => $service->countRecoveryCodes($user),
        ]));

        return MfaGate::redirectToIntended();
    }

    /**
     * setup displays the MFA setup page with QR code and manual key
     */
    public function setup()
    {
        $user = MfaGate::realUser();

        if (!$user) {
            return Backend::redirect('backend/auth/signin');
        }

        $setting = MfaSetting::firstOrNew(['user_id' => $user->id]);

        if ($setting->is_enabled) {
            return MfaGate::redirectToIntended();
        }

        $service = new MfaService;

        $secret = $service->pendingSetupSecret(MfaService::SETUP_SESSION_KEY, $user);

        if (!$secret) {
            $secret = $service->generateSecret();
            $service->rememberSetupSecret(MfaService::SETUP_SESSION_KEY, $user, $secret);
        }

        $otpauthUri = $service->getQrCodeUri($user, $secret);
        $qrCodeDataUri = $service->generateQrCodeDataUri($otpauthUri);
        $manualKey = $service->getManualEntryKey($secret);

        $this->vars['qrCodeDataUri'] = $qrCodeDataUri;
        $this->vars['manualKey']     = $manualKey;
        $this->vars['otpauthUri']    = $otpauthUri;
    }

    /**
     * setup_onEnable verifies the initial TOTP code and enables MFA for the user
     */
    public function setup_onEnable()
    {
        $user = MfaGate::realUser();

        if (!$user) {
            return Backend::redirect('backend/auth/signin');
        }

        $rules = [
            'code' => 'required|digits:6',
        ];

        $validation = Validator::make(post(), $rules, [], [
            'code' => __('Verification Code'),
        ]);

        if ($validation->fails()) {
            throw new ValidationException($validation);
        }

        // A secret can never replace an enabled one: enabling is for users without MFA.
        $existing = MfaSetting::where('user_id', $user->id)->first();

        if ($existing && $existing->is_enabled) {
            throw new ApplicationException(__('MFA is already enabled for your account.'));
        }

        $service = new MfaService;
        $secret  = $service->pendingSetupSecret(MfaService::SETUP_SESSION_KEY, $user);

        if (!$secret) {
            throw new ApplicationException(__('Setup session has expired. Please refresh and try again.'));
        }
        $result  = $service->verifyCode($secret, post('code'), $user->id);

        if (!$result['success']) {
            throw new ApplicationException($result['message']);
        }

        $service->enableMfa($user, $secret);
        $recoveryCodes = $service->pullIssuedRecoveryCodes();

        Session::forget(MfaService::SETUP_SESSION_KEY);
        MfaGate::markVerified($user);

        Flash::success(__('MFA has been enabled successfully.'));

        // Shown once, here. The codes are never stored in plain text or sent again.
        return ['#mfa-setup-container' => $this->makePartial('mfa_recovery_codes', [
            'recoveryCodes' => $recoveryCodes,
            // Continue to the page the user was opening when setup was required.
            'continueUrl'   => MfaGate::pullIntended(),
        ])];
    }
}
