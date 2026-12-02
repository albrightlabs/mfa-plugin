<?php namespace Albrightlabs\Mfa\Models;

use Model;

class Settings extends Model
{
    use \October\Rain\Database\Traits\Validation;

    public $implement = ['System.Behaviors.SettingsModel'];

    /**
     * @var array rules for validation
     */
    public $rules = [
        'grace_period_days' => 'integer|between:0,30',
    ];

    public $settingsCode = 'albrightlabs_mfa_plugin_settings';

    public $settingsFields = 'fields.yaml';
}
