<?php namespace Albrightlabs\Mfa\Models;

use Model;

/**
 * MfaSetting Model
 *
 * @link https://docs.octobercms.com/3.x/extend/system/models.html
 */
class MfaSetting extends Model
{
    use \October\Rain\Database\Traits\Validation;
    use \October\Rain\Database\Traits\Encryptable;

    /**
     * @var string table name
     */
    public $table = 'albrightlabs_mfa_settings';

    /**
     * @var array rules for validation
     */
    public $rules = [];

    /**
     * @var array encryptable attributes
     */
    protected $encryptable = ['secret'];

    /**
     * @var array fillable attributes
     */
    public $fillable = [
        'user_id',
        'secret',
        'is_enabled',
        'enabled_at',
        'grace_period_expires_at',
        'recovery_codes',
    ];

    /**
     * @var array jsonable attributes (a JSON list of Hash::make hashes)
     */
    protected $jsonable = ['recovery_codes'];

    public $belongsTo = [
        'user' => \Backend\Models\User::class,
    ];

    /**
     * scopeWithActiveGracePeriod filters to records within grace period.
     */
    public function scopeWithActiveGracePeriod($query)
    {
        return $query->where('is_enabled', false)
            ->where('grace_period_expires_at', '>', now());
    }

    /**
     * scopeWithExpiredGracePeriod filters to records with expired grace period.
     */
    public function scopeWithExpiredGracePeriod($query)
    {
        return $query->where('is_enabled', false)
            ->where(function ($q) {
                $q->whereNull('grace_period_expires_at')
                  ->orWhere('grace_period_expires_at', '<=', now());
            });
    }
}
