<?php namespace Albrightlabs\Mfa\Console;

use Illuminate\Console\Command;
use Symfony\Component\Console\Input\InputArgument;
use Backend\Models\User;
use System\Models\EventLog;
use Albrightlabs\Mfa\Classes\MfaService;

/**
 * ResetMfa clears a backend user's MFA from the command line, for when the
 * only administrator is locked out. Same reset as the superuser button.
 */
class ResetMfa extends Command
{
    /**
     * @var string name of the console command
     */
    protected $name = 'mfa:reset';

    /**
     * @var string description of the console command
     */
    protected $description = 'Reset MFA for a backend user (clears the secret and recovery codes, expires the grace period so setup is forced).';

    /**
     * handle executes the console command
     */
    public function handle()
    {
        $email = trim((string) $this->argument('email'));

        $user = User::whereRaw('LOWER(email) = ?', [mb_strtolower($email)])->first();

        if (!$user) {
            $this->error("No backend user found with the email {$email}.");

            return 1;
        }

        (new MfaService)->resetMfa($user);

        EventLog::add("MFA reset from the command line for user {$user->email}", 'info');

        $this->info("MFA reset for {$user->email}. They must set up MFA again on their next backend page.");

        return 0;
    }

    /**
     * getArguments get the console command arguments
     */
    protected function getArguments()
    {
        return [
            ['email', InputArgument::REQUIRED, 'The email address of the backend user.'],
        ];
    }
}
