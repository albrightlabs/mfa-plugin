<?php namespace Albrightlabs\Mfa\Tests\Unit\Plugin;

use Albrightlabs\Mfa\Tests\MfaPluginTestCase;
use Albrightlabs\Mfa\Models\Settings;
use System\Classes\PluginManager;

/**
 * PluginTest verifies plugin registration and scaffolding correctness.
 */
class PluginTest extends MfaPluginTestCase
{
    /**
     * testPluginDetailsReturnsRequiredKeys ensures pluginDetails() returns
     * all required keys for October CMS plugin registration.
     */
    public function testPluginDetailsReturnsRequiredKeys()
    {
        $plugin = $this->loadPlugin('Albrightlabs.Mfa');

        $details = $plugin->pluginDetails();

        $this->assertIsArray($details);
        $this->assertArrayHasKey('name', $details);
        $this->assertArrayHasKey('description', $details);
        $this->assertArrayHasKey('author', $details);
        $this->assertArrayHasKey('icon', $details);
    }

    /**
     * testPluginDetailsValues verifies the plugin metadata values.
     */
    public function testPluginDetailsValues()
    {
        $plugin = $this->loadPlugin('Albrightlabs.Mfa');

        $details = $plugin->pluginDetails();

        $this->assertEquals('MFA', $details['name']);
        $this->assertEquals('Albright Labs LLC', $details['author']);
        $this->assertEquals('icon-lock', $details['icon']);
        $this->assertNotEmpty($details['description']);
    }

    /**
     * testRegisterSettingsReturnsExpectedStructure verifies registerSettings()
     * returns the properly structured array for October CMS settings registration.
     */
    public function testRegisterSettingsReturnsExpectedStructure()
    {
        $plugin = $this->loadPlugin('Albrightlabs.Mfa');

        $settings = $plugin->registerSettings();

        $this->assertIsArray($settings);
        $this->assertArrayHasKey('mfasettings', $settings);

        $mfaSettings = $settings['mfasettings'];
        $this->assertArrayHasKey('label', $mfaSettings);
        $this->assertArrayHasKey('description', $mfaSettings);
        $this->assertArrayHasKey('category', $mfaSettings);
        $this->assertArrayHasKey('icon', $mfaSettings);
        $this->assertArrayHasKey('class', $mfaSettings);
        $this->assertArrayHasKey('order', $mfaSettings);
        $this->assertArrayHasKey('keywords', $mfaSettings);
    }

    /**
     * testRegisterSettingsPointsToSettingsModel verifies that the settings entry
     * references the correct Settings model class.
     */
    public function testRegisterSettingsPointsToSettingsModel()
    {
        $plugin = $this->loadPlugin('Albrightlabs.Mfa');

        $settings = $plugin->registerSettings();

        $this->assertEquals(
            \Albrightlabs\Mfa\Models\Settings::class,
            $settings['mfasettings']['class']
        );
    }

    /**
     * testRegisterSettingsIcon verifies the settings entry uses the lock icon.
     */
    public function testRegisterSettingsIcon()
    {
        $plugin = $this->loadPlugin('Albrightlabs.Mfa');

        $settings = $plugin->registerSettings();

        $this->assertEquals('icon-lock', $settings['mfasettings']['icon']);
    }

    /**
     * testRegisterSettingsKeywordsContainsMfa verifies MFA-related keywords
     * are present for discoverability in the backend settings search.
     */
    public function testRegisterSettingsKeywordsContainsMfa()
    {
        $plugin = $this->loadPlugin('Albrightlabs.Mfa');

        $settings = $plugin->registerSettings();

        $keywords = $settings['mfasettings']['keywords'];
        $this->assertStringContainsStringIgnoringCase('mfa', $keywords);
    }
}
