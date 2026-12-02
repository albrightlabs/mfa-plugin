<?php

/**
 * MFA plugin backend routes.
 *
 * Backend routing for the MFA controller is handled automatically by
 * October CMS via the BackendController wildcard route using the pattern:
 *   {backend_uri}/albrightlabs/mfa/mfa/verify
 *   {backend_uri}/albrightlabs/mfa/mfa/setup
 *
 * These pages are enforced via the backend.page.beforeDisplay event
 * listener registered in Plugin::boot().
 */
