<?php
/* Copyright (C) 2026		Korff Media
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 * or see https://www.gnu.org/
 */

/**
 *      \file       test/phpunit/OpenIDConnectLibTest.php
 *		\ingroup    test
 *      \brief      PHPUnit test for PKCE support of the OpenID Connect library
 *		\remarks	To run this script as CLI:  phpunit filename.php
 */

global $conf,$user,$langs,$db;
//define('TEST_DB_FORCE_TYPE','mysql');	// This is to force using mysql driver
//require_once 'PHPUnit/Autoload.php';
require_once dirname(__FILE__).'/../../htdocs/master.inc.php';
require_once dirname(__FILE__).'/../../htdocs/core/lib/openid_connect.lib.php';
require_once dirname(__FILE__).'/CommonClassTest.class.php';

if (empty($user->id)) {
	print "Load permissions for admin user nb 1\n";
	$user->fetch(1);
	$user->loadRights();
}
$conf->global->MAIN_DISABLE_ALL_MAILS = 1;


/**
 * Class for PHPUnit tests
 *
 * @backupGlobals disabled
 * @backupStaticAttributes enabled
 * @remarks	backupGlobals must be disabled to have db,conf,user and lang not erased.
 */
class OpenIDConnectLibTest extends CommonClassTest
{
	/**
	 * Restore the global objects and the PKCE setting before each test
	 *
	 * @return	void
	 */
	protected function setUp(): void
	{
		parent::setUp();

		global $conf;
		unset($conf->global->MAIN_AUTHENTICATION_OIDC_PKCE);
	}

	/**
	 * Test base64url encoding without padding
	 *
	 * @return	void
	 */
	public function testBase64urlEncode()
	{
		$this->assertSame('', openid_connect_base64url_encode(''));
		$this->assertSame('Zg', openid_connect_base64url_encode('f'));
		$this->assertSame('Zm8', openid_connect_base64url_encode('fo'));
		$this->assertSame('Zm9v', openid_connect_base64url_encode('foo'));
		$this->assertSame('-___', openid_connect_base64url_encode("\xfb\xff\xff"));
	}

	/**
	 * Test the S256 code challenge against the example of RFC 7636 appendix B
	 *
	 * @return	void
	 */
	public function testPkceChallengeRfc7636Example()
	{
		$verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

		$this->assertSame('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', openid_connect_get_pkce_challenge($verifier));
	}

	/**
	 * Test the verifier derived from a state token
	 *
	 * @return	void
	 */
	public function testPkceVerifierFromState()
	{
		global $dolibarr_main_instance_unique_id;
		$savinstanceid = $dolibarr_main_instance_unique_id;
		$dolibarr_main_instance_unique_id = 'phpunit-instance-a';

		$state = openid_connect_get_state();
		$this->assertTrue(openid_connect_verify_state($state));

		$verifier = openid_connect_get_pkce_verifier($state);
		print __METHOD__." length=".strlen($verifier)."\n";

		// RFC 7636 section 4.1: 43 to 128 characters of [A-Za-z0-9-._~]
		$this->assertSame(43, strlen($verifier));
		$this->assertMatchesRegularExpression('/^[A-Za-z0-9\-._~]{43,128}$/', $verifier);
		$this->assertTrue(openid_connect_is_valid_pkce_verifier($verifier));

		// Stateless: the same state gives the same verifier
		$this->assertSame($verifier, openid_connect_get_pkce_verifier($state));

		// Another nonce gives another verifier
		$this->assertNotSame($verifier, openid_connect_get_pkce_verifier(openid_connect_get_state()));

		// The verifier depends on the nonce only, not on the signature part
		list($nonce) = explode('.', $state, 2);
		$this->assertSame($verifier, openid_connect_get_pkce_verifier($nonce.'.other'));

		// The verifier must not be derivable from the public state signature
		list(, $signature) = explode('.', $state, 2);
		$this->assertNotSame(openid_connect_base64url_encode((string) hex2bin($signature)), $verifier);
		$this->assertStringNotContainsString($verifier, $state);

		// Another instance gives another verifier for the same state
		$dolibarr_main_instance_unique_id = 'phpunit-instance-b';
		$this->assertNotSame($verifier, openid_connect_get_pkce_verifier($state));

		$dolibarr_main_instance_unique_id = $savinstanceid;
	}

	/**
	 * Test that a malformed state gives no verifier
	 *
	 * @return	void
	 */
	public function testPkceVerifierFromMalformedState()
	{
		$this->assertSame('', openid_connect_get_pkce_verifier(''));
		$this->assertSame('', openid_connect_get_pkce_verifier('nosignature'));
		$this->assertSame('', openid_connect_get_pkce_verifier('.signatureonly'));
	}

	/**
	 * Test the syntax check of a code verifier
	 *
	 * @return	void
	 */
	public function testIsValidPkceVerifier()
	{
		$this->assertFalse(openid_connect_is_valid_pkce_verifier(''));
		$this->assertFalse(openid_connect_is_valid_pkce_verifier(str_repeat('a', 42)));
		$this->assertTrue(openid_connect_is_valid_pkce_verifier(str_repeat('a', 43)));
		$this->assertTrue(openid_connect_is_valid_pkce_verifier(str_repeat('a', 128)));
		$this->assertFalse(openid_connect_is_valid_pkce_verifier(str_repeat('a', 129)));
		$this->assertTrue(openid_connect_is_valid_pkce_verifier(str_repeat('aZ09-._~', 6)));
		$this->assertFalse(openid_connect_is_valid_pkce_verifier(str_repeat('a', 42).'+'));
		$this->assertFalse(openid_connect_is_valid_pkce_verifier(str_repeat('a', 42).'/'));
		$this->assertFalse(openid_connect_is_valid_pkce_verifier(str_repeat('a', 42).'='));
		$this->assertFalse(openid_connect_is_valid_pkce_verifier(str_repeat('a', 42)."\n"));
	}

	/**
	 * Test the check of a verifier against a challenge
	 *
	 * @return	void
	 */
	public function testVerifyPkceChallenge()
	{
		$verifier = openid_connect_get_pkce_verifier(openid_connect_get_state());
		$challenge = openid_connect_get_pkce_challenge($verifier);

		$this->assertTrue(openid_connect_verify_pkce_challenge($verifier, $challenge));
		$this->assertFalse(openid_connect_verify_pkce_challenge($verifier, $challenge.'x'));
		$this->assertFalse(openid_connect_verify_pkce_challenge($verifier, $verifier));
		$this->assertFalse(openid_connect_verify_pkce_challenge(openid_connect_get_pkce_verifier(openid_connect_get_state()), $challenge));
		$this->assertFalse(openid_connect_verify_pkce_challenge('tooshort', openid_connect_get_pkce_challenge('tooshort')));
	}

	/**
	 * Test the PKCE parameters of the authorization URL and the setting MAIN_AUTHENTICATION_OIDC_PKCE
	 *
	 * @return	void
	 */
	public function testAuthorizationUrlParameters()
	{
		global $conf;

		// Enabled by default
		$this->assertTrue(openid_connect_pkce_enabled());

		$conf->global->MAIN_AUTHENTICATION_OIDC_AUTHORIZE_URL = 'https://idp.example.com/authorize';
		$conf->global->MAIN_AUTHENTICATION_OIDC_CLIENT_ID = 'phpunit-client';
		$conf->global->MAIN_AUTHENTICATION_OIDC_SCOPES = 'openid profile email';

		$url = openid_connect_get_url();
		print __METHOD__." url=".$url."\n";
		$query = array();
		parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

		$this->assertSame('code', $query['response_type']);
		$this->assertTrue(openid_connect_verify_state($query['state']));
		$this->assertSame('S256', $query['code_challenge_method']);
		$this->assertTrue(openid_connect_verify_pkce_challenge(openid_connect_get_pkce_verifier($query['state']), $query['code_challenge']));

		$state = openid_connect_get_state();
		$params = openid_connect_get_pkce_url_params($state);
		$this->assertSame('&code_challenge='.openid_connect_get_pkce_challenge(openid_connect_get_pkce_verifier($state)).'&code_challenge_method=S256', $params);
		$this->assertSame('', openid_connect_get_pkce_url_params('malformed'));

		// Disabled
		$conf->global->MAIN_AUTHENTICATION_OIDC_PKCE = '0';
		$this->assertFalse(openid_connect_pkce_enabled());
		$this->assertSame('', openid_connect_get_pkce_url_params($state));
		$url = openid_connect_get_url();
		$this->assertStringNotContainsString('code_challenge', $url);

		$conf->global->MAIN_AUTHENTICATION_OIDC_PKCE = '1';
		$this->assertTrue(openid_connect_pkce_enabled());

		unset($conf->global->MAIN_AUTHENTICATION_OIDC_AUTHORIZE_URL, $conf->global->MAIN_AUTHENTICATION_OIDC_CLIENT_ID, $conf->global->MAIN_AUTHENTICATION_OIDC_SCOPES);
	}
}
