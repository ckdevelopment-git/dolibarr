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
 */

/**
 * \file    scripts/install/appfactory-configure.php
 * \ingroup core
 * \brief   Apply a configuration to an installed Dolibarr from the command line (used by automated deployments)
 *
 * Usage: php scripts/install/appfactory-configure.php < configuration.json
 *
 * The configuration is read as JSON from STDIN so that secrets never appear in the process list:
 * {
 *   "constants": {"NAME": "value", ...},   Constants to set. null or "" removes the constant.
 *   "modules": ["modName", ...],           Modules to enable (with their dependencies). Enabled modules are left alone.
 *   "defaultGroup": "name",                User group to create if missing. Its id is stored in
 *                                          MAIN_AUTHENTICATION_OIDC_DEFAULT_GROUP unless that constant is given.
 *   "runAsLogin": "admin"                  Optional. Active administrator used as author. Default: first active administrator.
 * }
 *
 * A constant is written to the entity where it already exists (current entity first, then entity 0).
 * A new constant is written to entity 0, the entity used by the OpenID Connect setup page.
 *
 * The script is idempotent. It prints a JSON summary on STDOUT with the names of what was changed,
 * never the values of constants. Errors go to STDERR. Exit codes: 0 success, 1 invalid input, 2 failure.
 */

if (PHP_SAPI !== 'cli') {
	echo "Error: this script can only be run from the command line.\n";
	exit(1);
}

if (!defined('NOSESSION')) {
	define('NOSESSION', '1');
}
if (!defined('NOREQUIREHTML')) {
	define('NOREQUIREHTML', '1');
}

/**
 * Print an error on STDERR and stop.
 *
 * @param	string	$message	Message without secrets
 * @param	int		$code		Exit code
 * @return	void
 */
function appfactory_configure_fail($message, $code)
{
	fwrite(STDERR, 'Error: '.$message."\n");
	exit($code);
}

/**
 * Return whether an array decoded from JSON is a list (array_is_list() needs PHP 8.1).
 *
 * @param	array<mixed>	$array	Array to test
 * @return	bool					True if the keys are 0..n-1 in order
 */
function appfactory_configure_is_list($array)
{
	return array_keys($array) === range(0, count($array) - 1) || count($array) === 0;
}

$input = stream_get_contents(STDIN, 1048576 + 1);
if ($input === false || trim($input) === '') {
	appfactory_configure_fail('no JSON configuration received on STDIN.', 1);
}
if (strlen($input) > 1048576) {
	appfactory_configure_fail('the JSON configuration is larger than 1 MiB.', 1);
}

$configuration = json_decode($input, true);
unset($input);
if (!is_array($configuration) || (count($configuration) > 0 && appfactory_configure_is_list($configuration))) {
	appfactory_configure_fail('STDIN must contain a JSON object'.(json_last_error() !== JSON_ERROR_NONE ? ' ('.json_last_error_msg().')' : '').'.', 1);
}

$unknownkeys = array_diff(array_keys($configuration), array('constants', 'modules', 'defaultGroup', 'runAsLogin'));
if (count($unknownkeys) > 0) {
	appfactory_configure_fail('unknown key(s): '.implode(', ', $unknownkeys).'.', 1);
}

// Validate everything before touching the database
$constants = array();
if (array_key_exists('constants', $configuration)) {
	if (!is_array($configuration['constants']) || (count($configuration['constants']) > 0 && appfactory_configure_is_list($configuration['constants']))) {
		appfactory_configure_fail('"constants" must be a JSON object.', 1);
	}
	foreach ($configuration['constants'] as $name => $value) {
		$name = (string) $name;
		if (!preg_match('/^[A-Za-z][A-Za-z0-9_]{0,179}$/', $name)) {
			appfactory_configure_fail('invalid constant name "'.$name.'".', 1);
		}
		if (is_bool($value)) {
			$value = $value ? '1' : '0';
		} elseif (is_int($value) || is_float($value) || is_string($value)) {
			$value = (string) $value;
		} elseif ($value === null) {
			$value = '';
		} else {
			appfactory_configure_fail('constant "'.$name.'" must have a scalar value.', 1);
		}
		$constants[$name] = $value;
	}
}

$modules = array();
if (array_key_exists('modules', $configuration)) {
	if (!is_array($configuration['modules']) || !appfactory_configure_is_list($configuration['modules'])) {
		appfactory_configure_fail('"modules" must be a JSON array.', 1);
	}
	foreach ($configuration['modules'] as $module) {
		if (!is_string($module) || !preg_match('/^mod[A-Za-z0-9_]+$/', $module)) {
			appfactory_configure_fail('invalid module name (expected for example "modApi").', 1);
		}
		$modules[] = $module;
	}
}

$defaultgroup = '';
if (array_key_exists('defaultGroup', $configuration) && $configuration['defaultGroup'] !== null) {
	if (!is_string($configuration['defaultGroup']) || trim($configuration['defaultGroup']) === '' || strlen($configuration['defaultGroup']) > 180) {
		appfactory_configure_fail('"defaultGroup" must be a non-empty string of at most 180 characters.', 1);
	}
	$defaultgroup = trim($configuration['defaultGroup']);
}

$runaslogin = '';
if (array_key_exists('runAsLogin', $configuration) && $configuration['runAsLogin'] !== null) {
	if (!is_string($configuration['runAsLogin']) || trim($configuration['runAsLogin']) === '') {
		appfactory_configure_fail('"runAsLogin" must be a non-empty string.', 1);
	}
	$runaslogin = trim($configuration['runAsLogin']);
}
unset($configuration);


/*
 * Bootstrap Dolibarr
 */

require_once __DIR__.'/../../htdocs/master.inc.php';
require_once DOL_DOCUMENT_ROOT.'/core/lib/admin.lib.php';
require_once DOL_DOCUMENT_ROOT.'/user/class/user.class.php';
require_once DOL_DOCUMENT_ROOT.'/user/class/usergroup.class.php';

/**
 * @var Conf $conf
 * @var DoliDB $db
 * @var HookManager $hookmanager
 * @var Translate $langs
 * @var User $user
 */

$hookmanager->initHooks(array('cli'));

$summary = array(
	'constants' => array(),
	'modules' => array(),
	'defaultGroup' => null,
);

// Author of the changes: an active administrator
$sql = "SELECT rowid FROM ".MAIN_DB_PREFIX."user";
$sql .= " WHERE admin = 1 AND statut = 1 AND entity IN (0, ".((int) $conf->entity).")";
if ($runaslogin !== '') {
	$sql .= " AND login = '".$db->escape($runaslogin)."'";
}
$sql .= " ORDER BY rowid ASC";
$sql .= $db->plimit(1);
$resql = $db->query($sql);
$obj = $resql ? $db->fetch_object($resql) : null;
if (!$obj) {
	appfactory_configure_fail($runaslogin !== '' ? 'no active administrator with the given login.' : 'no active administrator found.', 2);
}
$user = new User($db);
if ($user->fetch((int) $obj->rowid) <= 0) {
	appfactory_configure_fail('could not load the administrator.', 2);
}
$user->loadRights();

/**
 * Return the entity a constant must be written to.
 *
 * @param	DoliDB	$db		Database handler
 * @param	Conf	$conf	Configuration
 * @param	string	$name	Constant name
 * @return	int				Entity
 */
function appfactory_configure_const_entity($db, $conf, $name)
{
	$sql = "SELECT entity FROM ".MAIN_DB_PREFIX."const";
	$sql .= " WHERE name = ".$db->encrypt($name);
	$sql .= " AND entity IN (0, ".((int) $conf->entity).")";
	$sql .= " ORDER BY entity DESC";
	$resql = $db->query($sql);
	if ($resql) {
		$obj = $db->fetch_object($resql);
		if ($obj) {
			return (int) $obj->entity;
		}
	}

	return 0;
}

$error = 0;

// Default group first, so its id can be stored as a constant
if ($defaultgroup !== '') {
	$group = new UserGroup($db);
	$sql = "SELECT rowid FROM ".MAIN_DB_PREFIX."usergroup";
	$sql .= " WHERE nom = '".$db->escape($defaultgroup)."'";
	$sql .= " AND entity IN (0, ".((int) $conf->entity).")";
	$sql .= " ORDER BY rowid ASC";
	$resql = $db->query($sql);
	$obj = $resql ? $db->fetch_object($resql) : null;
	if ($obj) {
		$summary['defaultGroup'] = array('id' => (int) $obj->rowid, 'created' => false);
	} else {
		$group->name = $defaultgroup;
		$group->entity = $conf->entity;
		$db->begin();
		$groupid = $group->create();
		if ($groupid > 0) {
			$db->commit();
			$summary['defaultGroup'] = array('id' => (int) $groupid, 'created' => true);
		} else {
			$db->rollback();
			fwrite(STDERR, "Error: could not create the default group.\n");
			$error++;
		}
	}

	if (is_array($summary['defaultGroup']) && !array_key_exists('MAIN_AUTHENTICATION_OIDC_DEFAULT_GROUP', $constants)) {
		$constants['MAIN_AUTHENTICATION_OIDC_DEFAULT_GROUP'] = (string) $summary['defaultGroup']['id'];
	}
}

// Constants
foreach ($constants as $name => $value) {
	$entity = appfactory_configure_const_entity($db, $conf, $name);
	$res = dolibarr_set_const($db, $name, $value, 'chaine', 0, '', $entity);
	if ($res > 0) {
		$summary['constants'][] = $name;
	} else {
		fwrite(STDERR, 'Error: could not set constant '.$name.".\n");
		$error++;
	}
}
unset($constants);

// Modules
foreach ($modules as $module) {
	$found = false;
	foreach (dolGetModulesDirs() as $dir) {
		if (file_exists($dir.$module.'.class.php')) {
			$found = true;
			break;
		}
	}
	if (!$found) {
		fwrite(STDERR, 'Error: module '.$module." not found.\n");
		$error++;
		continue;
	}

	$result = activateModule($module);
	if (!empty($result['errors'])) {
		fwrite(STDERR, 'Error: could not enable module '.$module.': '.dol_string_nohtmltag(implode('; ', $result['errors']))."\n");
		$error++;
	} else {
		$summary['modules'][] = $module;
	}
}

print json_encode($summary, JSON_UNESCAPED_SLASHES)."\n";

$db->close();

exit($error ? 2 : 0);
