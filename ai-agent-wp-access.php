<?php
/**
 * Plugin Name: AI-agent WP Access
 * Plugin URI: https://github.com/Asia-Dev-Team/AI-agent-WP-Access
 * Description: AI agent access to the site: a dedicated agent user whose application passwords work only with the door secret header, route allowlist, rate limit, DELETE confirmation and a journal. Required by AI-agent WP Landing Builder.
 * Version: 0.1.0
 * Requires at least: 7.0
 * Requires PHP: 8.5
 * Author: Asia Dev Team
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: ai-agent-wp-access
 * Domain Path: /languages
 *
 * Access for an AI agent: ordinary posts through the core REST API, plus the routes of AI-agent WP Landing Builder.
 * The agent is the user "ai-agent" with an application password, accepted only together with the agent door secret
 * (header X-AI-Agent-Door). Owner screen: Tools → "AI agent" (switch, tokens, journal).
 */

if (!defined('ABSPATH')) {
	exit;
}

const AI_AGENT_ACCESS_LOGIN = 'ai-agent';
const AI_AGENT_ACCESS_ROLE = 'ai-agent';
const AI_AGENT_ACCESS_CAP = 'ai_agent_access';
const AI_AGENT_ACCESS_ROLE_VERSION = '1';
const AI_AGENT_ACCESS_RATE_PER_MINUTE = 120;
const AI_AGENT_ACCESS_LOG_SIZE = 200;
const AI_AGENT_ACCESS_NS = 'ai-agent-access/v1';

/* Translations (languages/ai-agent-wp-access-ru_RU.l10n.php, WordPress 6.5+); before the role is created on init. */
add_action('init', function () {
	load_plugin_textdomain('ai-agent-wp-access', false, dirname(plugin_basename(__FILE__)) . '/languages');
}, 0);

/* ------------------------------------------------------------------ role and user */

function ai_agent_access_role_caps() {
	$caps = array(
		'read', 'upload_files',
		/* ordinary posts, categories, tags: editor rights without pages, users, plugins, settings, unfiltered HTML */
		'edit_posts', 'edit_others_posts', 'edit_published_posts', 'edit_private_posts', 'publish_posts',
		'read_private_posts', 'delete_posts', 'delete_others_posts', 'delete_published_posts', 'delete_private_posts',
		'manage_categories',
		AI_AGENT_ACCESS_CAP,
	);
	return array_fill_keys($caps, true);
}

add_action('init', function () {
	if (get_option('ai_agent_access_role_version') === AI_AGENT_ACCESS_ROLE_VERSION && get_role(AI_AGENT_ACCESS_ROLE)) {
		return;
	}
	remove_role(AI_AGENT_ACCESS_ROLE);
	add_role(AI_AGENT_ACCESS_ROLE, __('AI agent', 'ai-agent-wp-access'), ai_agent_access_role_caps());
	update_option('ai_agent_access_role_version', AI_AGENT_ACCESS_ROLE_VERSION, true);
}, 1);

function ai_agent_access_user_id() {
	$user = get_user_by('login', AI_AGENT_ACCESS_LOGIN);
	return $user ? (int) $user->ID : 0;
}

function ai_agent_access_is_agent_user($user) {
	if (is_numeric($user)) {
		$user = get_userdata((int) $user);
	}
	return $user instanceof WP_User && $user->user_login === AI_AGENT_ACCESS_LOGIN && in_array(AI_AGENT_ACCESS_ROLE, (array) $user->roles, true);
}

function ai_agent_access_current_is_agent() {
	return is_user_logged_in() && ai_agent_access_is_agent_user(wp_get_current_user());
}

/** Created from the owner screen; random password nobody knows, no password reset, no form login. */
function ai_agent_access_ensure_user() {
	$id = ai_agent_access_user_id();
	if ($id) {
		return $id;
	}
	$id = wp_insert_user(array(
		'user_login' => AI_AGENT_ACCESS_LOGIN,
		'user_pass' => wp_generate_password(64, true, true),
		'user_email' => 'ai-agent@' . wp_parse_url(home_url(), PHP_URL_HOST),
		'display_name' => __('AI agent', 'ai-agent-wp-access'),
		'nickname' => __('AI agent', 'ai-agent-wp-access'),
		'role' => AI_AGENT_ACCESS_ROLE,
	));
	return is_wp_error($id) ? 0 : (int) $id;
}

add_filter('wp_authenticate_user', function ($user) {
	if (ai_agent_access_is_agent_user($user)) {
		return new WP_Error('ai_agent_access_no_login', 'The AI agent account cannot log in with a password.');
	}
	return $user;
}, 99);

add_filter('allow_password_reset', function ($allow, $user_id) {
	return ai_agent_access_is_agent_user($user_id) ? false : $allow;
}, 10, 2);

/* A deactivated plugin no longer guards the agent's tokens with the door: they are deleted. */
register_deactivation_hook(__FILE__, function () {
	$agent = ai_agent_access_user_id();
	if ($agent) {
		WP_Application_Passwords::delete_all_application_passwords($agent);
	}
	ai_agent_access_log(__('owner: plugin deactivated, agent tokens deleted', 'ai-agent-wp-access'), 200);
});

/* ------------------------------------------------------------------ the door */

/**
 * The agent door: the agent (or a reverse proxy in front of the site) sends a secret in X-AI-Agent-Door;
 * only its SHA-256 is stored here (option ai_agent_access_door_hash).
 */
function ai_agent_access_through_door() {
	$hash = (string) get_option('ai_agent_access_door_hash', '');
	$value = isset($_SERVER['HTTP_X_AI_AGENT_DOOR']) ? (string) $_SERVER['HTTP_X_AI_AGENT_DOOR'] : '';
	return $hash !== '' && $value !== '' && hash_equals($hash, hash('sha256', $value));
}

function ai_agent_access_enabled() {
	return (bool) get_option('ai_agent_access_enabled', false);
}

/* The agent's application passwords work only through the door. Other users' application passwords are not touched. */
add_filter('wp_authenticate_application_password_errors', function ($error, $user) {
	if (!ai_agent_access_is_agent_user($user)) {
		return $error;
	}
	if (!ai_agent_access_through_door()) {
		$error->add('ai_agent_access_door', 'The AI agent token is accepted only through the agent door.');
	}
	return $error;
}, 10, 2);

/* ------------------------------------------------------------------ REST gate */

/** Routes the agent may use: [route regex, allowed methods]. Everything else answers 403. */
function ai_agent_access_allowed_routes() {
	return array(
		array('~^/' . preg_quote(AI_AGENT_ACCESS_NS, '~') . '(/.*)?$~', array('GET', 'POST', 'PUT', 'PATCH', 'DELETE')),
		// AI-agent WP Landing Builder (its routes check capability trl_manage themselves).
		array('~^/ai-landing/v1(/.*)?$~', array('GET', 'POST', 'PUT', 'PATCH', 'DELETE')),
		array('~^/wp/v2/posts(/\d+)?$~', array('GET', 'POST', 'PUT', 'PATCH', 'DELETE')),
		array('~^/wp/v2/categories(/\d+)?$~', array('GET', 'POST', 'PUT', 'PATCH', 'DELETE')),
		array('~^/wp/v2/tags(/\d+)?$~', array('GET', 'POST', 'PUT', 'PATCH', 'DELETE')),
		array('~^/wp/v2/media(/\d+)?$~', array('GET', 'POST', 'PUT', 'PATCH')),
		array('~^/wp/v2/users/me$~', array('GET')),
		array('~^/wp/v2/(types|taxonomies|statuses)(/[\w-]+)?$~', array('GET')),
	);
}

function ai_agent_access_route_allowed($route, $method) {
	foreach (ai_agent_access_allowed_routes() as $rule) {
		if (preg_match($rule[0], $route)) {
			return in_array($method, $rule[1], true);
		}
	}
	return false;
}

add_filter('rest_pre_dispatch', function ($result, $server, $request) {
	if ($result !== null || !ai_agent_access_current_is_agent()) {
		return $result;
	}
	$route = $request->get_route();
	$method = $request->get_method();
	if (!ai_agent_access_enabled()) {
		return new WP_Error('ai_agent_access_disabled', 'AI agent access is disabled in admin settings.', array('status' => 403));
	}
	if (!ai_agent_access_route_allowed($route, $method)) {
		return new WP_Error('ai_agent_access_route', 'This route is not available to the AI agent.', array('status' => 403));
	}
	$key = 'ai_agent_access_rate_' . gmdate('YmdHi');
	$count = (int) get_transient($key) + 1;
	set_transient($key, $count, 120);
	if ($count > AI_AGENT_ACCESS_RATE_PER_MINUTE) {
		return new WP_Error('ai_agent_access_rate', 'Too many requests: ' . AI_AGENT_ACCESS_RATE_PER_MINUTE . ' per minute.', array('status' => 429));
	}
	if ($method === 'DELETE') {
		$id = isset($request['id']) ? (string) $request['id'] : '';
		if ($id === '' && preg_match('~/(\d+)$~', $route, $m)) {
			$id = $m[1];
		}
		if ($id === '' || (string) $request->get_header('x_agent_confirm') !== $id) {
			return new WP_Error('ai_agent_access_confirm', 'DELETE needs the header X-Agent-Confirm equal to the id.', array('status' => 400));
		}
	}
	return $result;
}, 10, 3);

/* Journal: every agent write (method other than GET) with its answer code. */
add_filter('rest_post_dispatch', function ($response, $server, $request) {
	if (!ai_agent_access_current_is_agent() || in_array($request->get_method(), array('GET', 'HEAD', 'OPTIONS'), true)) {
		return $response;
	}
	$data = $response instanceof WP_REST_Response ? $response->get_data() : null;
	$id = is_array($data) && isset($data['id']) ? (int) $data['id'] : 0;
	$title = '';
	if (is_array($data) && isset($data['title'])) {
		$title = is_array($data['title']) ? (string) ($data['title']['raw'] ?? $data['title']['rendered'] ?? '') : (string) $data['title'];
	}
	ai_agent_access_log($request->get_method() . ' ' . $request->get_route(), $response->get_status(), $id, $title);
	return $response;
}, 10, 3);

function ai_agent_access_log($what, $status, $id = 0, $title = '') {
	$log = get_option('ai_agent_access_log', array());
	if (!is_array($log)) {
		$log = array();
	}
	array_unshift($log, array(
		't' => time(),
		'what' => $what,
		'status' => (int) $status,
		'id' => (int) $id,
		'title' => mb_substr(wp_strip_all_tags($title), 0, 120),
	));
	update_option('ai_agent_access_log', array_slice($log, 0, AI_AGENT_ACCESS_LOG_SIZE), false);
}

add_action('rest_api_init', function () {
	$can = function () {
		return current_user_can(AI_AGENT_ACCESS_CAP);
	};

	register_rest_route(AI_AGENT_ACCESS_NS, '/routes', array(
		'methods' => 'GET',
		'permission_callback' => $can,
		'callback' => function () {
			$rules = array();
			foreach (ai_agent_access_allowed_routes() as $r) {
				$rules[] = array('route' => $r[0], 'methods' => $r[1]);
			}
			return array(
				'user' => AI_AGENT_ACCESS_LOGIN,
				'enabled' => ai_agent_access_enabled(),
				'allowed' => $rules,
				'rules' => array(
					'DELETE needs header X-Agent-Confirm equal to the id',
					AI_AGENT_ACCESS_RATE_PER_MINUTE . ' requests per minute',
					'no unfiltered HTML: <script>, <iframe> and the like are removed from post text',
				),
			);
		},
	));
});

/* ------------------------------------------------------------------ owner screen: Tools → "AI agent" */

add_filter('wp_is_application_passwords_available_for_user', function ($available, $user) {
	return ai_agent_access_is_agent_user($user) ? true : $available;
}, 10, 2);

add_action('admin_menu', function () {
	add_management_page(__('AI agent', 'ai-agent-wp-access'), __('AI agent', 'ai-agent-wp-access'), 'manage_options', 'ai-agent-access', 'ai_agent_access_admin_page');
});

add_action('admin_post_ai_agent_access', function () {
	if (!current_user_can('manage_options')) {
		wp_die(esc_html__('No access.', 'ai-agent-wp-access'), 403);
	}
	check_admin_referer('ai_agent_access_admin');
	$do = isset($_POST['do']) ? sanitize_key($_POST['do']) : '';
	$me = get_current_user_id();
	if ($do === 'enable' || $do === 'disable') {
		update_option('ai_agent_access_enabled', $do === 'enable', false);
		ai_agent_access_log($do === 'enable' ? __('owner: access enabled', 'ai-agent-wp-access') : __('owner: access disabled', 'ai-agent-wp-access'), 200);
	} elseif ($do === 'issue') {
		$agent = ai_agent_access_ensure_user();
		if ($agent) {
			$created = WP_Application_Passwords::create_new_application_password($agent, array('name' => 'agent ' . wp_date('Y-m-d H:i')));
			if (!is_wp_error($created)) {
				set_transient('ai_agent_access_new_token_' . $me, $created[0], 120);
				/* translators: %s: token name */
				ai_agent_access_log(sprintf(__('owner: token issued %s', 'ai-agent-wp-access'), $created[1]['name']), 201);
			}
		}
	} elseif ($do === 'revoke') {
		$agent = ai_agent_access_user_id();
		$uuid = isset($_POST['uuid']) ? sanitize_text_field(wp_unslash($_POST['uuid'])) : '';
		if ($agent && $uuid) {
			WP_Application_Passwords::delete_application_password($agent, $uuid);
			ai_agent_access_log(__('owner: token revoked', 'ai-agent-wp-access'), 200);
		}
	}
	wp_safe_redirect(admin_url('tools.php?page=ai-agent-access'));
	exit;
});

function ai_agent_access_admin_button($do, $label, $extra = '', $class = 'button') {
	echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="display:inline">';
	wp_nonce_field('ai_agent_access_admin');
	echo '<input type="hidden" name="action" value="ai_agent_access"><input type="hidden" name="do" value="' . esc_attr($do) . '">' . $extra;
	echo '<button class="' . esc_attr($class) . '">' . esc_html($label) . '</button></form> ';
}

function ai_agent_access_admin_page() {
	if (!current_user_can('manage_options')) {
		return;
	}
	$me = get_current_user_id();
	$new_token = get_transient('ai_agent_access_new_token_' . $me);
	if ($new_token) {
		delete_transient('ai_agent_access_new_token_' . $me);
	}
	$agent = ai_agent_access_user_id();
	$enabled = ai_agent_access_enabled();
	$door = get_option('ai_agent_access_door_hash', '') !== '';
	echo '<div class="wrap"><h1>' . esc_html__('AI agent', 'ai-agent-wp-access') . '</h1>';
	/* translators: %s: header name */
	echo '<p>' . sprintf(esc_html__('The AI agent edits posts through the REST API with its token. The agent token is accepted only together with the agent door secret (header %s).', 'ai-agent-wp-access'), '<code>X-AI-Agent-Door</code>') . '</p>';

	echo '<h2>' . esc_html__('Access', 'ai-agent-wp-access') . '</h2><p>';
	/* translators: %s: enabled or disabled */
	echo sprintf(esc_html__('Now: %s', 'ai-agent-wp-access'), '<strong>' . ($enabled ? esc_html__('enabled', 'ai-agent-wp-access') : esc_html__('disabled', 'ai-agent-wp-access')) . '</strong>');
	echo ($door ? '' : esc_html__(' — the agent door is not set up (no ai_agent_access_door_hash)', 'ai-agent-wp-access')) . '</p><p>';
	ai_agent_access_admin_button($enabled ? 'disable' : 'enable', $enabled ? __('Disable access', 'ai-agent-wp-access') : __('Enable access', 'ai-agent-wp-access'), '', $enabled ? 'button' : 'button button-primary');
	echo '</p>';

	echo '<h2>' . esc_html__('Landing builder', 'ai-agent-wp-access') . '</h2>';
	if (defined('TRL_VERSION')) {
		/* translators: %s: plugin name and version */
		echo '<p>' . sprintf(esc_html__('Connected: %s.', 'ai-agent-wp-access'), '<strong>' . esc_html('AI-agent WP Landing Builder ' . constant('TRL_VERSION')) . '</strong>') . ' <a href="' . esc_url(admin_url('admin.php?page=trl-landings')) . '">' . esc_html__('Landings dashboard', 'ai-agent-wp-access') . '</a></p>';
	} else {
		/* translators: %s: REST namespace */
		echo '<p>' . sprintf(esc_html__('Not installed or inactive: the routes %s in the allowlist do not work.', 'ai-agent-wp-access'), '<code>ai-landing/v1</code>') . '</p>';
	}

	echo '<h2>' . esc_html__('Tokens', 'ai-agent-wp-access') . '</h2>';
	if ($new_token) {
		echo '<div class="notice notice-success" style="padding:12px"><p>' . esc_html__('New token (shown once):', 'ai-agent-wp-access') . '</p>';
		echo '<p><input type="text" readonly id="ai-agent-access-token" value="' . esc_attr(AI_AGENT_ACCESS_LOGIN . ':' . $new_token) . '" style="width:100%;font-family:monospace"></p>';
		echo '<p><button type="button" class="button button-primary" onclick="navigator.clipboard.writeText(document.getElementById(\'ai-agent-access-token\').value).then(function(){this.textContent=' . esc_attr(wp_json_encode(__('Copied', 'ai-agent-wp-access'))) . '}.bind(this))">' . esc_html__('Copy', 'ai-agent-wp-access') . '</button> ';
		echo esc_html__('Give it to your AI agent.', 'ai-agent-wp-access') . '</p></div>';
	}
	$tokens = $agent ? WP_Application_Passwords::get_user_application_passwords($agent) : array();
	if ($tokens) {
		echo '<table class="widefat striped" style="max-width:900px"><thead><tr><th>' . esc_html__('Name', 'ai-agent-wp-access') . '</th><th>' . esc_html__('Issued', 'ai-agent-wp-access') . '</th><th>' . esc_html__('Last request', 'ai-agent-wp-access') . '</th><th></th></tr></thead><tbody>';
		foreach ($tokens as $t) {
			echo '<tr><td>' . esc_html($t['name']) . '</td><td>' . esc_html(wp_date('Y-m-d H:i', $t['created'])) . '</td><td>'
				. ($t['last_used'] ? esc_html(wp_date('Y-m-d H:i', $t['last_used']) . ' · ' . $t['last_ip']) : '—') . '</td><td>';
			ai_agent_access_admin_button('revoke', __('Revoke', 'ai-agent-wp-access'), '<input type="hidden" name="uuid" value="' . esc_attr($t['uuid']) . '">', 'button button-link-delete');
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	} else {
		echo '<p>' . esc_html__('No tokens.', 'ai-agent-wp-access') . '</p>';
	}
	echo '<p>';
	ai_agent_access_admin_button('issue', __('Issue token', 'ai-agent-wp-access'));
	echo '</p>';

	$log = get_option('ai_agent_access_log', array());
	echo '<h2>' . esc_html__('Change journal', 'ai-agent-wp-access') . '</h2>';
	if (!$log) {
		echo '<p>' . esc_html__('Empty.', 'ai-agent-wp-access') . '</p>';
	} else {
		echo '<table class="widefat striped" style="max-width:1100px"><thead><tr><th>' . esc_html__('When', 'ai-agent-wp-access') . '</th><th>' . esc_html__('What', 'ai-agent-wp-access') . '</th><th>' . esc_html__('Answer', 'ai-agent-wp-access') . '</th><th>' . esc_html__('Post', 'ai-agent-wp-access') . '</th></tr></thead><tbody>';
		foreach (array_slice($log, 0, 100) as $row) {
			$link = $row['id'] ? get_edit_post_link($row['id']) : '';
			echo '<tr><td>' . esc_html(wp_date('Y-m-d H:i:s', $row['t'])) . '</td><td><code>' . esc_html($row['what']) . '</code></td><td>' . (int) $row['status'] . '</td><td>'
				. ($row['id'] ? ($link ? '<a href="' . esc_url($link) . '">' : '') . esc_html('#' . $row['id'] . ' ' . $row['title']) . ($link ? '</a>' : '') : '') . '</td></tr>';
		}
		echo '</tbody></table>';
	}
	echo '</div>';
}
