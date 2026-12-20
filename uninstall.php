<?php
/**
 * Removing the plugin: its options, the agent's application passwords and the role. The user "ai-agent" is kept,
 * so the posts it wrote stay.
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
	exit;
}

foreach (array('ai_agent_access_enabled', 'ai_agent_access_door_hash', 'ai_agent_access_log', 'ai_agent_access_role_version') as $option) {
	delete_option($option);
}

$agent = get_user_by('login', 'ai-agent');
if ($agent) {
	WP_Application_Passwords::delete_all_application_passwords((int) $agent->ID);
}

remove_role('ai-agent');
