# AI-agent WP Access

A WordPress plugin that gives an AI agent controlled access to the site's REST API. The agent is a dedicated user, `ai-agent`, whose application passwords work only together with a secret door header. Agent requests are limited to an allowlist of routes and a rate limit, DELETE needs a confirmation header, and every agent write goes to a journal.

It is required by [AI-agent WP Landing Builder](https://github.com/Asia-Dev-Team/AI-agent-WP-Landing-Builder): the builder's routes (`ai-landing/v1`) are in the allowlist, and the builder is managed by the agent through this plugin.

## Requirements

- WordPress 7.0+
- PHP 8.5+
- HTTPS (application passwords are sent with Basic authentication)

## Installation

Copy the plugin folder to `wp-content/plugins/ai-agent-wp-access` (or upload the zip in Plugins → Add New) and activate it.

## Setup

1. **Door secret.** Generate a long random string; store its SHA-256 in the option `ai_agent_access_door_hash`:

   ```sh
   SECRET=$(openssl rand -hex 32)
   wp option update ai_agent_access_door_hash "$(printf %s "$SECRET" | sha256sum | cut -d' ' -f1)"
   ```

   The agent, or your reverse proxy in front of the site, sends the secret itself in the header `X-AI-Agent-Door`. Without a matching header the agent's application passwords are rejected; other users' application passwords are not affected.

2. **Tools → AI agent.** Enable access and issue a token: the screen creates the user `ai-agent` (if missing) and an application password, shown once as `ai-agent:<password>`. Give it to your AI agent. Tokens can be revoked on the same screen.

## Example request

```sh
curl https://example.com/wp-json/ai-agent-access/v1/routes \
  -u 'ai-agent:xxxx xxxx xxxx xxxx xxxx xxxx' \
  -H "X-AI-Agent-Door: $SECRET"
```

`GET /wp-json/ai-agent-access/v1/routes` returns the allowlist and the rules.

## What the agent may do

The agent user cannot log in with a password or reset it. Its role has editor rights for posts, categories, tags and media, without pages, users, plugins, settings or unfiltered HTML. Routes allowed to the agent (everything else answers 403):

| Route | Methods |
|---|---|
| `ai-agent-access/v1/*` | GET, POST, PUT, PATCH, DELETE |
| `ai-landing/v1/*` (AI-agent WP Landing Builder) | GET, POST, PUT, PATCH, DELETE |
| `wp/v2/posts`, `wp/v2/categories`, `wp/v2/tags` (and `/{id}`) | GET, POST, PUT, PATCH, DELETE |
| `wp/v2/media` (and `/{id}`) | GET, POST, PUT, PATCH |
| `wp/v2/users/me` | GET |
| `wp/v2/types`, `wp/v2/taxonomies`, `wp/v2/statuses` | GET |

- **Rate limit:** 120 agent requests per minute.
- **DELETE** needs the header `X-Agent-Confirm` equal to the id being deleted.
- **Journal:** every agent request other than GET/HEAD/OPTIONS is recorded with its answer code (last 200 entries; the screen shows 100), together with the owner's actions on the screen.

## Error codes

| Code | HTTP | When |
|---|---|---|
| `ai_agent_access_no_login` | — | Password login attempt with the agent account |
| `ai_agent_access_door` | 401 | Agent token without a valid `X-AI-Agent-Door` header |
| `ai_agent_access_disabled` | 403 | Access is disabled on the Tools → AI agent screen |
| `ai_agent_access_route` | 403 | Route or method not in the allowlist |
| `ai_agent_access_rate` | 429 | More than 120 requests per minute |
| `ai_agent_access_confirm` | 400 | DELETE without a matching `X-Agent-Confirm` header |

## Deactivation and removal

Deactivating the plugin deletes all of the agent's application passwords (so they cannot be used without the door) and records this in the journal. Deleting the plugin removes its options, the agent's application passwords and the `ai-agent` role; the `ai-agent` user is kept, so its posts stay.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
