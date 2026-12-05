---
title: Actions
description: The http and exec action types, the placeholders they support, and their guard rails.
sidebar:
  order: 2
---

Actions are defined in Coffer's configuration. Agents can run them through
[`POST /v1/use`](/reference/http-api/) but cannot change them.

## `http`

```json
{
  "type": "http",
  "method": "POST",
  "url": "https://api.example.com/v1/messages",
  "headers": {
    "Authorization": "Bearer {{value}}",
    "Content-Type": "application/json"
  },
  "body": "{\"text\":\"{{param.text}}\"}",
  "timeout": 30
}
```

Placeholders:

- `{{value}}` is the secret's `value` field.
- `{{username}}` is the secret's `username` field.
- `{{field.NAME}}` is any other field in the KV secret.
- `{{param.NAME}}` is supplied by the caller. It is allowed in the URL path, the
  query, and the body, but not in headers.

Rules:

- The origin is fixed. A parameter cannot redirect the request.
- Redirects are returned to the caller and are not followed.

## `exec`

```json
{
  "type": "exec",
  "command": ["/usr/bin/curl", "-sS", "-H", "Authorization: Bearer {{value}}", "https://api.example.com/me"],
  "timeout": 30
}
```

`exec` runs a fixed command with no shell. Parameters require `"allow_params": true`.

Prefer `http` actions, or pass the secret on `stdin`. A secret in `argv` is
visible to other processes running as the same local user.
