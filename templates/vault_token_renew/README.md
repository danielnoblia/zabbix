# HashiCorp Vault token renew by HTTP

## Description

Zabbix template that keeps the monitoring token for HashiCorp Vault (and OpenBao) alive.

The official template *HashiCorp Vault by HTTP* needs a token in `{$VAULT.TOKEN}`. A normal token stops at its max TTL, which is 32 days (768h) by default, so it has to be replaced every few weeks. A *periodic* token has no end date as long as it is renewed within its period. This template renews it once a day with `POST /v1/auth/token/renew-self`.

## What is checked

| Trigger | Severity | Fires when |
|---|---|---|
| Monitoring token not renewed for `{$VAULT.TOKEN.RENEW.NODATA}` | Warning | renew-self has not succeeded for 3 days: the token has expired or been revoked (403), or Vault is sealed or unreachable. |
| Monitoring token lease is short after renewal | Warning | The lease after renewal is shorter than `{$VAULT.TOKEN.RENEW.MIN_TTL}` (7 days). The token is not periodic and will stop at its max TTL. |

Item:

* `vault.token.renew_self`: the lease duration in seconds after renewal (`auth.lease_duration`). For a periodic token this is the period.

The renew-self response contains the token itself. Preprocessing reduces it to the lease duration before it is stored, so the token never ends up in the history.

## Setup

1. Create a periodic, orphan token with the monitoring policy:

   ```
   vault token create -orphan -policy=zabbix -period=768h -display-name=zabbix
   ```

   For OpenBao, use `bao token create` with the same flags. `-orphan` keeps the token alive when the token that created it is revoked. Renewing is allowed by the `default` policy, so the monitoring policy needs nothing extra.

2. Put the token in `{$VAULT.TOKEN}`, where the official template gets it from.
3. Import `template/zbx_template_vault_token_renew.yaml`.
4. Link it to the same hosts as *HashiCorp Vault by HTTP*. Link it to the hosts, not into the official template: a new version of the official template replaces it on import.

In a Raft cluster the token is replicated, so one token is enough for all nodes. Each node renews it, which does no harm.

## Macros

The template uses `{$VAULT.HOST}`, `{$VAULT.API.SCHEME}`, `{$VAULT.API.PORT}` and `{$VAULT.TOKEN}` from the official template or the host. It does not define them itself.

| Macro | Default | Description |
|---|---|---|
| `{$VAULT.TOKEN.RENEW.NODATA}` | `3d` | Alert when the token has not been renewed for this long |
| `{$VAULT.TOKEN.RENEW.MIN_TTL}` | `604800` | Alert when the lease after renewal is shorter than this (seconds, 7 days) |
