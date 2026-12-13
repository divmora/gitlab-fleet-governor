# Real-Time Webhook Receiver

Scheduled runs find drift minutes or hours after it happens. The webhook receiver closes that gap: GitLab tells the governor when a project is created, transferred or renamed, when a member is added to a project or group, or when a group is created, and the governor reconciles that project or group with your policy within seconds.

It needs an **Enterprise** licence (feature `runtime.webhook_receiver`). The licence is checked when the receiver starts and before every run, whether or not the policy is in dry-run mode.

It runs in two ways:

- **`gitlab-fleet-governor serve`**: a long-running HTTP server (Kubernetes, a VM, a container). The Helm chart deploys it with `webhook.enabled=true`.
- **AWS Lambda behind API Gateway**: the existing Lambda function handles GitLab events on its API Gateway route. See [Lambda](#aws-lambda-api-gateway).

## How it works

1. GitLab POSTs an event to `/hooks/gitlab` with the secret token in `X-Gitlab-Token`. The receiver compares it with its own secret in constant time and rejects anything else with `401`.
2. The receiver reads the project or group from the event and answers `202 Accepted` straight away, so GitLab never waits on a run.
3. Events that arrive close together are batched: a run starts once no new event has arrived for `--debounce` (5 s), and at most `--max-delay` (60 s) after the first one. Only one run per GitLab instance is in progress at a time; events that arrive during a run go into the next batch.
4. The run reloads the policy, discovers the fleet as usual (so the policy's targets and licence limits still apply), and then reconciles **only** the projects and groups the events named. A project the policy does not target is never touched. Dry-run is honoured.
5. Notifications are sent as for `run`, with the triggering events in the headline.

Repeated deliveries (GitLab retries, or **Resend request** on the hook's *Recent events* page) are recognised by their `Idempotency-Key` / `X-Gitlab-Event-UUID` header and run once.

If a burst names more than `--max-scope` (500) distinct projects and groups, the batch becomes one full-fleet run instead.

## Events

| Event | Sent by | Reconciles |
|---|---|---|
| `project_create`, `project_rename`, `project_transfer`, `project_update` | System hook; group webhook (project events) | The project |
| `user_add_to_team`, `user_update_for_team`, `user_remove_from_team` | System hook | The project |
| `push` (branch creation only) | System hook; project webhook (push events) | The project |
| `group_create`, `group_rename` | System hook | The group and its projects |
| `subgroup_create` | Group webhook (subgroup events) | The subgroup and its projects |
| `user_add_to_group`, `user_update_for_group`, `user_remove_from_group` | System hook; group webhook (member events) | The group and its projects |

Other events (deletions, merge requests, pushes to existing branches, tag pushes, pipelines...) get `200` with `"status": "ignored"`. Limit the events the receiver acts on with `--events project_create,project_transfer` (or `webhook.events` in the chart).

Changes the governor makes can themselves send events (for example `project_update`). The follow-up run finds nothing left to change, so this settles after one extra run.

## Running `serve`

```bash
export GITLAB_TOKEN=glpat-...
export DIVMORA_LICENSE_KEY=DIV1...
export GLFG_WEBHOOK_SECRET="$(openssl rand -hex 32)"
gitlab-fleet-governor serve -c policy.yaml --dry-run=false
```

| Flag | Default | |
|---|---|---|
| `--listen` | `:8080` | Address to listen on |
| `--webhook-secret-file` | | File holding the secret (default: `GLFG_WEBHOOK_SECRET`). Required one way or the other |
| `--events` | all supported | Events to act on |
| `--debounce` | `5s` | Quiet period after the latest event before a run starts |
| `--max-delay` | `1m` | Longest the first event of a batch waits |
| `--max-scope` | `500` | Batch size (distinct projects and groups) above which a full-fleet run is used |
| `--run-timeout` | `30m` | Timeout for each run |
| `--requests-per-second` / `--burst` | `50` / `100` | Rate limit for authenticated hook deliveries; excess requests get `429` (`0` disables) |
| `--tls-cert-file` / `--tls-key-file` | | Serve HTTPS directly (otherwise put it behind an ingress or load balancer) |
| `--shutdown-timeout` | `30s` | Grace period for open requests on shutdown |
| `--notify-*` | | Same notification flags as `run` |

The global flags (`--config`, `--dry-run`, `--concurrency`, licence and logging flags) apply as for `run`. The policy is read from a file or `s3://` URI and reloaded before every run, so a policy change needs no restart. It cannot come from stdin.

Endpoints:

| Path | |
|---|---|
| `POST /hooks/gitlab` | GitLab events. Add `?instance=<name>` for a multi-instance policy (see below) |
| `GET /healthz` | Liveness |
| `GET /readyz` | Readiness |
| `GET /metrics` | Prometheus: `glfg_webhook_requests_total{result}`, `glfg_webhook_events_total{event}`, `glfg_webhook_runs_total{instance,status}`, `glfg_webhook_run_duration_seconds`, `glfg_webhook_pending_targets`, `glfg_webhook_last_run_timestamp_seconds` |

Expose only `/hooks/gitlab` outside the cluster or host.

Queued events are kept in memory. Events that arrive while the receiver restarts are lost, and not every GitLab setting change sends an event, so **keep a scheduled `run`** (CronJob, EventBridge, CI schedule) for full-fleet drift checks. Run one replica: several replicas would each reconcile the events they receive.

## Configuring GitLab

**System hook** (self-managed, administrator): *Admin area > System hooks > Add new webhook*. Set the URL to `https://<host>/hooks/gitlab`, the secret token to your `GLFG_WEBHOOK_SECRET`, and tick *Repository update events* only if you want branch-creation pushes. Project, group and member events are always sent to system hooks.

**Group webhook** (GitLab.com or without admin access): *Group > Settings > Webhooks*. Same URL and secret token; tick *Member events*, *Project events* and *Subgroup events*. A group webhook covers the group's subgroups and projects.

**Project webhook**: *Push events* only, for branch creation.

GitLab disables group and project webhooks that keep failing, so check the receiver's logs and `glfg_webhook_requests_total` after setting it up.

## Multi-instance policies

With an `instances:` block, each event must be matched to one instance. The receiver uses the `?instance=<name>` query parameter when present, otherwise it matches the `X-Gitlab-Instance` header GitLab sends against each instance's `base_url` host. Use `?instance=` when two instances share a host. Each run reconciles that instance only.

## Helm

```bash
helm upgrade --install governor oci://ghcr.io/divmora/charts/gitlab-fleet-governor \
  --namespace gitlab-fleet-governor --create-namespace \
  --set secret.gitlabToken=glpat-... --set secret.licenseKey=DIV1... \
  --set secret.webhookSecret="$(openssl rand -hex 32)" \
  --set webhook.enabled=true --set webhook.dryRun=false \
  --set webhook.ingress.enabled=true --set webhook.ingress.hosts[0].host=governor-hooks.example.com
```

The chart runs `serve` as a Deployment with a Service, and the Ingress routes only `/hooks/gitlab`. See the [chart README](https://github.com/divmora/gitlab-fleet-governor/tree/main/deploy/helm/gitlab-fleet-governor#webhook-receiver) for every `webhook.*` value.

## AWS Lambda (API Gateway)

An API Gateway request with an `X-Gitlab-Event` header is handled as a GitLab event:

- The token is checked against `GLFG_WEBHOOK_SECRET` from the function's environment. Without it the function answers `503`.
- The policy is the function's own (`CONFIG_*` environment variables); the request cannot supply one.
- The licence must include `runtime.webhook_receiver` (`403` otherwise).
- Events for multi-instance policies are routed by `?instance=` (`queryStringParameters`) or `X-Gitlab-Instance`, as above.

Lambda keeps no state between invocations, so events are neither batched nor de-duplicated, and each event runs synchronously. GitLab waits up to 10 seconds for a response by default; if your scoped runs take longer, invoke the function asynchronously from API Gateway (REST API integration with `X-Amz-Invocation-Type: Event`) so GitLab gets an immediate `200`. Use the payload format version 1.0 for HTTP APIs.
