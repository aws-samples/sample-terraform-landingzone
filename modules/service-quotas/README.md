# Service Quotas Module

Manages AWS Service Quota increase requests in the Management Account. Each quota definition specifies a service code, quota code, and desired value.

## Inputs

| Name | Description | Type | Default | Required |
|------|-------------|------|---------|----------|
| `service_quota_increases` | List of service quota increase requests | `list(object)` | `[]` | no |

## Outputs

| Name | Description |
|------|-------------|
| `quota_request_ids` | Map of `"service_code/quota_code"` to request ID |

## Resources

The module creates one resource type, in `main.tf`, one instance per entry of `service_quota_increases`:

- `aws_servicequotas_service_quota`

## Usage Example

```hcl
module "service_quotas" {
  source = "./modules/service-quotas"

  service_quota_increases = [
    {
      service_code  = "vpc"
      quota_code    = "L-F678F1CE"
      desired_value = 10
    },
    {
      service_code  = "ec2"
      quota_code    = "L-1216C47A"
      desired_value = 500
      enabled       = false
    },
  ]
}
```

## Recovering an Open Request

Service Quotas allows one open increase request per quota. A request for an
entry can already be open before the first apply: placed in the console, or left
by an earlier apply that was interrupted. The first apply of that entry then
fails with `ResourceAlreadyExistsException`. The provider submits a new request
when it creates the resource and does not tolerate the existing one. Import the
quota into the state, then apply again. An update of an existing resource
accepts an open request with a warning.

The resource address is `aws_servicequotas_service_quota.this["<service_code>/<quota_code>"]`,
with the `for_each` key of `main.tf`. The import id is `<service_code>/<quota_code>`,
the provider's form. For the `vpc` entry of the example above, in
`stacks/management/service-quotas`:

```sh
terragrunt import 'aws_servicequotas_service_quota.this["vpc/L-F678F1CE"]' vpc/L-F678F1CE
terragrunt apply
```

In the OU deployment unit (`stacks/management/ou-deployment/service-quotas`) the
address carries the module prefix `module.service_quotas_<account_id>.`.

The account also has a cap on the number of increase requests that are open at
the same time. Reaching it fails the apply with `QuotaExceededException`. That
is a hard stop, not a transient error, and the deployment does not retry it.
Wait until open requests are approved or closed, or request fewer quotas per
apply, then apply again.

## Further Documentation

- [Configuration Reference](../../docs/configuration-reference.md) — Full variable reference
- [Architecture](../../docs/architecture.md) — Module design and dependencies
