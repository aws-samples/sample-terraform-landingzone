"""regression: the service-quotas docs name no recovery for a request that is already open.

Service Quotas allows one open increase request per quota. When a request is
already open (placed in the console, or left by an interrupted earlier apply),
the first apply of that entry fails with ``ResourceAlreadyExistsException``:
the provider submits a new request on create and does not tolerate the
existing one. An import adopts the open request; the following apply updates
the resource, and the update accepts an open request with a warning. The
account's cap on concurrently open requests fails with
``QuotaExceededException``; that one is a hard stop and is not retried.

The module README and the troubleshooting table of docs/operations.md must
both name the same ``terragrunt import`` command, and its resource address
must be the one modules/service-quotas/main.tf really produces: the resource
name and the ``for_each`` key of the enabled quotas. The import id is the
provider's form, ``<service_code>/<quota_code>``, and does not follow the key.
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MAIN = REPO / "modules/service-quotas/main.tf"
TEXTS = {
    "modules/service-quotas/README.md": REPO / "modules/service-quotas/README.md",
    "docs/operations.md": REPO / "docs/operations.md",
}
EXAMPLE = {"service_code": "vpc", "quota_code": "L-F678F1CE"}
PROVIDER_IMPORT_ID = "%s/%s" % (EXAMPLE["service_code"], EXAMPLE["quota_code"])


def _module_address():
    text = MAIN.read_text()
    resource = re.search(r'resource "aws_servicequotas_service_quota" "(\w+)" \{(.*?)\n\}', text, re.S)
    name, body = resource.group(1), resource.group(2)
    local_name = re.search(r"for_each\s*=\s*local\.(\w+)", body).group(1)
    key = re.search(
        r'%s\s*=\s*\{\s*for q in var\.service_quota_increases :\s*"([^"]+)"\s*=>' % local_name, text
    ).group(1)
    rendered = re.sub(r"\$\{q\.(\w+)\}", lambda m: EXAMPLE[m.group(1)], key)
    return 'aws_servicequotas_service_quota.%s["%s"]' % (name, rendered)


def test_regression_both_texts_name_the_import_the_module_produces():
    command = "terragrunt import '%s' %s" % (_module_address(), PROVIDER_IMPORT_ID)
    for label, path in TEXTS.items():
        assert command in path.read_text(), "%s must name the recovery %r" % (label, command)


def test_regression_both_texts_name_the_open_request_cap():
    for label, path in TEXTS.items():
        text = path.read_text()
        assert "ResourceAlreadyExistsException" in text, "%s must name the open-request error" % label
        assert "QuotaExceededException" in text, "%s must name the cap on open requests" % label
