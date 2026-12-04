variable "accounts" {
  description = "List of accounts to create"
  type = list(object({
    name                       = string
    email                      = string
    organizational_unit_id     = optional(string)
    organizational_unit_name   = optional(string)
    description                = optional(string, "")
    iam_user_access_to_billing = optional(string, "DENY")
    tags                       = optional(map(string), {})
    sso = optional(object({
      principal_type      = optional(string)
      principal_name      = optional(string)
      permission_set_name = optional(string)
    }))
    sso_user_email      = optional(string)
    sso_user_first_name = optional(string)
    sso_user_last_name  = optional(string)
    # GovCloud account linking:
    # - The Terraform AWS provider aws_organizations_account does not support
    #   direct GovCloud account creation (verified: provider ~> 6.x).
    # - GovCloud linking requires the commercial account to exist first.
    # - The linked GovCloud account is a separate account with its own ID.
    # - Use AWS CLI: aws organizations create-gov-cloud-account
    enable_govcloud = optional(bool, false)
    # Warm account lifecycle:
    # 1. Creation: account is created in AWS Organizations with warm = true
    # 2. Warm state: account exists but skips security/networking configuration
    # 3. Promotion: set warm = false to include account in all downstream modules
    # 4. Cold state: account has full security, networking, and compliance config
    warm = optional(bool, false)
    # Quarantine: the account is created inside the quarantine OU
    # (var.quarantine_ou_id) instead of its declared OU, which stays its
    # deployment scope. Release: quarantined = false moves it to the declared OU.
    quarantined = optional(bool, false)
  }))

  validation {
    condition = alltrue([
      for acct in var.accounts :
      acct.organizational_unit_id != null || acct.organizational_unit_name != null
    ])
    error_message = "Each account requires either organizational_unit_id or organizational_unit_name."
  }

  validation {
    condition = alltrue([
      for acct in var.accounts :
      contains(["ALLOW", "DENY"], acct.iam_user_access_to_billing)
    ])
    error_message = "iam_user_access_to_billing must be either ALLOW or DENY."
  }

  # description becomes the account's Description tag, and tags go to the
  # account as they are. AWS Organizations accepts a tag key or value only
  # when it matches ^([\p{L}\p{Z}\p{N}_.:/=+\-@]*)$; CreateAccount refuses
  # anything else with InvalidInputException ("does not match the required
  # pattern") after the plan was accepted. Checked here so the plan names the
  # entry instead.
  validation {
    condition = alltrue([
      for acct in var.accounts :
      can(regex("^[\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*$", acct.description))
    ])
    error_message = "Each account description becomes the account's Description tag and must match the AWS Organizations tag pattern ^([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)$: letters, digits, spaces and _ . : / = + - @ only (no comma, parenthesis, apostrophe or other punctuation)."
  }

  validation {
    condition = alltrue(flatten([
      for acct in var.accounts : [
        for k, v in acct.tags :
        can(regex("^[\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*$", k)) && can(regex("^[\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*$", v))
      ]
    ]))
    error_message = "Each account tags key and value must match the AWS Organizations tag pattern ^([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)$: letters, digits, spaces and _ . : / = + - @ only (no comma, parenthesis, apostrophe or other punctuation)."
  }
}

variable "enable_control_tower_enrollment" {
  description = "Enable check block guidance for enrolling accounts in AWS Control Tower after creation"
  type        = bool
  default     = false
}

variable "ou_name_to_id" {
  description = "External OU name → ID map (from organization module). Falls back to data source if empty."
  type        = map(string)
  default     = {}

  validation {
    condition = alltrue([
      for name, id in var.ou_name_to_id :
      can(regex("^ou-[a-z0-9]+-[a-z0-9]+$", id))
    ])
    error_message = "Each OU ID must match the format ou-xxxx-xxxxxxxx."
  }
}

variable "ignored_ou_ids" {
  description = "IDs of the OUs the organization module reports as ignored (ignore = true, or below such an OU). An account declared in one of them is suspended: still created and listed by account_ids, but left out of active_account_ids and active_account_ou_ids, so no downstream stack configures it."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for id in var.ignored_ou_ids :
      can(regex("^ou-[a-z0-9]+-[a-z0-9]+$", id))
    ])
    error_message = "Each ignored_ou_ids entry must match the format ou-xxxx-xxxxxxxx."
  }
}

variable "filter_by_state" {
  description = "Leave accounts whose state is not ACTIVE (PENDING_ACTIVATION, SUSPENDED, PENDING_CLOSURE, CLOSED) out of active_account_ids and active_account_ou_ids, so no downstream stack configures them; account_ids keeps them. The state is read from the account, so a plan that creates an account renders the two outputs as known after apply. When false (the default), every account stays a deployment target whatever its state; the check inactive_accounts_named names non-ACTIVE accounts either way."
  type        = bool
  default     = false
}

variable "organization_root_id" {
  description = "ID of the organization root (used for OU name resolution). Empty = auto-resolve via data source."
  type        = string
  default     = ""

  validation {
    condition     = var.organization_root_id == "" || can(regex("^r-[a-z0-9]+$", var.organization_root_id))
    error_message = "organization_root_id must be empty or match the format r-xxxx."
  }
}

variable "account_access_role_name" {
  description = "Name of the cross-account role this module's deployment-account provider and the stacks ASSUME to reach accounts that already exist (providers.tf, stacks/root.hcl, every cross_account.hcl). It is also the name CreateAccount gives the role inside a new member account while created_account_role_name is null."
  type        = string
  default     = "AWSControlTowerExecution"

  validation {
    condition     = can(regex("^[a-zA-Z0-9+=,.@_-]+$", var.account_access_role_name))
    error_message = "Role name must contain only alphanumeric characters and +=,.@_- characters."
  }

  validation {
    condition     = length(var.account_access_role_name) >= 1 && length(var.account_access_role_name) <= 64
    error_message = "account_access_role_name must be 1 to 64 characters long (the IAM role name limit); the name given is ${length(var.account_access_role_name)} characters."
  }
}

variable "created_account_role_name" {
  description = "Name of the role CreateAccount makes INSIDE each new member account (aws_organizations_account.role_name) — not the role this module assumes to reach existing accounts, which is account_access_role_name. null (the default) means the same name as account_access_role_name, so a configuration that sets only that one plans as before. Set it when the accounts this module creates should carry a different role than the one the stacks assume."
  type        = string
  default     = null

  validation {
    condition     = var.created_account_role_name == null || can(regex("^[a-zA-Z0-9+=,.@_-]+$", var.created_account_role_name))
    error_message = "created_account_role_name must be null or contain only alphanumeric characters and +=,.@_- characters."
  }

  validation {
    condition     = var.created_account_role_name == null || try(length(var.created_account_role_name) >= 1 && length(var.created_account_role_name) <= 64, false)
    error_message = "created_account_role_name must be null or 1 to 64 characters long (the IAM role name limit); the name given is ${var.created_account_role_name == null ? 0 : length(var.created_account_role_name)} characters."
  }
}

variable "close_on_deletion" {
  description = "Close the account on removal from Terraform"
  type        = bool
  default     = false
}

variable "management_account_alias" {
  description = "IAM account alias (sign-in URL name) for the management account — the account this stack runs in. An account carries at most one alias, and the alias must be unique across all of AWS. Empty (the default) sets none. Aliases for the accounts this module creates would each need their own provider configuration, which Terraform cannot produce per entry; they remain a per-account deployment concern."
  type        = string
  default     = ""

  validation {
    condition     = var.management_account_alias == "" || can(regex("^[a-z0-9](-?[a-z0-9])+$", var.management_account_alias)) && length(var.management_account_alias) >= 3 && length(var.management_account_alias) <= 63
    error_message = "management_account_alias must be empty or 3-63 characters of lowercase letters, digits and single hyphens, beginning and ending with a letter or digit — the IAM account alias rule."
  }
}

# --- Account contacts ---
# Written by the management account into every member account this module
# creates, through the account_id parameter of the Account Management API.
# That parameter is accepted only from the management account (or the
# delegated administrator for Account Management) of an organization with all
# features enabled and trusted access for the service principal
# account.amazonaws.com; the organization module's
# additional_aws_service_access_principals adds it. Lengths and patterns
# below are the API's own, so a rejected value is named at plan time.

variable "alternate_contacts" {
  description = "Alternate contacts written into every account this module creates, keyed by contact type: BILLING, OPERATIONS or SECURITY. Each entry names the person or team AWS notifies on matters of that type (name 1-64 characters, title 1-50, email_address up to 254, phone_number up to 25 digits, spaces, parentheses, plus and hyphen). Needs trusted access for AWS Account Management (service principal account.amazonaws.com in the organization's service access list). Empty (the default) writes no alternate contact; an entry removed from the map is deleted from every account on the next apply."
  type = map(object({
    name          = string
    title         = string
    email_address = string
    phone_number  = string
  }))
  default = {}

  validation {
    condition = alltrue([
      for type, contact in var.alternate_contacts :
      contains(["BILLING", "OPERATIONS", "SECURITY"], type)
    ])
    error_message = "alternate_contacts keys must be BILLING, OPERATIONS or SECURITY, the three alternate contact types AWS Account Management knows."
  }

  validation {
    condition = alltrue([
      for type, contact in var.alternate_contacts :
      trimspace(contact.name) == contact.name && length(contact.name) >= 1 && length(contact.name) <= 64
      && trimspace(contact.title) == contact.title && length(contact.title) >= 1 && length(contact.title) <= 50
    ])
    error_message = "Each alternate_contacts entry needs a name of 1-64 and a title of 1-50 characters, without leading or trailing whitespace (the AWS Account Management limits)."
  }

  validation {
    condition = alltrue([
      for type, contact in var.alternate_contacts :
      length(contact.email_address) <= 254 && can(regex("^[A-Za-z0-9_+=.#|!&-]+@[A-Za-z0-9_.-]+[.][A-Za-z0-9_]+$", contact.email_address))
    ])
    error_message = "Each alternate_contacts email_address must be an address of the form name@domain.tld with at most 254 characters."
  }

  validation {
    condition = alltrue([
      for type, contact in var.alternate_contacts :
      length(contact.phone_number) >= 1 && length(contact.phone_number) <= 25 && can(regex("^[0-9()+ -]+$", contact.phone_number))
    ])
    error_message = "Each alternate_contacts phone_number must be 1-25 characters of digits, spaces, parentheses, plus and hyphen (the AWS Account Management pattern)."
  }
}

variable "primary_contact" {
  description = "Primary contact (billing address) written into every account this module creates. Required fields: full_name (1-50 characters), phone_number (international format with leading +, up to 20 characters), address_line_1 (1-60), city (1-50), postal_code (1-20), country_code (ISO 3166 two-letter code, upper case); state_or_region is required for US, CA, GB, DE, JP, IN and BR. Optional: address_line_2, address_line_3, company_name, district_or_county, website_url. Needs trusted access for AWS Account Management (service principal account.amazonaws.com). null (the default) writes no primary contact; the management account's own primary contact is never touched. Removing the input leaves the information in the accounts as it is: AWS has no delete for a primary contact."
  type = object({
    full_name          = string
    phone_number       = string
    address_line_1     = string
    address_line_2     = optional(string)
    address_line_3     = optional(string)
    city               = string
    state_or_region    = optional(string)
    district_or_county = optional(string)
    postal_code        = string
    country_code       = string
    company_name       = optional(string)
    website_url        = optional(string)
  })
  default = null

  validation {
    condition = alltrue([
      for c in var.primary_contact == null ? [] : [var.primary_contact] :
      trimspace(c.full_name) == c.full_name && length(c.full_name) >= 1 && length(c.full_name) <= 50
      && trimspace(c.address_line_1) == c.address_line_1 && length(c.address_line_1) >= 1 && length(c.address_line_1) <= 60
      && trimspace(c.city) == c.city && length(c.city) >= 1 && length(c.city) <= 50
      && trimspace(c.postal_code) == c.postal_code && length(c.postal_code) >= 1 && length(c.postal_code) <= 20
    ])
    error_message = "primary_contact needs full_name (1-50 characters), address_line_1 (1-60), city (1-50) and postal_code (1-20), each without leading or trailing whitespace (the AWS Account Management limits)."
  }

  validation {
    condition = alltrue([
      for c in var.primary_contact == null ? [] : [var.primary_contact] :
      alltrue([
        for field, limit in {
          address_line_2     = 60
          address_line_3     = 60
          company_name       = 50
          district_or_county = 50
          state_or_region    = 50
          website_url        = 256
        } :
        c[field] == null || try(trimspace(c[field]) == c[field] && length(c[field]) >= 1 && length(c[field]) <= limit, false)
      ])
    ])
    error_message = "Each optional primary_contact field that is set must be non-empty, without leading or trailing whitespace, and within its limit: address_line_2 and address_line_3 60 characters, company_name, district_or_county and state_or_region 50, website_url 256."
  }

  validation {
    condition = alltrue([
      for c in var.primary_contact == null ? [] : [var.primary_contact] :
      length(c.phone_number) <= 20 && can(regex("^[+][0-9() -]+$", c.phone_number))
    ])
    error_message = "primary_contact phone_number must start with + followed by digits, spaces, parentheses and hyphens, at most 20 characters (the AWS Account Management pattern); the alternate contacts accept a number without the plus."
  }

  validation {
    condition = alltrue([
      for c in var.primary_contact == null ? [] : [var.primary_contact] :
      can(regex("^[A-Z]{2}$", c.country_code))
    ])
    error_message = "primary_contact country_code must be the two-letter upper-case ISO 3166 code of the country, for example DE or US."
  }

  validation {
    condition = alltrue([
      for c in var.primary_contact == null ? [] : [var.primary_contact] :
      !contains(["US", "CA", "GB", "DE", "JP", "IN", "BR"], c.country_code) || c.state_or_region != null
    ])
    error_message = "primary_contact state_or_region is required for an address in US, CA, GB, DE, JP, IN or BR (AWS Account Management rejects the request without it)."
  }
}

variable "default_tags" {
  description = "Tags applied to all accounts"
  type        = map(string)
  default     = {}

  # AWS tag limits: key 1-128 characters, value up to 256, and the reserved
  # prefix "aws:" is refused by the API. Validating here turns an apply-time
  # rejection into a plan-time message that names the offending key.
  validation {
    condition = alltrue([
      for k, v in var.default_tags :
      length(k) >= 1 && length(k) <= 128 && length(v) <= 256 && !startswith(lower(k), "aws:")
    ])
    error_message = "Each default_tags key must be 1-128 characters, each value at most 256 characters, and no key may start with the reserved prefix \"aws:\"."
  }

  # The same tags reach every account through AWS Organizations, which accepts
  # a tag key or value only when it matches ^([\p{L}\p{Z}\p{N}_.:/=+\-@]*)$.
  validation {
    condition = alltrue([
      for k, v in var.default_tags :
      can(regex("^[\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*$", k)) && can(regex("^[\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*$", v))
    ])
    error_message = "Each default_tags key and value must match the AWS Organizations tag pattern ^([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)$: letters, digits, spaces and _ . : / = + - @ only (no comma, parenthesis, apostrophe or other punctuation)."
  }
}

# --- SSO (IAM Identity Center) ---

variable "enable_sso_assignment" {
  description = "Assign an IAM Identity Center permission set to each created account"
  type        = bool
  default     = false
}

variable "sso_permission_set_name" {
  description = "Name of the IAM Identity Center permission set to assign"
  type        = string
  default     = "AWSAdministratorAccess"

  validation {
    condition     = can(regex("^[a-zA-Z0-9_-]{1,32}$", var.sso_permission_set_name))
    error_message = "sso_permission_set_name must be 1-32 characters of letters, digits, underscore or hyphen — the IAM Identity Center naming rule for permission sets."
  }
}

variable "sso_principal_type" {
  description = "Type of the SSO principal: GROUP or USER"
  type        = string
  default     = "GROUP"

  validation {
    condition     = contains(["GROUP", "USER"], var.sso_principal_type)
    error_message = "sso_principal_type must be GROUP or USER."
  }
}

variable "sso_principal_name" {
  description = "Display name of the SSO group or username of the SSO user to assign"
  type        = string
  default     = ""

  # The assignment is only created when the name is set, so the empty default
  # stays valid; a name with leading or trailing blanks silently matches no
  # Identity Center principal.
  validation {
    condition     = var.sso_principal_name == "" || (trimspace(var.sso_principal_name) == var.sso_principal_name && length(var.sso_principal_name) <= 256)
    error_message = "sso_principal_name must be empty or a principal name without leading or trailing whitespace and at most 256 characters."
  }
}

variable "enable_account_warming" {
  description = "Enable warm account lifecycle. When true, accounts with warm = true are created but skip security/networking configuration, and the module publishes the account-warming runbook (SSM Automation document tlz-account-warming) shared to every warm-marked account. When false, the warm field is ignored and all accounts are fully configured."
  type        = bool
  default     = false
}

# --- Deployment Account ---

variable "enable_deployment_account" {
  description = "When true, SSM parameters are written to the Deployment Account instead of the Management Account"
  type        = bool
  default     = false
}

variable "deployment_account_id" {
  description = "Account ID of the Deployment Account (required when enable_deployment_account is true)"
  type        = string
  default     = ""

  validation {
    condition     = var.deployment_account_id == "" || can(regex("^[0-9]{12}$", var.deployment_account_id))
    error_message = "deployment_account_id must be empty or a 12-digit AWS account ID."
  }
}

variable "region" {
  description = "AWS region for the deployment provider alias"
  type        = string
  default     = ""

  validation {
    condition     = var.region == "" || can(regex("^[a-z]{2,4}(-[a-z]+)+-[0-9]+$", var.region))
    error_message = "region must be empty or a valid AWS region name (e.g., us-east-1, eu-central-1)."
  }
}

variable "aws_profile" {
  description = "Local AWS CLI profile for the deployment provider alias; empty uses the default credential chain"
  type        = string
  default     = ""
}

# --- Identity Center Permission Sets (G6) ---

variable "identity_center_permission_sets" {
  description = "List of IAM Identity Center permission set definitions to create"
  type = list(object({
    name = string
    # No default: IAM Identity Center accepts 1-700 characters for a permission
    # set description and rejects the empty string. An omitted description
    # stays absent instead of being sent as "".
    description         = optional(string)
    session_duration    = optional(string, "PT1H")
    relay_state         = optional(string, null)
    managed_policy_arns = optional(list(string), [])
    inline_policy       = optional(string, null)
    customer_managed_policy_references = optional(list(object({
      name = string
      path = optional(string, "/")
    })), [])
    permissions_boundary = optional(object({
      managed_policy_arn = optional(string, null)
      customer_managed_policy_ref = optional(object({
        name = string
        path = optional(string, "/")
      }), null)
    }), null)
  }))
  default = []

  validation {
    condition = alltrue([
      for ps in var.identity_center_permission_sets :
      ps.description == null || (length(ps.description) >= 1 && length(ps.description) <= 700)
    ])
    error_message = "Each identity_center_permission_sets description must be omitted or contain 1 to 700 characters (IAM Identity Center limit)."
  }
}

# --- Identity Center Assignments (G7) ---

variable "identity_center_assignments" {
  description = "List of IAM Identity Center account assignment definitions"
  type = list(object({
    principal_type      = string # GROUP or USER
    principal_name      = string
    permission_set_name = string
    account_names       = list(string)
  }))
  default = []

  validation {
    condition = alltrue([
      for a in var.identity_center_assignments :
      contains(["GROUP", "USER"], a.principal_type)
    ])
    error_message = "Each identity_center_assignments principal_type must be GROUP or USER."
  }
}

# --- Account IDs map (for assignment resolution) ---

variable "account_ids" {
  description = "Map of account name to account ID (passed from root module for assignment resolution)"
  type        = map(string)
  default     = {}
}


# --- Quarantine OU ---

variable "quarantine_ou_id" {
  description = "ID of the quarantine OU (output quarantine_ou_id of the organization module). An account with quarantined = true is created inside it instead of its declared OU and moved to the declared OU when the flag is set to false. Empty refuses any quarantined account at plan time."
  type        = string
  default     = ""

  validation {
    condition     = var.quarantine_ou_id == "" || can(regex("^ou-[a-z0-9]+-[a-z0-9]+$", var.quarantine_ou_id))
    error_message = "quarantine_ou_id must be empty or match the format ou-xxxx-xxxxxxxx."
  }
}
