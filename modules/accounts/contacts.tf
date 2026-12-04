# --- Account contacts ---
# The management account writes the alternate and primary contacts of every
# member account this module creates, through the account_id parameter of the
# AWS Account Management API (PutAlternateContact, PutContactInformation). AWS
# accepts that parameter only from the management account, or the delegated
# administrator for Account Management, of an organization with all features
# enabled and trusted access for the service principal account.amazonaws.com;
# without the trusted access every call fails with AccessDeniedException. The
# management account cannot name its own ID, so its contacts stay untouched.
# Both inputs default to empty and then plan nothing.

locals {
  # One entry per declared account and declared contact type, keyed by
  # "<account email>/<type>"; both parts are known at plan time, so the plan
  # that creates an account also plans its contacts.
  account_alternate_contacts = {
    for pair in setproduct(keys(local.resolved_accounts), keys(var.alternate_contacts)) :
    "${pair[0]}/${pair[1]}" => {
      email = pair[0]
      type  = pair[1]
    }
  }
}

resource "aws_account_alternate_contact" "this" {
  for_each = local.account_alternate_contacts

  account_id             = aws_organizations_account.this[each.value.email].id
  alternate_contact_type = each.value.type
  name                   = var.alternate_contacts[each.value.type].name
  title                  = var.alternate_contacts[each.value.type].title
  email_address          = var.alternate_contacts[each.value.type].email_address
  phone_number           = var.alternate_contacts[each.value.type].phone_number
}

# The primary contact has no delete in the API: removing the input only
# forgets the resource, the information stays in the account.
resource "aws_account_primary_contact" "this" {
  for_each = var.primary_contact == null ? {} : aws_organizations_account.this

  account_id         = each.value.id
  full_name          = var.primary_contact.full_name
  phone_number       = var.primary_contact.phone_number
  address_line_1     = var.primary_contact.address_line_1
  address_line_2     = var.primary_contact.address_line_2
  address_line_3     = var.primary_contact.address_line_3
  city               = var.primary_contact.city
  state_or_region    = var.primary_contact.state_or_region
  district_or_county = var.primary_contact.district_or_county
  postal_code        = var.primary_contact.postal_code
  country_code       = var.primary_contact.country_code
  company_name       = var.primary_contact.company_name
  website_url        = var.primary_contact.website_url
}
