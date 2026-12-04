# =============================================================================
# Networking Module Tests — hub connectivity (modules/networking)
# =============================================================================
# Central interface endpoints reachable from the VPCs that consume them, the
# route table wiring of VPN and Connect attachments, the per-service zone names
# of central endpoints, and the encryption switch of the Transit Gateway. Each
# feature is asserted on and, left unset, absent from the plan.
#
# The module uses a single unaliased AWS provider, so one mock_provider "aws"
# covers all provider usage (same overrides as networking.tftest.hcl).

mock_provider "aws" {
  override_data {
    target = data.aws_partition.current
    values = {
      partition  = "aws"
      dns_suffix = "amazonaws.com"
    }
  }

  override_data {
    target = data.aws_caller_identity.current
    values = {
      account_id = "111111111111"
    }
  }

  override_data {
    target = data.aws_region.current
    values = {
      region = "eu-central-1"
    }
  }
}

# -----------------------------------------------------------------------------
# Central endpoints — the default endpoint security group admits the consumers
# -----------------------------------------------------------------------------
# Plan runs only: the alias record of a central endpoint reads dns_entry of the
# endpoint, which the mock provider leaves empty on apply. The group a rule
# sits on is therefore asserted through the rule's key (the hosting VPC).

run "central_endpoint_group_admits_consumer_vpcs" {
  command = plan

  variables {
    vpcs = [
      {
        name         = "endpoints"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.0.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
        interface_endpoints = [
          {
            service      = "ssm"
            subnet_names = ["private-a"]
            central      = true
          }
        ]
      },
      {
        name                  = "consumer"
        cidr                  = "10.1.0.0/16"
        account_name          = "network"
        use_central_endpoints = true
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.1.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
      },
      {
        name         = "bystander"
        cidr         = "10.2.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.2.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
      },
    ]
  }

  # One rule per central-endpoint VPC and consuming VPC; a VPC without the
  # switch gets none.
  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.interface_endpoint_consumer) == 1 && contains(keys(aws_vpc_security_group_ingress_rule.interface_endpoint_consumer), "endpoints.consumer")
    error_message = "Every VPC with use_central_endpoints must get one HTTPS ingress rule on the default endpoint security group of the VPC that hosts the central endpoints."
  }

  assert {
    condition     = aws_vpc_security_group_ingress_rule.interface_endpoint_consumer["endpoints.consumer"].cidr_ipv4 == "10.1.0.0/16" && aws_vpc_security_group_ingress_rule.interface_endpoint_consumer["endpoints.consumer"].from_port == 443 && aws_vpc_security_group_ingress_rule.interface_endpoint_consumer["endpoints.consumer"].to_port == 443 && aws_vpc_security_group_ingress_rule.interface_endpoint_consumer["endpoints.consumer"].ip_protocol == "tcp"
    error_message = "The consumer rule must admit TCP 443 from the consuming VPC's CIDR."
  }

  # The rule for the VPC's own CIDR is untouched.
  assert {
    condition     = aws_vpc_security_group_ingress_rule.interface_endpoint_https["endpoints"].cidr_ipv4 == "10.0.0.0/16"
    error_message = "The own-CIDR rule of the default endpoint security group must stay as it is."
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.interface_endpoint_allowed) == 0
    error_message = "Without interface_endpoint_allowed_cidrs no further ingress rule must be planned."
  }
}

run "central_endpoint_custom_group_gets_no_consumer_rule" {
  command = plan

  variables {
    vpcs = [
      {
        name         = "endpoints"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.0.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
        security_groups = [
          { name = "endpoint-sg" }
        ]
        interface_endpoints = [
          {
            service        = "ssm"
            subnet_names   = ["private-a"]
            central        = true
            security_group = "endpoint-sg"
          }
        ]
      },
      {
        name                  = "consumer"
        cidr                  = "10.1.0.0/16"
        account_name          = "network"
        use_central_endpoints = true
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.1.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
      },
    ]
  }

  # A central endpoint on its own security group is the operator's to open;
  # the module adds nothing to that group and nothing to the unused default one.
  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.interface_endpoint_consumer) == 0
    error_message = "A central endpoint with its own security_group must get no consumer rule."
  }

  assert {
    condition     = length(aws_route53_zone_association.central_endpoint) == 1
    error_message = "The zone association of the consumer must stay in place."
  }
}

run "interface_endpoint_allowed_cidrs_reach_the_group" {
  command = plan

  variables {
    vpcs = [
      {
        name         = "hub"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.0.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
        interface_endpoints = [
          {
            service      = "ssm"
            subnet_names = ["private-a"]
          }
        ]
        interface_endpoint_allowed_cidrs = ["192.168.0.0/16", "172.16.0.0/12"]
      }
    ]
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.interface_endpoint_allowed) == 2 && contains(keys(aws_vpc_security_group_ingress_rule.interface_endpoint_allowed), "hub.192.168.0.0/16")
    error_message = "Every interface_endpoint_allowed_cidrs entry must plan one ingress rule, keyed by VPC name and CIDR."
  }

  assert {
    condition     = aws_vpc_security_group_ingress_rule.interface_endpoint_allowed["hub.172.16.0.0/12"].cidr_ipv4 == "172.16.0.0/12" && aws_vpc_security_group_ingress_rule.interface_endpoint_allowed["hub.172.16.0.0/12"].from_port == 443 && aws_vpc_security_group_ingress_rule.interface_endpoint_allowed["hub.172.16.0.0/12"].ip_protocol == "tcp"
    error_message = "An allowed CIDR must be admitted on TCP 443."
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.interface_endpoint_consumer) == 0
    error_message = "Without use_central_endpoints on another VPC no consumer rule must be planned."
  }
}

# A consumer VPC's CIDR listed again in interface_endpoint_allowed_cidrs of
# the hosting VPC must not plan a second rule for the same range on the same
# group: the two rules would be identical and the apply would fail. The
# consumer rule is kept (its description names the VPC), the allowed entry is
# dropped — but only on the group the consumer rule opens; the same range
# listed on a VPC without central endpoints still gets its allowed rule.
run "central_endpoint_consumer_cidr_in_allowed_cidrs_plans_one_rule" {
  command = plan

  variables {
    vpcs = [
      {
        name         = "endpoints"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.0.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
        interface_endpoints = [
          {
            service      = "ssm"
            subnet_names = ["private-a"]
            central      = true
          }
        ]
        interface_endpoint_allowed_cidrs = ["10.1.0.0/16", "192.168.0.0/16"]
      },
      {
        name                  = "consumer"
        cidr                  = "10.1.0.0/16"
        account_name          = "network"
        use_central_endpoints = true
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.1.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
      },
      {
        name         = "plain"
        cidr         = "10.2.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.2.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
        interface_endpoints = [
          {
            service      = "ssm"
            subnet_names = ["private-a"]
          }
        ]
        interface_endpoint_allowed_cidrs = ["10.1.0.0/16"]
      },
    ]
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.interface_endpoint_consumer) == 1 && aws_vpc_security_group_ingress_rule.interface_endpoint_consumer["endpoints.consumer"].cidr_ipv4 == "10.1.0.0/16"
    error_message = "The consumer rule for the consuming VPC's CIDR must stay in the plan."
  }

  assert {
    condition     = !contains(keys(aws_vpc_security_group_ingress_rule.interface_endpoint_allowed), "endpoints.10.1.0.0/16")
    error_message = "A consumer VPC's CIDR listed in interface_endpoint_allowed_cidrs of the hosting VPC must not plan a second rule on that group."
  }

  assert {
    condition     = length([for k, r in aws_vpc_security_group_ingress_rule.interface_endpoint_allowed : k if startswith(k, "endpoints.") && r.cidr_ipv4 == "10.1.0.0/16"]) + length([for k, r in aws_vpc_security_group_ingress_rule.interface_endpoint_consumer : k if startswith(k, "endpoints.") && r.cidr_ipv4 == "10.1.0.0/16"]) == 1
    error_message = "Exactly one HTTPS rule for the consuming VPC's CIDR must be planned on the hosting VPC's default endpoint security group."
  }

  assert {
    condition     = contains(keys(aws_vpc_security_group_ingress_rule.interface_endpoint_allowed), "endpoints.192.168.0.0/16")
    error_message = "An allowed CIDR that belongs to no consumer VPC must keep its rule."
  }

  assert {
    condition     = contains(keys(aws_vpc_security_group_ingress_rule.interface_endpoint_allowed), "plain.10.1.0.0/16") && length(aws_vpc_security_group_ingress_rule.interface_endpoint_allowed) == 2
    error_message = "A VPC without central endpoints gets no consumer rule, so its allowed rule for the same range must stay."
  }
}

run "central_endpoint_consumer_and_allowed_cidrs_without_overlap_unchanged" {
  command = plan

  variables {
    vpcs = [
      {
        name         = "endpoints"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.0.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
        interface_endpoints = [
          {
            service      = "ssm"
            subnet_names = ["private-a"]
            central      = true
          }
        ]
        interface_endpoint_allowed_cidrs = ["192.168.0.0/16", "172.16.0.0/12"]
      },
      {
        name                  = "consumer"
        cidr                  = "10.1.0.0/16"
        account_name          = "network"
        use_central_endpoints = true
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.1.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
      },
    ]
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.interface_endpoint_allowed) == 2 && contains(keys(aws_vpc_security_group_ingress_rule.interface_endpoint_allowed), "endpoints.192.168.0.0/16") && contains(keys(aws_vpc_security_group_ingress_rule.interface_endpoint_allowed), "endpoints.172.16.0.0/12")
    error_message = "Without an overlap every interface_endpoint_allowed_cidrs entry must keep its rule."
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.interface_endpoint_consumer) == 1 && aws_vpc_security_group_ingress_rule.interface_endpoint_consumer["endpoints.consumer"].cidr_ipv4 == "10.1.0.0/16"
    error_message = "Without an overlap the consumer rule must be planned as before."
  }
}

# The VPC's own CIDR listed in its interface_endpoint_allowed_cidrs would be a
# second copy of the own-CIDR rule (interface_endpoint_https) on the same
# group; it is dropped, an unrelated listed range is kept.
run "own_cidr_in_interface_endpoint_allowed_cidrs_plans_one_rule" {
  command = plan

  variables {
    vpcs = [
      {
        name         = "hub"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.0.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
        interface_endpoints = [
          {
            service      = "ssm"
            subnet_names = ["private-a"]
          }
        ]
        interface_endpoint_allowed_cidrs = ["10.0.0.0/16", "192.168.0.0/16"]
      }
    ]
  }

  assert {
    condition     = aws_vpc_security_group_ingress_rule.interface_endpoint_https["hub"].cidr_ipv4 == "10.0.0.0/16"
    error_message = "The own-CIDR rule of the default endpoint security group must stay as it is."
  }

  assert {
    condition     = length([for k, r in aws_vpc_security_group_ingress_rule.interface_endpoint_allowed : k if r.cidr_ipv4 == "10.0.0.0/16"]) == 0
    error_message = "The VPC's own CIDR listed in interface_endpoint_allowed_cidrs must not plan a second rule for that range."
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.interface_endpoint_allowed) == 1 && contains(keys(aws_vpc_security_group_ingress_rule.interface_endpoint_allowed), "hub.192.168.0.0/16")
    error_message = "An allowed CIDR other than the VPC's own must keep its rule."
  }
}

run "invalid_interface_endpoint_allowed_cidrs_not_ipv4" {
  command = plan

  variables {
    vpcs = [
      {
        name         = "hub"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.0.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
        interface_endpoints = [
          {
            service      = "ssm"
            subnet_names = ["private-a"]
          }
        ]
        interface_endpoint_allowed_cidrs = ["2001:db8::/32"]
      }
    ]
  }

  expect_failures = [
    var.vpcs,
  ]
}

run "invalid_interface_endpoint_allowed_cidrs_without_endpoints" {
  command = plan

  variables {
    vpcs = [
      {
        name         = "hub"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.0.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
        interface_endpoint_allowed_cidrs = ["192.168.0.0/16"]
      }
    ]
  }

  expect_failures = [
    var.vpcs,
  ]
}

# -----------------------------------------------------------------------------
# VPN and Connect attachments — route table association and propagation
# -----------------------------------------------------------------------------
# The attachment and route table IDs are unknown in a plan, so the assertions
# hold the keys: one association and propagation per attachment name and
# route table name, keyed as the Direct Connect wiring is.

run "vpn_attachment_route_tables_reach_the_gateway" {
  command = plan

  variables {
    transit_gateway = {
      enabled      = true
      route_tables = ["hub", "shared"]
    }
    customer_gateways = [
      {
        name                     = "onprem-main"
        bgp_asn                  = 65010
        ip_address               = "198.51.100.10"
        transit_gateway_name     = "tlz-transit-gateway"
        route_table_associations = ["hub"]
        route_table_propagations = ["hub", "shared"]
      }
    ]
  }

  assert {
    condition     = length(aws_ec2_transit_gateway_route_table_association.vpn) == 1 && contains(keys(aws_ec2_transit_gateway_route_table_association.vpn), "onprem-main.hub")
    error_message = "A VPN connection on the Transit Gateway must be associated with the route table it names."
  }

  assert {
    condition     = length(aws_ec2_transit_gateway_route_table_propagation.vpn) == 2 && contains(keys(aws_ec2_transit_gateway_route_table_propagation.vpn), "onprem-main.shared")
    error_message = "A VPN connection must propagate its routes into every route table it names."
  }

  assert {
    condition     = length(aws_ec2_transit_gateway_route_table_association.connect) == 0 && length(aws_ec2_transit_gateway_route_table_propagation.connect) == 0
    error_message = "Without Connect attachments no Connect wiring must be planned."
  }
}

run "connect_attachment_route_tables_reach_the_gateway" {
  command = plan

  variables {
    transit_gateway = {
      enabled      = true
      route_tables = ["hub", "sdwan"]
    }
    vpcs = [
      {
        name         = "hub"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "tgw-a"
            cidr              = "10.0.2.0/28"
            availability_zone = "eu-central-1a"
            type              = "isolated"
          }
        ]
        tgw_attachment = { route_table_name = "hub" }
      }
    ]
    tgw_connect_attachments = [
      {
        name                     = "sdwan-appliance"
        transit_gateway_name     = "tlz-transit-gateway"
        transport_attachment     = "hub"
        route_table_associations = ["sdwan"]
        route_table_propagations = ["hub"]
      }
    ]
  }

  assert {
    condition     = length(aws_ec2_transit_gateway_route_table_association.connect) == 1 && contains(keys(aws_ec2_transit_gateway_route_table_association.connect), "sdwan-appliance.sdwan")
    error_message = "A Connect attachment must be associated with the route table it names."
  }

  assert {
    condition     = length(aws_ec2_transit_gateway_route_table_propagation.connect) == 1 && contains(keys(aws_ec2_transit_gateway_route_table_propagation.connect), "sdwan-appliance.hub")
    error_message = "A Connect attachment must propagate its routes into every route table it names."
  }

  # The VPC attachment that carries the Connect attachment keeps its own
  # association; the Connect wiring adds to it instead of replacing it.
  assert {
    condition     = length(aws_ec2_transit_gateway_route_table_association.this) == 1
    error_message = "The transport VPC attachment must keep its own route table association."
  }
}

run "vpn_and_connect_without_route_tables_plan_unchanged" {
  command = plan

  variables {
    transit_gateway = {
      enabled      = true
      route_tables = ["hub"]
    }
    vpcs = [
      {
        name         = "hub"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "tgw-a"
            cidr              = "10.0.2.0/28"
            availability_zone = "eu-central-1a"
            type              = "isolated"
          }
        ]
        tgw_attachment = { route_table_name = "hub" }
      }
    ]
    customer_gateways = [
      {
        name                 = "onprem-main"
        bgp_asn              = 65010
        ip_address           = "198.51.100.10"
        transit_gateway_name = "tlz-transit-gateway"
      }
    ]
    tgw_connect_attachments = [
      {
        name                 = "sdwan-appliance"
        transit_gateway_name = "tlz-transit-gateway"
        transport_attachment = "hub"
      }
    ]
  }

  assert {
    condition     = length(aws_ec2_transit_gateway_route_table_association.vpn) == 0 && length(aws_ec2_transit_gateway_route_table_propagation.vpn) == 0 && length(aws_ec2_transit_gateway_route_table_association.connect) == 0 && length(aws_ec2_transit_gateway_route_table_propagation.connect) == 0
    error_message = "An entry without route_table_associations and route_table_propagations must plan no route table wiring."
  }

  assert {
    condition     = length(aws_vpn_connection.this) == 1 && length(aws_ec2_transit_gateway_connect.this) == 1
    error_message = "The VPN connection and the Connect attachment themselves must be planned as before."
  }
}

run "invalid_vpn_route_table_unknown_name" {
  command = plan

  variables {
    transit_gateway = {
      enabled      = true
      route_tables = ["hub"]
    }
    customer_gateways = [
      {
        name                     = "onprem-main"
        bgp_asn                  = 65010
        ip_address               = "198.51.100.10"
        transit_gateway_name     = "tlz-transit-gateway"
        route_table_propagations = ["missing"]
      }
    ]
  }

  expect_failures = [
    var.transit_gateway,
  ]
}

run "invalid_vpn_two_route_table_associations" {
  command = plan

  variables {
    transit_gateway = {
      enabled      = true
      route_tables = ["hub", "shared"]
    }
    customer_gateways = [
      {
        name                     = "onprem-main"
        bgp_asn                  = 65010
        ip_address               = "198.51.100.10"
        transit_gateway_name     = "tlz-transit-gateway"
        route_table_associations = ["hub", "shared"]
      }
    ]
  }

  expect_failures = [
    var.customer_gateways,
  ]
}

run "invalid_vpn_route_tables_on_virtual_private_gateway" {
  command = plan

  variables {
    transit_gateway = {
      enabled      = true
      route_tables = ["hub"]
    }
    vpcs = [
      {
        name         = "edge"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.0.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
      }
    ]
    customer_gateways = [
      {
        name                     = "onprem-vgw"
        bgp_asn                  = 65010
        ip_address               = "198.51.100.10"
        vpc_name                 = "edge"
        route_table_associations = ["hub"]
      }
    ]
  }

  expect_failures = [
    var.customer_gateways,
  ]
}

run "invalid_connect_two_route_table_associations" {
  command = plan

  variables {
    transit_gateway = {
      enabled      = true
      route_tables = ["hub", "sdwan"]
    }
    vpcs = [
      {
        name         = "hub"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "tgw-a"
            cidr              = "10.0.2.0/28"
            availability_zone = "eu-central-1a"
            type              = "isolated"
          }
        ]
        tgw_attachment = { route_table_name = "hub" }
      }
    ]
    tgw_connect_attachments = [
      {
        name                     = "sdwan-appliance"
        transit_gateway_name     = "tlz-transit-gateway"
        transport_attachment     = "hub"
        route_table_associations = ["hub", "sdwan"]
      }
    ]
  }

  expect_failures = [
    var.tgw_connect_attachments,
  ]
}

# -----------------------------------------------------------------------------
# Central endpoints — per-service zone names and wildcard records (opt-in)
# -----------------------------------------------------------------------------

run "central_endpoint_zone_name_map_names_the_zone" {
  command = plan

  variables {
    endpoint_zone_name_map_enabled = true
    vpcs = [
      {
        name         = "hub"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.0.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
        interface_endpoints = [
          { service = "ecr.dkr", subnet_names = ["private-a"], central = true },
          { service = "ssm", subnet_names = ["private-a"], central = true },
          { service = "codeartifact.repositories", subnet_names = ["private-a"], central = true },
          { service = "notebook", subnet_names = ["private-a"], central = true },
        ]
      }
    ]
  }

  # A dotted service label reverses its parts; a plain one keeps the derivation.
  assert {
    condition     = aws_route53_zone.central_endpoint["hub.ecr.dkr"].name == "dkr.ecr.eu-central-1.amazonaws.com"
    error_message = "With the map on, the zone of ecr.dkr must carry the service's private DNS name dkr.ecr.<region>.<suffix>."
  }

  assert {
    condition     = aws_route53_zone.central_endpoint["hub.ssm"].name == "ssm.eu-central-1.amazonaws.com"
    error_message = "A service whose private DNS name is <service>.<region>.<suffix> must keep that zone name."
  }

  # Names that follow no rule come from the table.
  assert {
    condition     = aws_route53_zone.central_endpoint["hub.codeartifact.repositories"].name == "d.codeartifact.eu-central-1.amazonaws.com" && aws_route53_zone.central_endpoint["hub.notebook"].name == "notebook.eu-central-1.sagemaker.aws"
    error_message = "The zone names of codeartifact.repositories and notebook must come from the override table."
  }

  # Wildcard entries only for the services that need one; the apex stays.
  assert {
    condition     = length(aws_route53_record.central_endpoint_wildcard) == 3 && !contains(keys(aws_route53_record.central_endpoint_wildcard), "hub.ssm")
    error_message = "A wildcard entry must be planned for ecr.dkr, codeartifact.repositories and notebook, and never for ssm."
  }

  assert {
    condition     = aws_route53_record.central_endpoint_wildcard["hub.ecr.dkr"].name == "*.dkr.ecr.eu-central-1.amazonaws.com" && aws_route53_record.central_endpoint_wildcard["hub.ecr.dkr"].type == "A"
    error_message = "The wildcard entry must be *.<zone name>, an A alias like the apex."
  }

  assert {
    condition     = length(aws_route53_record.central_endpoint) == 4 && aws_route53_record.central_endpoint["hub.ecr.dkr"].name == "dkr.ecr.eu-central-1.amazonaws.com"
    error_message = "Every central endpoint must keep its apex alias, named after the zone."
  }
}

run "central_endpoint_hosted_zone_name_wins_over_the_map" {
  command = plan

  variables {
    endpoint_zone_name_map_enabled = true
    vpcs = [
      {
        name         = "hub"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.0.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
        interface_endpoints = [
          { service = "ecr.dkr", subnet_names = ["private-a"], central = true, hosted_zone_name = "dkr.ecr.eu-central-1.amazonaws.com" },
          { service = "ssm", subnet_names = ["private-a"], central = true, hosted_zone_name = "ssm.internal.example.com" },
        ]
      }
    ]
  }

  assert {
    condition     = aws_route53_zone.central_endpoint["hub.ecr.dkr"].name == "dkr.ecr.eu-central-1.amazonaws.com" && aws_route53_zone.central_endpoint["hub.ssm"].name == "ssm.internal.example.com"
    error_message = "An explicit hosted_zone_name must win over the map."
  }

  # The wildcard follows the service, whatever named the zone.
  assert {
    condition     = length(aws_route53_record.central_endpoint_wildcard) == 1 && aws_route53_record.central_endpoint_wildcard["hub.ecr.dkr"].name == "*.dkr.ecr.eu-central-1.amazonaws.com"
    error_message = "A wildcard service with an explicit hosted_zone_name must still get its *. entry; ssm must not."
  }
}

run "central_endpoint_zone_names_unchanged_without_the_map" {
  command = plan

  variables {
    vpcs = [
      {
        name         = "hub"
        cidr         = "10.0.0.0/16"
        account_name = "network"
        subnets = [
          {
            name              = "private-a"
            cidr              = "10.0.1.0/24"
            availability_zone = "eu-central-1a"
            type              = "private"
          }
        ]
        interface_endpoints = [
          { service = "ecr.dkr", subnet_names = ["private-a"], central = true },
          { service = "s3", subnet_names = ["private-a"], central = true },
        ]
      }
    ]
  }

  # The default keeps today's zone name, so no deployed zone is replaced.
  assert {
    condition     = aws_route53_zone.central_endpoint["hub.ecr.dkr"].name == "ecr.dkr.eu-central-1.amazonaws.com"
    error_message = "With the map off the zone name must stay <service>.<region>.<suffix>."
  }

  assert {
    condition     = length(aws_route53_record.central_endpoint_wildcard) == 0 && length(aws_route53_record.central_endpoint) == 2
    error_message = "With the map off no wildcard entry must be planned and the apex entries stay."
  }
}

# -----------------------------------------------------------------------------
# Transit Gateway — encryption support
# -----------------------------------------------------------------------------

run "transit_gateway_encryption_support_reaches_the_gateway" {
  command = plan

  variables {
    transit_gateway = {
      enabled            = true
      route_tables       = ["hub"]
      encryption_support = "enable"
    }
  }

  assert {
    condition     = aws_ec2_transit_gateway.this[0].encryption_support == "enable"
    error_message = "transit_gateway.encryption_support must reach the Transit Gateway."
  }
}

# Unset, the attribute is null in the configuration: the provider then reads the
# gateway's own state for it and plans no change. A plan shows that as a value
# known after apply, which no assertion can compare, so this run holds the
# default of the variable and the neighbours of the attribute instead.
run "transit_gateway_encryption_support_unset_writes_nothing" {
  command = plan

  variables {
    transit_gateway = {
      enabled      = true
      route_tables = ["hub"]
    }
  }

  assert {
    condition     = var.transit_gateway.encryption_support == null
    error_message = "encryption_support must default to null."
  }

  assert {
    condition     = aws_ec2_transit_gateway.this[0].dns_support == "enable" && aws_ec2_transit_gateway.this[0].default_route_table_association == "disable" && aws_ec2_transit_gateway.this[0].default_route_table_propagation == "disable"
    error_message = "The other gateway options must keep their module defaults."
  }
}

run "invalid_transit_gateway_encryption_support_value" {
  command = plan

  variables {
    transit_gateway = {
      enabled            = true
      route_tables       = ["hub"]
      encryption_support = "yes"
    }
  }

  expect_failures = [
    var.transit_gateway,
  ]
}
